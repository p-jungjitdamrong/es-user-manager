package server

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/nont/es-user-manager/internal/config"
	"github.com/nont/es-user-manager/internal/es"
	"github.com/nont/es-user-manager/internal/service"
)

//go:embed web
var webFS embed.FS

type Server struct {
	svc   *service.Service
	cfg   *config.Config
	audit *slog.Logger
	mux   *http.ServeMux
	sess  *sessions
	limit *limiter
}

type ctxKey struct{}

type principal struct {
	Name  string
	Admin bool
	Realm string
}

func New(cfg *config.Config, svc *service.Service, audit *slog.Logger) *Server {
	s := &Server{svc: svc, cfg: cfg, audit: audit, mux: http.NewServeMux(), limit: &limiter{hits: map[string][]time.Time{}}}
	var generated bool
	s.sess, generated = newSessions(cfg.Auth.SessionSecret, cfg.Auth.SessionTTL)
	if generated && !s.openMode() {
		audit.Warn("auth.session_secret not set: using a random per-process key; sessions end on restart and multiple replicas need sticky sessions")
	}

	static, _ := fs.Sub(webFS, "web")
	s.mux.Handle("GET /", http.FileServer(http.FS(static)))
	s.mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok")) })

	s.mux.HandleFunc("GET /api/auth/info", s.authInfo)
	s.mux.HandleFunc("POST /api/auth/login", s.login)
	s.mux.HandleFunc("POST /api/auth/logout", s.logout)
	s.mux.HandleFunc("GET /api/me", s.me)
	s.mux.HandleFunc("GET /api/overview", s.overview)

	s.mux.HandleFunc("POST /api/users/{username}/password", s.admin(s.resetPassword))
	s.mux.HandleFunc("PUT /api/users/{username}", s.admin(s.putUser))
	s.mux.HandleFunc("POST /api/users/{username}/enable", s.admin(s.setEnabled(true)))
	s.mux.HandleFunc("POST /api/users/{username}/disable", s.admin(s.setEnabled(false)))
	s.mux.HandleFunc("POST /api/users/{username}/delete", s.admin(s.deleteUser))
	s.mux.HandleFunc("PUT /api/roles/{name}", s.admin(s.putRole))
	s.mux.HandleFunc("POST /api/roles/{name}/delete", s.admin(s.deleteRole))
	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'")
	w.Header().Set("Cache-Control", "no-store")

	p, ok := s.authenticate(r)
	// Public: health, static UI assets, login endpoints. Everything else under /api needs a session.
	public := !strings.HasPrefix(r.URL.Path, "/api/") ||
		r.URL.Path == "/api/auth/info" || r.URL.Path == "/api/auth/login" || r.URL.Path == "/api/auth/logout"
	if !ok && !public {
		writeErr(w, http.StatusUnauthorized, "login required")
		return
	}
	s.mux.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, p)))
}

func who(r *http.Request) principal { p, _ := r.Context().Value(ctxKey{}).(principal); return p }

// admin guards write endpoints: admin role + JSON body (blocks simple
// cross-site form posts, which cannot set application/json without CORS).
func (s *Server) admin(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !who(r).Admin {
			writeErr(w, http.StatusForbidden, "viewer role cannot modify")
			return
		}
		if mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); mt != "application/json" {
			writeErr(w, http.StatusUnsupportedMediaType, "Content-Type must be application/json")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		h(w, r)
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func decode(r *http.Request, v any) error {
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	return d.Decode(v)
}

func (s *Server) logAction(r *http.Request, action, target string, res []service.Result) {
	for _, x := range res {
		s.audit.Info("audit",
			"actor", who(r).Name, "remote", r.RemoteAddr,
			"action", action, "target", target,
			"cluster", x.Cluster, "ok", x.OK, "error", x.Error)
	}
}

func ctxTimeout(r *http.Request) (context.Context, context.CancelFunc) {
	return context.WithTimeout(r.Context(), 60*time.Second)
}

// ---------- handlers ----------

func (s *Server) me(w http.ResponseWriter, r *http.Request) {
	p := who(r)
	writeJSON(w, 200, map[string]any{"username": p.Name, "admin": p.Admin, "realm": p.Realm,
		"auth_cluster": s.cfg.Auth.Cluster, "open": s.openMode(), "min_password_length": s.cfg.MinPasswordLength})
}

func (s *Server) overview(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := ctxTimeout(r)
	defer cancel()
	writeJSON(w, 200, s.svc.Overview(ctx))
}

type clustersReq struct {
	Clusters []string `json:"clusters"`
}

func (c clustersReq) validate() error {
	if len(c.Clusters) == 0 {
		return errors.New("select at least one cluster")
	}
	return nil
}

type resetPwReq struct {
	clustersReq
	Password string `json:"password"`
	Generate bool   `json:"generate"`
	// SamePassword: when generating, use one password for all clusters (default) or one per cluster.
	PerCluster bool `json:"per_cluster"`
}

func (s *Server) resetPassword(w http.ResponseWriter, r *http.Request) {
	user := r.PathValue("username")
	var req resetPwReq
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := req.validate(); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if !req.Generate && len(req.Password) < s.cfg.MinPasswordLength {
		writeErr(w, 400, "password too short")
		return
	}
	pwFor := map[string]string{}
	for _, c := range req.Clusters {
		switch {
		case !req.Generate:
			pwFor[c] = req.Password
		case req.PerCluster || len(pwFor) == 0:
			pw, err := service.GeneratePassword(max(20, s.cfg.MinPasswordLength))
			if err != nil {
				writeErr(w, 500, err.Error())
				return
			}
			pwFor[c] = pw
		default:
			pwFor[c] = pwFor[req.Clusters[0]]
		}
	}
	ctx, cancel := ctxTimeout(r)
	defer cancel()
	res := s.svc.ForEach(ctx, req.Clusters, func(ctx context.Context, c *es.Client) error {
		return c.ChangePassword(ctx, user, pwFor[c.Name])
	})
	s.logAction(r, "reset_password", user, res)

	// Generated passwords are returned once, only for clusters that succeeded.
	type out struct {
		service.Result
		Password string `json:"password,omitempty"`
	}
	resp := make([]out, len(res))
	for i, x := range res {
		resp[i].Result = x
		if req.Generate && x.OK {
			resp[i].Password = pwFor[x.Cluster]
		}
	}
	writeJSON(w, 200, map[string]any{"results": resp})
}

type putUserReq struct {
	clustersReq
	Roles    []string `json:"roles"`
	FullName string   `json:"full_name"`
	Email    string   `json:"email"`
	Password string   `json:"password"` // required when creating
	Enabled  *bool    `json:"enabled"`
	// Create=true means fail if the user already exists in a cluster? ES PUT is upsert;
	// we only use it to require a password for new users.
	Create bool `json:"create"`
	// Metadata is preserved per-cluster by the UI on update.
	Metadata map[string]map[string]any `json:"metadata"`
}

func (s *Server) putUser(w http.ResponseWriter, r *http.Request) {
	user := r.PathValue("username")
	var req putUserReq
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := req.validate(); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if strings.TrimSpace(user) == "" {
		writeErr(w, 400, "username required")
		return
	}
	if req.Create && len(req.Password) < s.cfg.MinPasswordLength {
		writeErr(w, 400, "password required for new user (min length)")
		return
	}
	if !req.Create && req.Password != "" {
		writeErr(w, 400, "use reset password to change an existing user's password")
		return
	}
	if req.Roles == nil {
		req.Roles = []string{}
	}
	ctx, cancel := ctxTimeout(r)
	defer cancel()
	res := s.svc.ForEach(ctx, req.Clusters, func(ctx context.Context, c *es.Client) error {
		// PUT is an upsert: never let "create" silently overwrite an existing
		// user's roles and password.
		if req.Create {
			exists, err := c.UserExists(ctx, user)
			if err != nil {
				return err
			}
			if exists {
				return errors.New("user already exists in this cluster (edit it instead)")
			}
		}
		md := req.Metadata[c.Name]
		if md != nil {
			delete(md, "_reserved")
		}
		return c.PutUser(ctx, user, es.PutUserRequest{
			Password: req.Password, Roles: req.Roles, FullName: req.FullName,
			Email: req.Email, Enabled: req.Enabled, Metadata: md,
		})
	})
	action := "update_user"
	if req.Create {
		action = "create_user"
	}
	s.logAction(r, action, user+" roles="+strings.Join(req.Roles, ","), res)
	writeJSON(w, 200, map[string]any{"results": res})
}

func (s *Server) setEnabled(enabled bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := r.PathValue("username")
		var req clustersReq
		if err := decode(r, &req); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		if err := req.validate(); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		ctx, cancel := ctxTimeout(r)
		defer cancel()
		res := s.svc.ForEach(ctx, req.Clusters, func(ctx context.Context, c *es.Client) error {
			return c.SetEnabled(ctx, user, enabled)
		})
		action := "disable_user"
		if enabled {
			action = "enable_user"
		}
		s.logAction(r, action, user, res)
		writeJSON(w, 200, map[string]any{"results": res})
	}
}

func (s *Server) deleteUser(w http.ResponseWriter, r *http.Request) {
	user := r.PathValue("username")
	var req clustersReq
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := req.validate(); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	ctx, cancel := ctxTimeout(r)
	defer cancel()
	res := s.svc.ForEach(ctx, req.Clusters, func(ctx context.Context, c *es.Client) error {
		return c.DeleteUser(ctx, user)
	})
	s.logAction(r, "delete_user", user, res)
	writeJSON(w, 200, map[string]any{"results": res})
}

type putRoleReq struct {
	clustersReq
	Definition map[string]any `json:"definition"`
}

func (s *Server) putRole(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	var req putRoleReq
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := req.validate(); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.Definition == nil {
		writeErr(w, 400, "definition required")
		return
	}
	ctx, cancel := ctxTimeout(r)
	defer cancel()
	res := s.svc.ForEach(ctx, req.Clusters, func(ctx context.Context, c *es.Client) error {
		return c.PutRole(ctx, name, req.Definition)
	})
	s.logAction(r, "put_role", name, res)
	writeJSON(w, 200, map[string]any{"results": res})
}

func (s *Server) deleteRole(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	var req clustersReq
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := req.validate(); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	ctx, cancel := ctxTimeout(r)
	defer cancel()
	res := s.svc.ForEach(ctx, req.Clusters, func(ctx context.Context, c *es.Client) error {
		return c.DeleteRole(ctx, name)
	})
	s.logAction(r, "delete_role", name, res)
	writeJSON(w, 200, map[string]any{"results": res})
}
