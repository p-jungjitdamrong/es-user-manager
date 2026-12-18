package server

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/p-jungjitdamrong/es-user-manager/internal/es"
)

// Sessions are stateless: the cookie carries the identity and expiry, signed
// with HMAC-SHA256. Any replica with the same session_secret can verify it,
// so nothing is stored server-side.

const cookieName = "esum_session"

type session struct {
	User      string `json:"u"`
	Admin     bool   `json:"a"`
	Super     bool   `json:"s,omitempty"`
	Realm     string `json:"r"`           // "es:<realm>" or "local"
	RealmType string `json:"t,omitempty"` // ES realm type, used to re-check the user on writes
	Exp       int64  `json:"e"`
}

type sessions struct {
	key []byte
	ttl time.Duration
}

func newSessions(secret string, ttl time.Duration) (*sessions, bool) {
	if secret != "" {
		return &sessions{key: []byte(secret), ttl: ttl}, false
	}
	k := make([]byte, 32)
	_, _ = rand.Read(k)
	return &sessions{key: k, ttl: ttl}, true
}

func (s *sessions) sign(p []byte) []byte {
	m := hmac.New(sha256.New, s.key)
	m.Write(p)
	return m.Sum(nil)
}

func (s *sessions) encode(sess session) string {
	p, _ := json.Marshal(sess)
	b64 := base64.RawURLEncoding
	return b64.EncodeToString(p) + "." + b64.EncodeToString(s.sign(p))
}

func (s *sessions) decode(v string) (session, bool) {
	b64 := base64.RawURLEncoding
	ps, ss, ok := strings.Cut(v, ".")
	if !ok {
		return session{}, false
	}
	p, err1 := b64.DecodeString(ps)
	sig, err2 := b64.DecodeString(ss)
	if err1 != nil || err2 != nil || !hmac.Equal(sig, s.sign(p)) {
		return session{}, false
	}
	var sess session
	if json.Unmarshal(p, &sess) != nil || time.Now().Unix() > sess.Exp {
		return session{}, false
	}
	return sess, true
}

func secureReq(r *http.Request) bool {
	return r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

func (s *sessions) set(w http.ResponseWriter, r *http.Request, sess session) {
	sess.Exp = time.Now().Add(s.ttl).Unix()
	http.SetCookie(w, &http.Cookie{
		Name: cookieName, Value: s.encode(sess), Path: cookiePath(r), MaxAge: int(s.ttl.Seconds()),
		HttpOnly: true, Secure: secureReq(r), SameSite: http.SameSiteStrictMode,
	})
}

// clearCookie expires the session cookie at the current path and, behind a
// prefix, also at "/" (where versions before v0.1.1 set it) so logout cannot
// leave an older, still valid cookie behind.
func clearCookie(w http.ResponseWriter, r *http.Request) {
	paths := []string{cookiePath(r)}
	if paths[0] != "/" {
		paths = append(paths, "/")
	}
	for _, p := range paths {
		http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: p, MaxAge: -1,
			HttpOnly: true, Secure: secureReq(r), SameSite: http.SameSiteStrictMode})
	}
}

// cookiePath scopes the session cookie to the path the browser sees esum at.
//
// A cookie path cannot be relative, and leaving it out makes the browser use
// the login URL's directory (/esum/api/auth), which the other API calls would
// not match. A reverse proxy that serves esum under a sub-path and strips it
// tells us the prefix in X-Forwarded-Prefix (Traefik StripPrefix sets it;
// nginx / ingress-nginx need one line, see README). Without it: "/".
//
// The header only changes where this browser's own cookie is sent, and
// anything but a plain path is ignored.
func cookiePath(r *http.Request) string {
	p, _, _ := strings.Cut(r.Header.Get("X-Forwarded-Prefix"), ",")
	p = strings.TrimRight(strings.TrimSpace(p), "/")
	if p == "" || len(p) > 128 || p[0] != '/' || strings.Contains(p, "//") || strings.Contains(p, "/.") {
		return "/"
	}
	for _, c := range p {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("/-._~", c)) {
			return "/"
		}
	}
	return p
}

// limiter slows brute force. Failed logins are counted per (client IP,
// username), max 5 in 5 minutes, and per client IP over all usernames, max 20
// (password spraying). The client IP comes from clientIP, so behind a proxy
// one attacker cannot lock out everyone. In-memory only: with N replicas the
// effective limit is N times higher, and Elasticsearch logs every failure too.
type limiter struct {
	mu   sync.Mutex
	hits map[string][]time.Time
}

const (
	maxFails      = 5
	maxFailsPerIP = 20
	failWindow    = 5 * time.Minute
	maxTracked    = 50000 // keys; beyond this, logins are refused (fail closed)
)

func limitKeys(ip, user string) []string {
	return []string{ip + "|" + strings.ToLower(user), ip + "|*"}
}

// blocked reports whether a login from ip for user must be refused now.
func (l *limiter) blocked(ip, user string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	cut := time.Now().Add(-failWindow)
	if len(l.hits) > maxTracked {
		for k, h := range l.hits {
			if len(h) == 0 || h[len(h)-1].Before(cut) {
				delete(l.hits, k)
			}
		}
		if len(l.hits) > maxTracked {
			return true
		}
	}
	for i, k := range limitKeys(ip, user) {
		h := slices.DeleteFunc(l.hits[k], func(t time.Time) bool { return t.Before(cut) })
		if len(h) == 0 {
			delete(l.hits, k)
		} else {
			l.hits[k] = h
		}
		if max := []int{maxFails, maxFailsPerIP}[i]; len(h) >= max {
			return true
		}
	}
	return false
}

func (l *limiter) fail(ip, user string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, k := range limitKeys(ip, user) {
		l.hits[k] = append(l.hits[k], time.Now())
	}
}

// reset forgets the failures for this user (not the per-IP count, or an
// attacker could reset it with their own valid account).
func (l *limiter) reset(ip, user string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.hits, limitKeys(ip, user)[0])
}

// clientIP is the address of the browser. X-Forwarded-For is used only when
// the request comes from a trusted proxy (config trusted_proxies), walking it
// from the right and skipping further trusted hops, so a client cannot spoof
// it by sending the header itself.
func (s *Server) clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	addr, err := netip.ParseAddr(host)
	if err != nil || !s.trusted(addr) {
		return host
	}
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0; i-- {
		a, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			break
		}
		addr = a.Unmap()
		if !s.trusted(addr) {
			break
		}
	}
	return addr.String()
}

func (s *Server) trusted(a netip.Addr) bool {
	a = a.Unmap()
	for _, p := range s.proxies {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// errRevoked: the operator's account no longer exists or is disabled.
var errRevoked = errors.New("account disabled or deleted")

// recheck reloads the operator from the auth cluster before a write. Only
// native and reserved realm users can be looked up; for other realms (LDAP,
// SAML, file...) the session values stand until it expires.
func (s *Server) recheck(ctx context.Context, p principal) (principal, error) {
	if p.Realm == "local" || s.openMode() {
		return p, nil
	}
	if p.RealmType == "" { // session from before v0.1.1: no realm type to go by
		return p, fmt.Errorf("%w: please log in again", errRevoked)
	}
	if p.RealmType != "native" && p.RealmType != "reserved" {
		return p, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	u, found, err := s.svc.Client(s.cfg.Auth.Cluster).GetUser(ctx, p.Name)
	switch {
	case err != nil:
		return p, err
	case !found || !u.Enabled:
		return p, errRevoked
	}
	p.Admin = hasAny(u.Roles, s.cfg.Auth.AdminRoles)
	p.Super = slices.Contains(u.Roles, "superuser")
	return p, nil
}

// ---------- handlers ----------

func (s *Server) openMode() bool { return s.cfg.Auth.Cluster == "" && len(s.cfg.Auth.Users) == 0 }

func (s *Server) authInfo(w http.ResponseWriter, _ *http.Request) {
	a := s.cfg.Auth
	writeJSON(w, 200, map[string]any{
		"cluster": a.Cluster, "admin_roles": a.AdminRoles, "viewer_roles": a.ViewerRoles,
		"local_users": len(a.Users) > 0, "open": s.openMode(),
	})
}

var errDenied = errors.New("denied")

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if !isJSON(r) {
		writeErr(w, http.StatusUnsupportedMediaType, "Content-Type must be application/json")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := decode(r, &req); err != nil || req.Username == "" || req.Password == "" {
		writeErr(w, 400, "username and password required")
		return
	}
	ip := s.clientIP(r)
	if s.limit.blocked(ip, req.Username) {
		s.audit.Warn("audit", "action", "login", "actor", req.Username, "remote", ip, "ok", false, "error", "rate limited")
		writeErr(w, 429, "too many failed attempts, try again later")
		return
	}

	sess, err := s.checkCredentials(r.Context(), req.Username, req.Password)
	if err != nil {
		s.limit.fail(ip, req.Username)
		msg, code := "invalid username or password", 401
		var reason string
		switch {
		case errors.Is(err, errDenied):
			msg, code = "authenticated, but this user has none of the allowed roles", 403
			reason = "no allowed role"
		default:
			reason = err.Error()
			var ae *es.APIError
			if !errors.As(err, &ae) || (ae.Status != 401 && ae.Status != 403) {
				// details go to the audit log only: before login, do not show
				// internal hostnames or addresses
				msg, code = "auth cluster unavailable, try again later", 502
			}
		}
		s.audit.Warn("audit", "action", "login", "actor", req.Username, "remote", ip,
			"cluster", s.cfg.Auth.Cluster, "ok", false, "error", reason)
		writeErr(w, code, msg)
		return
	}
	s.limit.reset(ip, req.Username)
	s.sess.set(w, r, sess)
	s.audit.Info("audit", "action", "login", "actor", sess.User, "remote", ip,
		"realm", sess.Realm, "admin", sess.Admin, "ok", true)
	writeJSON(w, 200, map[string]any{"username": sess.User, "admin": sess.Admin})
}

// checkCredentials tries local break-glass users first (only if the name
// matches one), then the auth cluster.
func (s *Server) checkCredentials(ctx context.Context, user, pass string) (session, error) {
	hu, hp := sha256.Sum256([]byte(user)), sha256.Sum256([]byte(pass))
	for _, au := range s.cfg.Auth.Users {
		eu := sha256.Sum256([]byte(au.Username))
		if subtle.ConstantTimeCompare(hu[:], eu[:]) == 1 {
			ep := sha256.Sum256([]byte(au.Password))
			if subtle.ConstantTimeCompare(hp[:], ep[:]) == 1 {
				return session{User: au.Username, Admin: au.Role == "admin", Realm: "local"}, nil
			}
			return session{}, &es.APIError{Status: 401, Reason: "bad local password"}
		}
	}
	if s.cfg.Auth.Cluster == "" {
		return session{}, &es.APIError{Status: 401, Reason: "unknown user"}
	}
	c := s.svc.Client(s.cfg.Auth.Cluster)
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	info, err := c.Authenticate(ctx, user, pass)
	if err != nil {
		return session{}, err
	}
	sess := session{User: info.Username, Realm: "es:" + info.Realm.Name, RealmType: info.Realm.Type,
		Super: slices.Contains(info.Roles, "superuser")}
	switch {
	case hasAny(info.Roles, s.cfg.Auth.AdminRoles):
		sess.Admin = true
	case hasAny(info.Roles, s.cfg.Auth.ViewerRoles):
	default:
		return session{}, errDenied
	}
	return sess, nil
}

func hasAny(have, want []string) bool {
	for _, w := range want {
		if slices.Contains(have, w) {
			return true
		}
	}
	return false
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if !isJSON(r) { // no cross-site form logout
		writeErr(w, http.StatusUnsupportedMediaType, "Content-Type must be application/json")
		return
	}
	clearCookie(w, r)
	if p := who(r); p.Name != "" {
		s.audit.Info("audit", "action", "logout", "actor", p.Name, "remote", s.clientIP(r), "ok", true)
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// authenticate resolves the session cookie into a principal.
func (s *Server) authenticate(r *http.Request) (principal, bool) {
	if s.openMode() {
		return principal{Name: "anonymous", Admin: true, Super: true}, true
	}
	c, err := r.Cookie(cookieName)
	if err != nil {
		return principal{}, false
	}
	sess, ok := s.sess.decode(c.Value)
	if !ok {
		return principal{}, false
	}
	return principal{Name: sess.User, Admin: sess.Admin, Super: sess.Super, Realm: sess.Realm, RealmType: sess.RealmType}, true
}
