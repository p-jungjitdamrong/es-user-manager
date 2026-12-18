package server

import (
	"context"
	"encoding/base64"
	"encoding/csv"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/p-jungjitdamrong/es-user-manager/internal/es"
	"github.com/p-jungjitdamrong/es-user-manager/internal/service"
)

// ---------- CSV export (access review evidence) ----------
//
// Every row carries generated_at / generated_by, and a cluster that could not
// be read produces an explicit ERROR row: an access review must never be
// silently incomplete.

func (s *Server) export(w http.ResponseWriter, r *http.Request) {
	kind := r.PathValue("kind")
	ctx, cancel := ctxTimeout(r)
	defer cancel()

	now := time.Now()
	meta := []string{now.Format(time.RFC3339), who(r).Name}
	var header []string
	var rows [][]string
	incomplete := false

	switch kind {
	case "users.csv":
		ov := s.annotate(s.svc.Overview(ctx), who(r))
		header = []string{"generated_at", "generated_by", "cluster", "cluster_status", "username", "enabled",
			"roles", "full_name", "email", "reserved", "protected", "clusters_with_access", "roles_same_in_all_clusters"}
		for _, c := range ov.Clusters {
			if !c.OK {
				incomplete = true
				rows = append(rows, append(slices.Clone(meta), c.Name, "ERROR: "+c.Error))
			}
		}
		for _, u := range ov.Users {
			names := sortedKeys(u.Clusters)
			for _, cl := range names {
				x := u.Clusters[cl]
				rows = append(rows, append(slices.Clone(meta), cl, "ok", u.Username, strconv.FormatBool(x.Enabled),
					strings.Join(x.Roles, ";"), x.FullName, x.Email, strconv.FormatBool(u.Reserved), u.Protected,
					strings.Join(names, ";"), strconv.FormatBool(!u.RolesDiffer)))
			}
		}
	case "roles.csv":
		ov := s.annotate(s.svc.Overview(ctx), who(r))
		header = []string{"generated_at", "generated_by", "cluster", "cluster_status", "role", "reserved", "protected",
			"disabled_by_license", "cluster_privileges", "index_privileges", "user_count", "users", "definition_same_in_all_clusters"}
		for _, c := range ov.Clusters {
			if !c.OK {
				incomplete = true
				rows = append(rows, append(slices.Clone(meta), c.Name, "ERROR: "+c.Error))
			}
		}
		for _, role := range ov.Roles {
			for _, cl := range sortedKeys(role.Clusters) {
				x := role.Clusters[cl]
				var idx []string
				for _, ip := range x.Indices {
					idx = append(idx, strings.Join(ip.Names, ",")+" => "+strings.Join(ip.Privileges, ","))
				}
				rows = append(rows, append(slices.Clone(meta), cl, "ok", role.Name, strconv.FormatBool(role.Reserved),
					strconv.FormatBool(role.Protected), strconv.FormatBool(x.Disabled), strings.Join(x.Cluster, ";"),
					strings.Join(idx, " | "), strconv.Itoa(len(x.Users)), strings.Join(x.Users, ";"),
					strconv.FormatBool(!role.DefinitionDiffer)))
			}
		}
	case "apikeys.csv":
		header = []string{"generated_at", "generated_by", "cluster", "cluster_status", "name", "id", "owner", "realm",
			"created", "expires", "status"}
		for _, ck := range s.svc.APIKeys(ctx) {
			if ck.Error != "" {
				incomplete = true
				rows = append(rows, append(slices.Clone(meta), ck.Cluster, "ERROR: "+ck.Error))
				continue
			}
			for _, k := range ck.Keys {
				rows = append(rows, append(slices.Clone(meta), ck.Cluster, "ok", k.Name, k.ID, k.Username, k.Realm,
					msTime(k.Creation), msTime(k.Expiration), keyStatus(k.Invalidated, k.Expiration, now)))
			}
		}
	default:
		writeErr(w, 404, "unknown export")
		return
	}

	s.audit.Info("audit", "actor", who(r).Name, "remote", s.clientIP(r), "action", "export",
		"target", kind, "rows", len(rows), "incomplete", incomplete, "ok", true)

	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="esum-%s-%s"`,
		strings.TrimSuffix(kind, ".csv"), now.Format("20060102-150405")+".csv"))
	if incomplete {
		w.Header().Set("X-Esum-Incomplete", "true")
	}
	w.Write([]byte("\ufeff")) // BOM so Excel shows Thai text correctly
	cw := csv.NewWriter(w)
	cw.Write(header)
	for _, row := range rows {
		for i := range row {
			row[i] = csvSafe(row[i])
		}
		cw.Write(row)
	}
	cw.Flush()
}

// csvSafe neutralises spreadsheet formula injection (CWE-1236): a username
// like "=HYPERLINK(...)" must stay text when an auditor opens the file.
func csvSafe(v string) string {
	if v != "" && strings.ContainsRune("=+-@\t\r", rune(v[0])) {
		return "'" + v
	}
	return v
}

func sortedKeys[V any](m map[string]V) []string {
	k := make([]string, 0, len(m))
	for n := range m {
		k = append(k, n)
	}
	slices.Sort(k)
	return k
}

func msTime(ms int64) string {
	if ms == 0 {
		return ""
	}
	return time.UnixMilli(ms).UTC().Format(time.RFC3339)
}

func keyStatus(invalidated bool, exp int64, now time.Time) string {
	switch {
	case invalidated:
		return "invalidated"
	case exp != 0 && exp < now.UnixMilli():
		return "expired"
	case exp == 0:
		return "active (no expiry)"
	}
	return "active"
}

// ---------- API keys ----------

// toolKeyIDs returns the ids of API keys this tool itself authenticates with,
// so they cannot be invalidated from the UI (that would cut the tool off).
func (s *Server) toolKeyIDs() map[string]bool {
	ids := map[string]bool{}
	for _, c := range s.cfg.Clusters {
		if c.APIKey == "" {
			continue
		}
		if raw, err := base64.StdEncoding.DecodeString(c.APIKey); err == nil {
			if id, _, ok := strings.Cut(string(raw), ":"); ok {
				ids[c.Name+"/"+id] = true
			}
		}
	}
	return ids
}

func (s *Server) apiKeys(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := ctxTimeout(r)
	defer cancel()
	type keyView struct {
		service.ClusterKeys
		Protected []string `json:"protected_ids"`
	}
	prot := s.toolKeyIDs()
	var out []keyView
	for _, ck := range s.svc.APIKeys(ctx) {
		kv := keyView{ClusterKeys: ck, Protected: []string{}}
		for _, k := range ck.Keys {
			if prot[ck.Cluster+"/"+k.ID] || s.cfg.ProtectedUser(k.Username) != "" {
				kv.Protected = append(kv.Protected, k.ID)
			}
		}
		out = append(out, kv)
	}
	writeJSON(w, 200, map[string]any{"clusters": out, "now": time.Now().UnixMilli()})
}

func (s *Server) invalidateAPIKeys(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Cluster string   `json:"cluster"`
		IDs     []string `json:"ids"`
	}
	if err := decode(r, &req); err != nil || req.Cluster == "" || len(req.IDs) == 0 {
		writeErr(w, 400, "cluster and ids required")
		return
	}
	prot := s.toolKeyIDs()
	for _, id := range req.IDs {
		if prot[req.Cluster+"/"+id] {
			writeErr(w, 403, "API key "+id+" is used by this tool itself")
			return
		}
	}
	ctx, cancel := ctxTimeout(r)
	defer cancel()
	// Owners are checked server-side too: keys of protected users stay untouched.
	res := s.svc.ForEach(ctx, []string{req.Cluster}, func(ctx context.Context, c *es.Client) error {
		keys, err := c.APIKeys(ctx)
		if err != nil {
			return err
		}
		for _, k := range keys {
			if slices.Contains(req.IDs, k.ID) && s.cfg.ProtectedUser(k.Username) != "" {
				return fmt.Errorf("key %s belongs to protected user %s", k.ID, k.Username)
			}
		}
		_, err = c.InvalidateAPIKeys(ctx, req.IDs)
		return err
	})
	s.logAction(r, "invalidate_api_keys", strings.Join(req.IDs, ","), res)
	writeJSON(w, 200, map[string]any{"results": res})
}
