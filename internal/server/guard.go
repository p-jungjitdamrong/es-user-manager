package server

import (
	"context"
	"encoding/json"
	"fmt"
	"path"
	"slices"
	"strings"

	"github.com/p-jungjitdamrong/es-user-manager/internal/es"
	"github.com/p-jungjitdamrong/es-user-manager/internal/service"
)

// ---------- privilege-escalation guard ----------
//
// esum's service account holds manage_security, which is superuser-equivalent.
// An operator who logs in with a lesser admin role (e.g. esum_admin) must not
// be able to use the tool as a confused deputy. Unless the operator is a
// superuser themselves, the tool refuses to:
//
//   - create, edit or delete a privileged role (see roleDanger)
//   - edit or delete the roles used to log in to esum (admin/viewer roles)
//   - grant a privileged role or an esum admin role
//   - change a user who holds a privileged role or an esum admin role
//     (reset password, roles, enable/disable, delete)
//
// Superusers can already do all of this in Elasticsearch, so the tool lets
// them; the config-level protection (protection.users / protection.roles,
// service accounts, self-protection) still applies to everyone.

// stringList accepts a JSON string or array of strings: Elasticsearch takes
// both for index names.
type stringList []string

func (l *stringList) UnmarshalJSON(b []byte) error {
	var one string
	if json.Unmarshal(b, &one) == nil {
		*l = []string{one}
		return nil
	}
	var many []string
	if err := json.Unmarshal(b, &many); err != nil {
		return err
	}
	*l = many
	return nil
}

type roleIndices struct {
	Names           stringList `json:"names"`
	Privileges      []string   `json:"privileges"`
	AllowRestricted bool       `json:"allow_restricted_indices"`
}

// securityIndices are the names of the security system indices. Reading them
// exposes password hashes and API key material; writing them changes who can
// do what. Either is a path to superuser.
var securityIndices = []string{".security", ".security-7", ".security-tokens-7", ".security-profile-8"}

// metadataOnly privileges reveal index settings and stats, not documents.
var metadataOnly = []string{"view_index_metadata", "monitor"}

// touchesSecurityIndex reports whether an index entry grants more than
// metadata on a security index. Restricted indices are only covered by a
// pattern when allow_restricted_indices is true; a name spelled out as
// .security* is treated as dangerous either way.
func touchesSecurityIndex(ix roleIndices) (string, bool) {
	if !slices.ContainsFunc(ix.Privileges, func(p string) bool { return !slices.Contains(metadataOnly, strings.ToLower(p)) }) {
		return "", false
	}
	for _, n := range ix.Names {
		if strings.HasPrefix(n, ".security") {
			return n, true
		}
		if !ix.AllowRestricted {
			continue
		}
		if strings.HasPrefix(n, "/") { // Lucene regex: cannot tell cheaply, assume it may match
			return n, true
		}
		for _, sec := range securityIndices {
			if ok, _ := path.Match(n, sec); ok {
				return n, true
			}
		}
	}
	return "", false
}

type roleDef struct {
	Cluster       []string      `json:"cluster"`
	Indices       []roleIndices `json:"indices"`
	RemoteIndices []roleIndices `json:"remote_indices"`
	RunAs         []string      `json:"run_as"`
}

// roleDanger explains why a role definition is privileged, or returns "".
func (s *Server) roleDanger(raw []byte) string {
	var d roleDef
	if err := json.Unmarshal(raw, &d); err != nil {
		return "definition could not be checked: " + err.Error()
	}
	for _, p := range d.Cluster {
		if slices.Contains(s.cfg.Protection.Dangerous(), strings.ToLower(p)) {
			return "cluster privilege " + p
		}
	}
	if len(d.RunAs) > 0 {
		return "run_as " + strings.Join(d.RunAs, ",")
	}
	for _, ix := range slices.Concat(d.Indices, d.RemoteIndices) {
		if n, ok := touchesSecurityIndex(ix); ok {
			return fmt.Sprintf("%s on security index (%s)", strings.Join(ix.Privileges, ","), n)
		}
	}
	return ""
}

func (s *Server) isAdminRole(name string) bool { return slices.Contains(s.cfg.Auth.AdminRoles, name) }

func (s *Server) isLoginRole(name string) bool {
	return s.isAdminRole(name) || slices.Contains(s.cfg.Auth.ViewerRoles, name)
}

// privileged maps every role on a cluster that a non-superuser must not grant
// (and whose holders they must not change) to the reason.
func (s *Server) privileged(roles map[string]es.Role) map[string]string {
	out := map[string]string{}
	for name, r := range roles {
		switch {
		case s.cfg.ProtectedRole(name):
			out[name] = "protected role"
		case s.isAdminRole(name):
			out[name] = "esum admin role"
		default:
			if why := s.roleDanger(r.Raw); why != "" {
				out[name] = why
			}
		}
	}
	// a configured protected or admin role may not exist on this cluster yet
	for _, name := range slices.Concat(s.cfg.Protection.Roles, s.cfg.Auth.AdminRoles) {
		if _, ok := out[name]; !ok {
			if s.cfg.ProtectedRole(name) {
				out[name] = "protected role"
			} else {
				out[name] = "esum admin role"
			}
		}
	}
	return out
}

// guardHolder refuses to change a user who holds a privileged role, unless
// the operator is a superuser (or it is the operator's own password).
func guardHolder(actor principal, user es.User, priv map[string]string) error {
	if actor.Super {
		return nil
	}
	for _, r := range user.Roles {
		if why, ok := priv[r]; ok {
			return fmt.Errorf("user %q holds privileged role %q (%s): only a superuser can change this user", user.Username, r, why)
		}
	}
	return nil
}

// guardGrant refuses to hand out roles the operator may not grant. Roles the
// user already holds are fine (an edit keeps them).
func (s *Server) guardGrant(actor principal, newRoles, current []string, priv map[string]string) error {
	for _, r := range newRoles {
		if slices.Contains(current, r) {
			continue
		}
		if s.cfg.ProtectedRole(r) {
			return fmt.Errorf("role %q is protected: grant it directly in Elasticsearch if really needed", r)
		}
		if why, ok := priv[r]; ok && !actor.Super {
			return fmt.Errorf("role %q is privileged (%s): only a superuser can grant it", r, why)
		}
	}
	return nil
}

// guardRoleChange refuses to edit or delete a role that is (or would become)
// privileged, or that is used to log in to esum, unless the operator is a
// superuser. newDef is nil for delete.
func (s *Server) guardRoleChange(actor principal, name string, newDef []byte) error {
	if s.cfg.ProtectedRole(name) {
		return fmt.Errorf("role %s is protected", name)
	}
	if actor.Super {
		return nil
	}
	if s.isLoginRole(name) {
		return fmt.Errorf("role %s is used to log in to esum: only a superuser can change it", name)
	}
	if newDef != nil {
		if why := s.roleDanger(newDef); why != "" {
			return fmt.Errorf("role %s would be privileged (%s): only a superuser can create it", name, why)
		}
	}
	return nil
}

// guardExistingRole checks the role as it is now on one cluster.
func (s *Server) guardExistingRole(ctx context.Context, actor principal, c *es.Client, name string) error {
	if actor.Super {
		return nil
	}
	roles, err := c.Roles(ctx)
	if err != nil {
		return err
	}
	if r, ok := roles[name]; ok {
		if why := s.roleDanger(r.Raw); why != "" {
			return fmt.Errorf("role %s is privileged on this cluster (%s): only a superuser can change it", name, why)
		}
	}
	return nil
}

// annotate marks what the operator may not change, so the UI can lock it.
// The server enforces the same rules on every write.
func (s *Server) annotate(ov service.Overview, actor principal) service.Overview {
	priv := map[string]map[string]string{} // cluster → role → reason
	for i := range ov.Roles {
		rv := &ov.Roles[i]
		reason := ""
		for cl, x := range rv.Clusters {
			if priv[cl] == nil {
				priv[cl] = map[string]string{}
			}
			why := s.roleDanger(x.Definition)
			if why != "" {
				priv[cl][rv.Name] = why
				if reason == "" {
					reason = why
				}
			}
		}
		switch {
		case s.cfg.ProtectedRole(rv.Name):
			rv.Protected, rv.GrantBlocked, rv.ProtectedReason = true, true, "protected in config"
		case actor.Super:
		case s.isAdminRole(rv.Name):
			rv.Protected, rv.GrantBlocked, rv.ProtectedReason = true, true, "esum admin role"
		case s.isLoginRole(rv.Name):
			rv.Protected, rv.ProtectedReason = true, "esum viewer role"
		case reason != "":
			rv.Protected, rv.GrantBlocked, rv.ProtectedReason = true, true, "privileged: "+reason
		}
	}
	for i := range ov.Users {
		u := &ov.Users[i]
		if u.Protected = s.cfg.ProtectedUser(u.Username); u.Protected != "" || actor.Super || u.Username == actor.Name {
			continue
		}
	holder:
		for _, cl := range sortedKeys(u.Clusters) {
			for _, r := range u.Clusters[cl].Roles {
				why, ok := priv[cl][r]
				switch {
				case s.cfg.ProtectedRole(r):
					why, ok = "protected role", true
				case s.isAdminRole(r):
					why, ok = "esum admin role", true
				}
				if ok {
					u.Protected = fmt.Sprintf("holds privileged role %s on %s (%s): only a superuser can change this user", r, cl, why)
					break holder
				}
			}
		}
	}
	return ov
}
