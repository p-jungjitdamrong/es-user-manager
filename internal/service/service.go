// Package service fans out to every cluster concurrently and merges the
// results into one cross-cluster view. Nothing is stored: every request reads
// the live state from Elasticsearch.
package service

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"math/big"
	"sort"
	"sync"

	"github.com/p-jungjitdamrong/es-user-manager/internal/es"
)

type Service struct {
	clients []*es.Client
	byName  map[string]*es.Client
}

func New(clients []*es.Client) *Service {
	s := &Service{clients: clients, byName: map[string]*es.Client{}}
	for _, c := range clients {
		s.byName[c.Name] = c
	}
	return s
}

// Client returns the client for a configured cluster.
func (s *Service) Client(name string) *es.Client { return s.byName[name] }

// ---------- read side ----------

type ClusterStatus struct {
	Name        string `json:"name"`
	OK          bool   `json:"ok"`
	Error       string `json:"error,omitempty"`
	ClusterName string `json:"cluster_name,omitempty"`
	Version     string `json:"version,omitempty"`
	ReadOnly    bool   `json:"read_only"`
	License     string `json:"license,omitempty"`
	UserCount   int    `json:"user_count"`
	RoleCount   int    `json:"role_count"`
}

type UserInCluster struct {
	Roles    []string       `json:"roles"`
	FullName string         `json:"full_name,omitempty"`
	Email    string         `json:"email,omitempty"`
	Enabled  bool           `json:"enabled"`
	Metadata map[string]any `json:"metadata,omitempty"`
}

type UserView struct {
	Username string                   `json:"username"`
	Reserved bool                     `json:"reserved"`
	Clusters map[string]UserInCluster `json:"clusters"`
	// RolesDiffer is true when the user exists in >1 cluster with different role sets.
	RolesDiffer bool `json:"roles_differ"`
	// Protected is set by the server from config: why this tool must not change the user.
	Protected string `json:"protected,omitempty"`
}

type RoleInCluster struct {
	Definition json.RawMessage `json:"definition"`
	Cluster    []string        `json:"cluster"`
	Indices    []es.IndexPriv  `json:"indices"`
	Users      []string        `json:"users"` // users holding this role in this cluster
	// Disabled: ES ignores this role (e.g. DLS/FLS on a Basic license).
	Disabled           bool     `json:"disabled,omitempty"`
	UnlicensedFeatures []string `json:"unlicensed_features,omitempty"`
}

type RoleView struct {
	Name     string                   `json:"name"`
	Reserved bool                     `json:"reserved"`
	Clusters map[string]RoleInCluster `json:"clusters"`
	// DefinitionDiffer is true when the role exists in >1 cluster with different definitions.
	DefinitionDiffer bool `json:"definition_differ"`
	// Set by the server for the current operator: Protected = cannot edit or
	// delete; GrantBlocked = cannot grant to a user who does not hold it yet.
	Protected       bool   `json:"protected,omitempty"`
	ProtectedReason string `json:"protected_reason,omitempty"`
	GrantBlocked    bool   `json:"grant_blocked,omitempty"`
}

type Overview struct {
	Clusters []ClusterStatus `json:"clusters"`
	Users    []UserView      `json:"users"`
	Roles    []RoleView      `json:"roles"`
}

type snapshot struct {
	status ClusterStatus
	users  map[string]es.User
	roles  map[string]es.Role
}

func (s *Service) Overview(ctx context.Context) Overview {
	snaps := make([]snapshot, len(s.clients))
	var wg sync.WaitGroup
	for i, c := range s.clients {
		wg.Add(1)
		go func(i int, c *es.Client) {
			defer wg.Done()
			snaps[i] = fetch(ctx, c)
		}(i, c)
	}
	wg.Wait()
	return merge(snaps)
}

func fetch(ctx context.Context, c *es.Client) snapshot {
	sn := snapshot{status: ClusterStatus{Name: c.Name, ReadOnly: c.ReadOnly}}
	var errUsers, errRoles, errInfo error
	var wg sync.WaitGroup
	wg.Add(4)
	// license is informational: a failure (e.g. missing monitor privilege) is not fatal
	go func() { defer wg.Done(); sn.status.License, _ = c.License(ctx) }()
	go func() { defer wg.Done(); sn.status.ClusterName, sn.status.Version, errInfo = c.Info(ctx) }()
	go func() { defer wg.Done(); sn.users, errUsers = c.Users(ctx) }()
	go func() { defer wg.Done(); sn.roles, errRoles = c.Roles(ctx) }()
	wg.Wait()
	for _, err := range []error{errUsers, errRoles, errInfo} {
		if err != nil {
			sn.status.Error = err.Error()
			sn.users, sn.roles = nil, nil
			return sn
		}
	}
	sn.status.OK = true
	sn.status.UserCount = len(sn.users)
	sn.status.RoleCount = len(sn.roles)
	return sn
}

func merge(snaps []snapshot) Overview {
	ov := Overview{}
	users := map[string]*UserView{}
	roles := map[string]*RoleView{}

	for _, sn := range snaps {
		ov.Clusters = append(ov.Clusters, sn.status)
		cl := sn.status.Name
		roleUsers := map[string][]string{}

		for name, u := range sn.users {
			uv := users[name]
			if uv == nil {
				uv = &UserView{Username: name, Clusters: map[string]UserInCluster{}}
				users[name] = uv
			}
			uv.Reserved = uv.Reserved || u.Reserved()
			r := append([]string{}, u.Roles...) // never nil: UI expects a JSON array
			sort.Strings(r)
			uv.Clusters[cl] = UserInCluster{Roles: r, FullName: u.FullName, Email: u.Email, Enabled: u.Enabled, Metadata: u.Metadata}
			for _, rn := range r {
				roleUsers[rn] = append(roleUsers[rn], name)
			}
		}
		for name, r := range sn.roles {
			rv := roles[name]
			if rv == nil {
				rv = &RoleView{Name: name, Clusters: map[string]RoleInCluster{}}
				roles[name] = rv
			}
			rv.Reserved = rv.Reserved || r.Reserved()
			u := append([]string{}, roleUsers[name]...)
			sort.Strings(u)
			tm := r.TransientMetadata
			rv.Clusters[cl] = RoleInCluster{Definition: r.Raw, Cluster: r.Cluster, Indices: r.Indices, Users: u,
				Disabled: tm.Enabled != nil && !*tm.Enabled, UnlicensedFeatures: tm.UnlicensedFeatures}
		}
	}

	for _, uv := range users {
		uv.RolesDiffer = rolesDiffer(uv.Clusters)
		ov.Users = append(ov.Users, *uv)
	}
	for _, rv := range roles {
		rv.DefinitionDiffer = defsDiffer(rv.Clusters)
		ov.Roles = append(ov.Roles, *rv)
	}
	sort.Slice(ov.Users, func(i, j int) bool { return ov.Users[i].Username < ov.Users[j].Username })
	sort.Slice(ov.Roles, func(i, j int) bool { return ov.Roles[i].Name < ov.Roles[j].Name })
	return ov
}

func rolesDiffer(m map[string]UserInCluster) bool {
	var ref string
	first := true
	for _, u := range m {
		k := fmt.Sprint(u.Roles)
		if first {
			ref, first = k, false
		} else if k != ref {
			return true
		}
	}
	return false
}

func defsDiffer(m map[string]RoleInCluster) bool {
	var ref string
	first := true
	for _, r := range m {
		k := canonical(r.Definition)
		if first {
			ref, first = k, false
		} else if k != ref {
			return true
		}
	}
	return false
}

// canonical re-marshals JSON so key order does not matter; transient_metadata
// is ignored because it is runtime state, not part of the definition.
func canonical(raw json.RawMessage) string {
	var v map[string]any
	if json.Unmarshal(raw, &v) != nil {
		return string(raw)
	}
	delete(v, "transient_metadata")
	b, _ := json.Marshal(v) // encoding/json sorts map keys
	return string(b)
}

// ClusterKeys is the API key list of one cluster (or why it could not be read).
type ClusterKeys struct {
	Cluster string      `json:"cluster"`
	Error   string      `json:"error,omitempty"`
	Keys    []es.APIKey `json:"keys"`
}

// APIKeys fans out GET /_security/api_key; failures stay per cluster.
func (s *Service) APIKeys(ctx context.Context) []ClusterKeys {
	out := make([]ClusterKeys, len(s.clients))
	var wg sync.WaitGroup
	for i, c := range s.clients {
		wg.Add(1)
		go func(i int, c *es.Client) {
			defer wg.Done()
			keys, err := c.APIKeys(ctx)
			out[i] = ClusterKeys{Cluster: c.Name, Keys: keys}
			if err != nil {
				out[i].Error = err.Error()
			}
			if out[i].Keys == nil {
				out[i].Keys = []es.APIKey{}
			}
		}(i, c)
	}
	wg.Wait()
	return out
}

// ---------- write side ----------

// Result is the outcome of one action on one cluster.
type Result struct {
	Cluster string `json:"cluster"`
	OK      bool   `json:"ok"`
	Error   string `json:"error,omitempty"`
}

// ForEach runs fn on each named cluster concurrently and reports per-cluster
// results. Unknown or read-only clusters fail without being contacted.
func (s *Service) ForEach(ctx context.Context, clusters []string, fn func(context.Context, *es.Client) error) []Result {
	res := make([]Result, len(clusters))
	var wg sync.WaitGroup
	for i, name := range clusters {
		res[i].Cluster = name
		c, ok := s.byName[name]
		switch {
		case !ok:
			res[i].Error = "unknown cluster"
			continue
		case c.ReadOnly:
			res[i].Error = "cluster is read-only in config"
			continue
		}
		wg.Add(1)
		go func(i int, c *es.Client) {
			defer wg.Done()
			if err := fn(ctx, c); err != nil {
				res[i].Error = err.Error()
			} else {
				res[i].OK = true
			}
		}(i, c)
	}
	wg.Wait()
	return res
}

const pwAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#%^*-_=+"

// GeneratePassword returns a random password from crypto/rand that contains
// at least one upper, lower, digit and symbol.
func GeneratePassword(n int) (string, error) {
	if n < 12 {
		n = 12
	}
	for {
		b := make([]byte, n)
		for i := range b {
			idx, err := rand.Int(rand.Reader, big.NewInt(int64(len(pwAlphabet))))
			if err != nil {
				return "", err
			}
			b[i] = pwAlphabet[idx.Int64()]
		}
		if complex(string(b)) {
			return string(b), nil
		}
	}
}

func complex(s string) bool {
	var up, lo, di, sy bool
	for _, r := range s {
		switch {
		case r >= 'A' && r <= 'Z':
			up = true
		case r >= 'a' && r <= 'z':
			lo = true
		case r >= '0' && r <= '9':
			di = true
		default:
			sy = true
		}
	}
	return up && lo && di && sy
}
