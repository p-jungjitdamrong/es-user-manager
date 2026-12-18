// Package config loads the YAML configuration. Values such as passwords can be
// injected from environment variables with ${VAR} syntax so secrets never live
// in the file itself (mount them from a Kubernetes Secret / Vault instead).
package config

import (
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"time"

	"gopkg.in/yaml.v3"
)

type Config struct {
	Listen   string    `yaml:"listen"`
	Auth     Auth      `yaml:"auth"`
	Clusters []Cluster `yaml:"clusters"`
	// MinPasswordLength is the legacy setting; prefer password_policy.min_length.
	MinPasswordLength int                  `yaml:"min_password_length"`
	PasswordPolicyCfg PasswordPolicyConfig `yaml:"password_policy"`
	Protection        Protection           `yaml:"protection"`
	// TrustedProxies lists the addresses (CIDR or single IP) of reverse proxies
	// in front of esum. Only a request arriving from one of them may name the
	// client IP in X-Forwarded-For. Behind an Istio sidecar use 127.0.0.0/8.
	TrustedProxies []string `yaml:"trusted_proxies"`

	// Resolved at load time.
	Policy PasswordPolicy `yaml:"-"`
}

// ProtectedUser reports whether a username is protected, and why.
func (c *Config) ProtectedUser(name string) string {
	for _, u := range c.Protection.Users {
		if u == name {
			return "protected in config"
		}
	}
	for _, cl := range c.Clusters {
		if cl.Username != "" && cl.Username == name {
			return "service account of this tool (" + cl.Name + ")"
		}
	}
	return ""
}

func (c *Config) ProtectedRole(name string) bool {
	for _, r := range c.Protection.Roles {
		if r == name {
			return true
		}
	}
	return false
}

type Auth struct {
	// Cluster is the name of a configured cluster whose Elasticsearch users are
	// allowed to log in. Credentials are verified with GET /_security/_authenticate
	// against that cluster, so any realm it trusts (native, LDAP/AD, file...) works.
	Cluster string `yaml:"cluster"`
	// AdminRoles: holding any of these roles on the auth cluster grants admin
	// (read + write). Default: [superuser].
	AdminRoles []string `yaml:"admin_roles"`
	// ViewerRoles: holding any of these grants read-only access. Optional.
	ViewerRoles []string `yaml:"viewer_roles"`
	// SessionSecret signs the stateless session cookie (HMAC-SHA256). Must be
	// the same on every replica; at least 32 characters. If empty a random one
	// is generated per process (sessions end on restart, replicas need sticky sessions).
	SessionSecret string        `yaml:"session_secret"`
	SessionTTL    time.Duration `yaml:"session_ttl"`
	// Users are optional local break-glass accounts, used when the auth
	// cluster is unreachable. If neither cluster nor users is set the UI is
	// open — only acceptable for local testing.
	Users []AuthUser `yaml:"users"`
}

type AuthUser struct {
	Username string `yaml:"username"`
	Password string `yaml:"password"`
	// Role: "admin" (read + write) or "viewer" (read only).
	Role string `yaml:"role"`
}

type Cluster struct {
	Name               string        `yaml:"name"`
	URL                string        `yaml:"url"`
	Username           string        `yaml:"username"`
	Password           string        `yaml:"password"`
	APIKey             string        `yaml:"api_key"` // base64 "id:api_key", sent as "ApiKey <value>"
	CAFile             string        `yaml:"ca_file"`
	InsecureSkipVerify bool          `yaml:"insecure_skip_verify"`
	Timeout            time.Duration `yaml:"timeout"`
	ReadOnly           bool          `yaml:"read_only"` // block all write actions on this cluster
}

var envRe = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}`)

// expandEnv replaces ${VAR} only (not bare $VAR) so passwords containing '$'
// written literally in the file are left alone.
func expandEnv(s string) string {
	return envRe.ReplaceAllStringFunc(s, func(m string) string {
		return os.Getenv(envRe.FindStringSubmatch(m)[1])
	})
}

func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	if err := yaml.Unmarshal([]byte(expandEnv(string(raw))), &c); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if c.Listen == "" {
		c.Listen = ":8080"
	}
	c.Policy = c.PasswordPolicyCfg.Resolve(c.MinPasswordLength)
	if c.Policy.MinLength < 6 {
		return nil, fmt.Errorf("password_policy.min_length must be >= 6 (Elasticsearch minimum)")
	}
	if c.Protection.Users == nil {
		c.Protection.Users = []string{"elastic"}
	}
	if c.Protection.Roles == nil {
		c.Protection.Roles = []string{"superuser"}
	}
	if _, err := ParsePrefixes(c.TrustedProxies); err != nil {
		return nil, fmt.Errorf("trusted_proxies: %w", err)
	}
	if len(c.Clusters) == 0 {
		return nil, fmt.Errorf("no clusters configured")
	}
	seen := map[string]bool{}
	for i := range c.Clusters {
		cl := &c.Clusters[i]
		if cl.Name == "" || cl.URL == "" {
			return nil, fmt.Errorf("cluster #%d: name and url are required", i+1)
		}
		if seen[cl.Name] {
			return nil, fmt.Errorf("duplicate cluster name %q", cl.Name)
		}
		seen[cl.Name] = true
		if cl.Timeout == 0 {
			cl.Timeout = 10 * time.Second
		}
	}
	if c.Auth.Cluster != "" && !seen[c.Auth.Cluster] {
		return nil, fmt.Errorf("auth.cluster %q is not in clusters", c.Auth.Cluster)
	}
	if len(c.Auth.AdminRoles) == 0 {
		c.Auth.AdminRoles = []string{"superuser"}
	}
	if c.Auth.SessionTTL == 0 {
		c.Auth.SessionTTL = 30 * time.Minute
	}
	if c.Auth.SessionSecret != "" && len(c.Auth.SessionSecret) < 32 {
		return nil, fmt.Errorf("auth.session_secret must be at least 32 characters")
	}
	for _, u := range c.Auth.Users {
		if u.Role != "admin" && u.Role != "viewer" {
			return nil, fmt.Errorf("auth user %q: role must be admin or viewer", u.Username)
		}
		if u.Password == "" {
			return nil, fmt.Errorf("auth user %q: empty password (env var not set?)", u.Username)
		}
	}
	return &c, nil
}

// ParsePrefixes parses CIDRs or single IPs ("10.0.0.0/8", "127.0.0.6").
func ParsePrefixes(list []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(list))
	for _, v := range list {
		if p, err := netip.ParsePrefix(v); err == nil {
			out = append(out, p.Masked())
			continue
		}
		a, err := netip.ParseAddr(v)
		if err != nil {
			return nil, fmt.Errorf("%q is not an IP or CIDR", v)
		}
		out = append(out, netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()))
	}
	return out, nil
}
