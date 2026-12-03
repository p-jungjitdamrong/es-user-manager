// Package config loads the YAML configuration. Values such as passwords can be
// injected from environment variables with ${VAR} syntax so secrets never live
// in the file itself (mount them from a Kubernetes Secret / Vault instead).
package config

import (
	"fmt"
	"os"
	"regexp"
	"time"

	"gopkg.in/yaml.v3"
)

type Config struct {
	Listen   string    `yaml:"listen"`
	Auth     Auth      `yaml:"auth"`
	Clusters []Cluster `yaml:"clusters"`
	// MinPasswordLength enforced on manual passwords (Elasticsearch minimum is 6).
	MinPasswordLength int `yaml:"min_password_length"`
}

type Auth struct {
	// Users allowed to log in to the web UI (HTTP Basic Auth).
	// If empty the UI is open — only acceptable for local testing.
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
	if c.MinPasswordLength == 0 {
		c.MinPasswordLength = 12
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
