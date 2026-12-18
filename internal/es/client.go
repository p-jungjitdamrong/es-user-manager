// Package es is a minimal client for the Elasticsearch Security API
// (native realm users and roles). It uses only net/http so it works with any
// ES 7.x / 8.x cluster without pulling in the official client.
package es

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"

	"github.com/p-jungjitdamrong/es-user-manager/internal/config"
)

type User struct {
	Username string         `json:"username"`
	Roles    []string       `json:"roles"`
	FullName string         `json:"full_name"`
	Email    string         `json:"email"`
	Metadata map[string]any `json:"metadata"`
	Enabled  bool           `json:"enabled"`
}

func (u User) Reserved() bool { return isReserved(u.Metadata) }

// Role keeps the raw definition so nothing is lost when copying a role to
// another cluster, plus a parsed view for the UI.
type Role struct {
	Raw      json.RawMessage `json:"-"`
	Cluster  []string        `json:"cluster"`
	Indices  []IndexPriv     `json:"indices"`
	RunAs    []string        `json:"run_as"`
	Metadata map[string]any  `json:"metadata"`
	// TransientMetadata.Enabled=false means ES ignores this role at runtime,
	// e.g. it uses DLS/FLS on a Basic license.
	TransientMetadata struct {
		Enabled            *bool    `json:"enabled"`
		UnlicensedFeatures []string `json:"unlicensed_features"`
	} `json:"transient_metadata"`
}

type IndexPriv struct {
	Names      []string `json:"names"`
	Privileges []string `json:"privileges"`
}

func (r Role) Reserved() bool { return isReserved(r.Metadata) }

func isReserved(m map[string]any) bool {
	v, _ := m["_reserved"].(bool)
	return v
}

type Client struct {
	Name     string
	ReadOnly bool
	base     string
	auth     string
	http     *http.Client
}

func New(c config.Cluster) (*Client, error) {
	tlsCfg := &tls.Config{InsecureSkipVerify: c.InsecureSkipVerify} //nolint:gosec // opt-in per cluster
	if c.CAFile != "" {
		pem, err := os.ReadFile(c.CAFile)
		if err != nil {
			return nil, fmt.Errorf("cluster %s: read ca_file: %w", c.Name, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("cluster %s: no certificates in ca_file", c.Name)
		}
		tlsCfg.RootCAs = pool
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = tlsCfg

	auth := ""
	switch {
	case c.APIKey != "":
		auth = "ApiKey " + c.APIKey
	case c.Username != "":
		req, _ := http.NewRequest("GET", "/", nil)
		req.SetBasicAuth(c.Username, c.Password)
		auth = req.Header.Get("Authorization")
	}
	return &Client{
		Name:     c.Name,
		ReadOnly: c.ReadOnly,
		base:     strings.TrimRight(c.URL, "/"),
		auth:     auth,
		http:     &http.Client{Transport: tr, Timeout: c.Timeout},
	}, nil
}

// APIError carries the HTTP status and ES error reason.
type APIError struct {
	Status int
	Reason string
}

func (e *APIError) Error() string { return fmt.Sprintf("HTTP %d: %s", e.Status, e.Reason) }

func (c *Client) do(ctx context.Context, method, path string, body any, out any) error {
	return c.doAs(ctx, c.auth, method, path, body, out)
}

func (c *Client) doAs(ctx context.Context, auth, method, path string, body any, out any) error {
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, rdr)
	if err != nil {
		return err
	}
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 300 {
		return &APIError{Status: resp.StatusCode, Reason: errorReason(data)}
	}
	if out != nil {
		return json.Unmarshal(data, out)
	}
	return nil
}

func errorReason(data []byte) string {
	var e struct {
		Error struct {
			Type   string `json:"type"`
			Reason string `json:"reason"`
		} `json:"error"`
	}
	if json.Unmarshal(data, &e) == nil && e.Error.Reason != "" {
		return e.Error.Type + ": " + e.Error.Reason
	}
	s := strings.TrimSpace(string(data))
	if len(s) > 300 {
		s = s[:300] + "..."
	}
	return s
}

func esc(s string) string { return url.PathEscape(s) }

// Info returns the cluster name and version from GET /.
func (c *Client) Info(ctx context.Context) (clusterName, version string, err error) {
	var r struct {
		ClusterName string `json:"cluster_name"`
		Version     struct {
			Number string `json:"number"`
		} `json:"version"`
	}
	err = c.do(ctx, http.MethodGet, "/", nil, &r)
	return r.ClusterName, r.Version.Number, err
}

func (c *Client) Users(ctx context.Context) (map[string]User, error) {
	out := map[string]User{}
	err := c.do(ctx, http.MethodGet, "/_security/user", nil, &out)
	for k, u := range out {
		if u.Username == "" {
			u.Username = k
			out[k] = u
		}
	}
	return out, err
}

func (c *Client) Roles(ctx context.Context) (map[string]Role, error) {
	raw := map[string]json.RawMessage{}
	if err := c.do(ctx, http.MethodGet, "/_security/role", nil, &raw); err != nil {
		return nil, err
	}
	out := make(map[string]Role, len(raw))
	for name, r := range raw {
		var role Role
		if err := json.Unmarshal(r, &role); err != nil {
			return nil, fmt.Errorf("role %s: %w", name, err)
		}
		role.Raw = r
		out[name] = role
	}
	return out, nil
}

// PutUser creates or updates a user. Password may be empty on update
// (ES keeps the existing one).
type PutUserRequest struct {
	Password string         `json:"password,omitempty"`
	Roles    []string       `json:"roles"`
	FullName string         `json:"full_name,omitempty"`
	Email    string         `json:"email,omitempty"`
	Enabled  *bool          `json:"enabled,omitempty"`
	Metadata map[string]any `json:"metadata,omitempty"`
}

func (c *Client) PutUser(ctx context.Context, name string, r PutUserRequest) error {
	return c.do(ctx, http.MethodPut, "/_security/user/"+esc(name), r, nil)
}

// GetUser returns one native user; found=false on 404.
func (c *Client) GetUser(ctx context.Context, name string) (u User, found bool, err error) {
	out := map[string]User{}
	err = c.do(ctx, http.MethodGet, "/_security/user/"+esc(name), nil, &out)
	var ae *APIError
	if errors.As(err, &ae) && ae.Status == http.StatusNotFound {
		return User{}, false, nil
	}
	if err != nil {
		return User{}, false, err
	}
	u, found = out[name]
	return u, found, nil
}

// UserExists reports whether a native user with this name exists.
func (c *Client) UserExists(ctx context.Context, name string) (bool, error) {
	_, found, err := c.GetUser(ctx, name)
	return found, err
}

func (c *Client) DeleteUser(ctx context.Context, name string) error {
	return c.do(ctx, http.MethodDelete, "/_security/user/"+esc(name), nil, nil)
}

func (c *Client) SetEnabled(ctx context.Context, name string, enabled bool) error {
	action := "_disable"
	if enabled {
		action = "_enable"
	}
	return c.do(ctx, http.MethodPut, "/_security/user/"+esc(name)+"/"+action, nil, nil)
}

func (c *Client) ChangePassword(ctx context.Context, name, password string) error {
	return c.do(ctx, http.MethodPost, "/_security/user/"+esc(name)+"/_password",
		map[string]string{"password": password}, nil)
}

// PutRole sends a role definition. Fields ES returns but rejects on PUT
// (transient_metadata) are stripped.
func (c *Client) PutRole(ctx context.Context, name string, def map[string]any) error {
	clean := make(map[string]any, len(def))
	for k, v := range def {
		if k == "transient_metadata" {
			continue
		}
		clean[k] = v
	}
	if md, ok := clean["metadata"].(map[string]any); ok {
		delete(md, "_reserved")
	}
	return c.do(ctx, http.MethodPut, "/_security/role/"+esc(name), clean, nil)
}

func (c *Client) DeleteRole(ctx context.Context, name string) error {
	return c.do(ctx, http.MethodDelete, "/_security/role/"+esc(name), nil, nil)
}

// AuthInfo is the response of GET /_security/_authenticate.
type AuthInfo struct {
	Username string   `json:"username"`
	Roles    []string `json:"roles"`
	FullName string   `json:"full_name"`
	Enabled  bool     `json:"enabled"`
	Realm    struct {
		Name string `json:"name"`
		Type string `json:"type"`
	} `json:"authentication_realm"`
}

// Authenticate verifies end-user credentials against this cluster. It uses the
// user's own credentials, not the service account. The returned roles include
// roles granted through role mappings (LDAP/AD/SAML groups).
func (c *Client) Authenticate(ctx context.Context, username, password string) (AuthInfo, error) {
	req, _ := http.NewRequest("GET", "/", nil)
	req.SetBasicAuth(username, password)
	var info AuthInfo
	err := c.doAs(ctx, req.Header.Get("Authorization"), http.MethodGet, "/_security/_authenticate", nil, &info)
	return info, err
}

// License returns the license type (basic, trial, gold, platinum, enterprise).
func (c *Client) License(ctx context.Context) (string, error) {
	var r struct {
		License struct {
			Type   string `json:"type"`
			Status string `json:"status"`
		} `json:"license"`
	}
	err := c.do(ctx, http.MethodGet, "/_license", nil, &r)
	if r.License.Status != "" && r.License.Status != "active" {
		return r.License.Type + " (" + r.License.Status + ")", err
	}
	return r.License.Type, err
}

// APIKey is one entry of GET /_security/api_key. Times are epoch millis.
type APIKey struct {
	ID          string         `json:"id"`
	Name        string         `json:"name"`
	Username    string         `json:"username"`
	Realm       string         `json:"realm"`
	Creation    int64          `json:"creation"`
	Expiration  int64          `json:"expiration,omitempty"`
	Invalidated bool           `json:"invalidated"`
	Metadata    map[string]any `json:"metadata,omitempty"`
}

// APIKeys lists every API key on the cluster (all owners; needs manage_api_key
// or manage_security). Invalidated keys are included until ES removes them.
func (c *Client) APIKeys(ctx context.Context) ([]APIKey, error) {
	var r struct {
		APIKeys []APIKey `json:"api_keys"`
	}
	err := c.do(ctx, http.MethodGet, "/_security/api_key", nil, &r)
	return r.APIKeys, err
}

// InvalidateAPIKeys invalidates keys by id (ES >= 7.10 for the "ids" form).
func (c *Client) InvalidateAPIKeys(ctx context.Context, ids []string) (int, error) {
	var r struct {
		Invalidated []string `json:"invalidated_api_keys"`
		Previously  []string `json:"previously_invalidated_api_keys"`
		ErrorCount  int      `json:"error_count"`
		Errors      []struct {
			Reason string `json:"reason"`
		} `json:"error_details"`
	}
	if err := c.do(ctx, http.MethodDelete, "/_security/api_key", map[string]any{"ids": ids}, &r); err != nil {
		return 0, err
	}
	if r.ErrorCount > 0 {
		reason := ""
		if len(r.Errors) > 0 {
			reason = r.Errors[0].Reason
		}
		return len(r.Invalidated), fmt.Errorf("%d key(s) failed: %s", r.ErrorCount, reason)
	}
	return len(r.Invalidated) + len(r.Previously), nil
}

var jsonUnmarshal = json.Unmarshal
