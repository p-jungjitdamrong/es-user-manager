//go:build integration

// Integration tests against a real Elasticsearch. Run with:
//
//	ES_URL=https://localhost:9201 ES_PASSWORD=... ES_CA=./http_ca.crt go test -tags integration ./internal/es/
//
// or simply `make integration` (starts ES 9.6, 8.15 and 7.17 in Docker).
package es

import (
	"context"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/p-jungjitdamrong/es-user-manager/internal/config"
)

func realClient(t *testing.T) *Client {
	t.Helper()
	url := os.Getenv("ES_URL")
	if url == "" {
		t.Skip("ES_URL not set")
	}
	c, err := New(config.Cluster{Name: "it", URL: url, Username: "elastic", Password: os.Getenv("ES_PASSWORD"),
		CAFile: os.Getenv("ES_CA"), Timeout: 20 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestRealSecurityAPI(t *testing.T) {
	c := realClient(t)
	ctx := context.Background()
	const user, role, pw1, pw2 = "it.user01", "it_reader", "It-Test-Pw#2026a", "It-Test-Pw#2026b"
	t.Cleanup(func() { c.DeleteUser(ctx, user); c.DeleteRole(ctx, role) })

	_, ver, err := c.Info(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("Elasticsearch %s", ver)
	if lic, err := c.License(ctx); err != nil || lic == "" {
		t.Errorf("license: %q %v", lic, err)
	}

	if err := c.PutRole(ctx, role, map[string]any{"cluster": []string{"monitor"},
		"indices": []any{map[string]any{"names": []string{"it-*"}, "privileges": []string{"read"}}}}); err != nil {
		t.Fatal("put role:", err)
	}
	// round-trip: what GET returns must be accepted by PUT (copy role between clusters)
	roles, err := c.Roles(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var def map[string]any
	if err := jsonUnmarshal(roles[role].Raw, &def); err != nil {
		t.Fatal(err)
	}
	if err := c.PutRole(ctx, role, def); err != nil {
		t.Fatal("re-put role as returned by GET:", err)
	}

	if err := c.PutUser(ctx, user, PutUserRequest{Password: pw1, Roles: []string{role}, FullName: "IT"}); err != nil {
		t.Fatal("create user:", err)
	}
	if info, err := c.Authenticate(ctx, user, pw1); err != nil || !slices.Contains(info.Roles, role) {
		t.Fatalf("authenticate: %+v %v", info, err)
	}
	if _, err := c.Authenticate(ctx, user, "wrong-password"); err == nil {
		t.Fatal("wrong password must fail")
	}
	if err := c.ChangePassword(ctx, user, pw2); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Authenticate(ctx, user, pw2); err != nil {
		t.Fatal("new password:", err)
	}
	// update without password keeps the password
	if err := c.PutUser(ctx, user, PutUserRequest{Roles: []string{role, "kibana_user"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Authenticate(ctx, user, pw2); err != nil {
		t.Fatal("password lost after role update:", err)
	}
	if err := c.SetEnabled(ctx, user, false); err != nil {
		t.Fatal(err)
	}
	if u, found, _ := c.GetUser(ctx, user); !found || u.Enabled {
		t.Fatalf("expected disabled user, got %+v", u)
	}
	if _, err := c.Authenticate(ctx, user, pw2); err == nil {
		t.Fatal("disabled user must not authenticate")
	}
	c.SetEnabled(ctx, user, true)
	if _, found, err := c.GetUser(ctx, "it.does-not-exist"); found || err != nil {
		t.Fatalf("missing user: found=%v err=%v", found, err)
	}
	if err := c.DeleteUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	if ok, _ := c.UserExists(ctx, user); ok {
		t.Fatal("user still exists")
	}
	// API keys may be disabled (7.x without HTTP TLS): must surface as an error, not panic
	if keys, err := c.APIKeys(ctx); err != nil {
		t.Logf("api keys unavailable: %v", err)
	} else {
		t.Logf("%d api keys", len(keys))
	}
}
