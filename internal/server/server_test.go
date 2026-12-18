package server

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/p-jungjitdamrong/es-user-manager/internal/config"
	"github.com/p-jungjitdamrong/es-user-manager/internal/es"
	"github.com/p-jungjitdamrong/es-user-manager/internal/service"
)

// fakeES emulates the subset of the Security API we use.
type fakeES struct {
	mu        sync.Mutex
	users     map[string]map[string]any
	roles     map[string]map[string]any
	passwords map[string]string
	keys      []map[string]any
}

func newFake(users map[string][]string) *fakeES {
	f := &fakeES{users: map[string]map[string]any{}, roles: map[string]map[string]any{}, passwords: map[string]string{}}
	f.users["elastic"] = map[string]any{"username": "elastic", "roles": []string{"superuser"}, "enabled": true, "metadata": map[string]any{"_reserved": true}}
	for u, r := range users {
		f.users[u] = map[string]any{"username": u, "roles": r, "enabled": true, "metadata": map[string]any{}}
		for _, rn := range r {
			f.roles[rn] = map[string]any{"cluster": []string{"monitor"}, "indices": []any{map[string]any{"names": []string{"logs-*"}, "privileges": []string{"read"}}}, "transient_metadata": map[string]any{"enabled": true}}
		}
	}
	f.roles["dls_role"] = map[string]any{"indices": []any{map[string]any{"names": []string{"x"}, "privileges": []string{"read"}, "query": "{}"}},
		"transient_metadata": map[string]any{"enabled": false, "unlicensed_features": []string{"dls"}}}
	return f
}

func (f *fakeES) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	body, _ := io.ReadAll(r.Body)
	switch {
	case r.URL.Path == "/":
		json.NewEncoder(w).Encode(map[string]any{"cluster_name": "fake", "version": map[string]any{"number": "8.15.0"}})
	case r.URL.Path == "/_security/api_key" && r.Method == http.MethodGet:
		json.NewEncoder(w).Encode(map[string]any{"api_keys": f.keys})
	case r.URL.Path == "/_security/api_key" && r.Method == http.MethodDelete:
		var b struct {
			IDs []string `json:"ids"`
		}
		json.Unmarshal(body, &b)
		var done []string
		for _, k := range f.keys {
			for _, id := range b.IDs {
				if k["id"] == id {
					k["invalidated"] = true
					done = append(done, id)
				}
			}
		}
		json.NewEncoder(w).Encode(map[string]any{"invalidated_api_keys": done, "error_count": 0})
	case r.URL.Path == "/_license":
		w.Write([]byte(`{"license":{"status":"active","type":"basic"}}`))
	case r.URL.Path == "/_security/_authenticate":
		u, pw, _ := r.BasicAuth()
		roles := map[string][]string{"es_admin:goodpass123": {"superuser"}, "es_audit:goodpass123": {"esum_viewer"}, "es_dev:goodpass123": {"logs_reader"}}[u+":"+pw]
		if roles == nil {
			w.WriteHeader(401)
			w.Write([]byte(`{"error":{"type":"security_exception","reason":"unable to authenticate user"}}`))
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"username": u, "roles": roles, "enabled": true, "authentication_realm": map[string]any{"name": "default_native", "type": "native"}})
	case r.URL.Path == "/_security/user":
		json.NewEncoder(w).Encode(f.users)
	case r.URL.Path == "/_security/role":
		json.NewEncoder(w).Encode(f.roles)
	case len(p) == 4 && p[1] == "user" && p[3] == "_password":
		var b map[string]string
		json.Unmarshal(body, &b)
		if _, ok := f.users[p[2]]; !ok {
			w.WriteHeader(404)
			w.Write([]byte(`{"error":{"type":"resource_not_found_exception","reason":"user not found"}}`))
			return
		}
		f.passwords[p[2]] = b["password"]
		w.Write([]byte(`{}`))
	case len(p) == 3 && p[1] == "user" && r.Method == http.MethodGet:
		u, ok := f.users[p[2]]
		if !ok {
			w.WriteHeader(404)
			w.Write([]byte(`{}`))
			return
		}
		json.NewEncoder(w).Encode(map[string]any{p[2]: u})
	case len(p) == 3 && p[1] == "user" && r.Method == http.MethodPut:
		var b map[string]any
		json.Unmarshal(body, &b)
		b["username"] = p[2]
		f.users[p[2]] = b
		w.Write([]byte(`{"created":true}`))
	case len(p) == 3 && p[1] == "role" && r.Method == http.MethodPut:
		var b map[string]any
		json.Unmarshal(body, &b)
		if _, bad := b["transient_metadata"]; bad {
			w.WriteHeader(400)
			return
		}
		f.roles[p[2]] = b
		w.Write([]byte(`{}`))
	default:
		w.WriteHeader(404)
	}
}

func setup(t *testing.T) (*httptest.Server, *fakeES, *fakeES) {
	a := newFake(map[string][]string{"alice": {"logs_reader"}, "svc_app": {"app_writer"}})
	b := newFake(map[string][]string{"alice": {"logs_reader", "kibana_admin"}})
	sa, sb := httptest.NewServer(a), httptest.NewServer(b)
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(401) }))
	t.Cleanup(func() { sa.Close(); sb.Close(); down.Close() })

	cfg := &config.Config{Policy: config.PasswordPolicyConfig{}.Resolve(12),
		Protection: config.Protection{Users: []string{"elastic"}, Roles: []string{"superuser"}},
		Auth: config.Auth{
			Cluster: "prod-dc1", AdminRoles: []string{"superuser"}, ViewerRoles: []string{"esum_viewer"},
			SessionSecret: strings.Repeat("s", 32), SessionTTL: time.Minute,
			Users: []config.AuthUser{{Username: "breakglass", Password: "bg-pass-123456", Role: "admin"}},
		}}
	var clients []*es.Client
	for _, c := range []config.Cluster{
		{Name: "prod-dc1", URL: sa.URL, Timeout: 5 * time.Second},
		{Name: "prod-dc2", URL: sb.URL, Timeout: 5 * time.Second},
		{Name: "uat", URL: down.URL, Timeout: 5 * time.Second},
	} {
		cl, err := es.New(c)
		if err != nil {
			t.Fatal(err)
		}
		clients = append(clients, cl)
	}
	srv := httptest.NewServer(New(cfg, service.New(clients), slog.New(slog.NewTextHandler(io.Discard, nil))))
	t.Cleanup(srv.Close)
	return srv, a, b
}

func login(t *testing.T, srv *httptest.Server, user, pass string) (*http.Cookie, int) {
	t.Helper()
	b, _ := json.Marshal(map[string]string{"username": user, "password": pass})
	resp, err := http.Post(srv.URL+"/api/auth/login", "application/json", strings.NewReader(string(b)))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	for _, c := range resp.Cookies() {
		if c.Name == cookieName {
			return c, resp.StatusCode
		}
	}
	return nil, resp.StatusCode
}

func call(t *testing.T, srv *httptest.Server, user, pass, method, path, body string) (int, map[string]any) {
	t.Helper()
	req, _ := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
	if c, _ := login(t, srv, user, pass); c != nil {
		req.AddCookie(c)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func TestOverviewMergesClusters(t *testing.T) {
	srv, _, _ := setup(t)
	code, out := call(t, srv, "es_audit", "goodpass123", "GET", "/api/overview", "")
	if code != 200 {
		t.Fatalf("code %d", code)
	}
	var ov service.Overview
	b, _ := json.Marshal(out)
	json.Unmarshal(b, &ov)

	if len(ov.Clusters) != 3 || ov.Clusters[2].OK {
		t.Fatalf("expected uat down: %+v", ov.Clusters)
	}
	var alice *service.UserView
	for i := range ov.Users {
		if ov.Users[i].Username == "alice" {
			alice = &ov.Users[i]
		}
	}
	if alice == nil || len(alice.Clusters) != 2 || !alice.RolesDiffer {
		t.Fatalf("alice not merged correctly: %+v", alice)
	}
	for _, u := range ov.Users {
		if u.Username == "elastic" && !u.Reserved {
			t.Fatal("elastic should be reserved")
		}
	}
	// JSON arrays must never be null (the UI calls .length on them)
	raw, _ := json.Marshal(out)
	if strings.Contains(string(raw), `"users":null`) || strings.Contains(string(raw), `"roles":null`) {
		t.Fatal("overview contains null arrays")
	}
	if ov.Clusters[0].License != "basic" {
		t.Fatalf("license not reported: %+v", ov.Clusters[0])
	}
	for _, r := range ov.Roles {
		if r.Name == "dls_role" && (!r.Clusters["prod-dc1"].Disabled || r.Clusters["prod-dc1"].UnlicensedFeatures[0] != "dls") {
			t.Fatalf("dls_role should be flagged disabled by license: %+v", r.Clusters["prod-dc1"])
		}
		if r.Name == "logs_reader" {
			if len(r.Clusters["prod-dc1"].Users) != 1 || r.DefinitionDiffer {
				t.Fatalf("logs_reader: %+v", r)
			}
		}
	}
}

func TestAuth(t *testing.T) {
	srv, _, _ := setup(t)
	if code, _ := call(t, srv, "admin", "wrong", "GET", "/api/me", ""); code != 401 {
		t.Fatalf("want 401 got %d", code)
	}
	if code, _ := call(t, srv, "es_audit", "goodpass123", "POST", "/api/users/alice/password", `{"clusters":["prod-dc1"],"generate":true}`); code != 403 {
		t.Fatalf("viewer must be forbidden, got %d", code)
	}
}

func TestResetPasswordSameAcrossClusters(t *testing.T) {
	srv, a, b := setup(t)
	code, out := call(t, srv, "es_admin", "goodpass123", "POST", "/api/users/alice/password",
		`{"clusters":["prod-dc1","prod-dc2","uat","nope"],"generate":true}`)
	if code != 200 {
		t.Fatalf("code %d %v", code, out)
	}
	res := out["results"].([]any)
	ok := func(i int) bool { return res[i].(map[string]any)["ok"].(bool) }
	if !ok(0) || !ok(1) || ok(2) || ok(3) {
		t.Fatalf("unexpected results %v", res)
	}
	if a.passwords["alice"] == "" || a.passwords["alice"] != b.passwords["alice"] {
		t.Fatal("expected same generated password on both clusters")
	}
	if res[0].(map[string]any)["password"] != a.passwords["alice"] {
		t.Fatal("generated password must be returned to caller")
	}
	if _, has := res[2].(map[string]any)["password"]; has {
		t.Fatal("must not return password for failed cluster")
	}
}

func TestResetPasswordTooShort(t *testing.T) {
	srv, _, _ := setup(t)
	if code, _ := call(t, srv, "es_admin", "goodpass123", "POST", "/api/users/alice/password", `{"clusters":["prod-dc1"],"password":"short"}`); code != 400 {
		t.Fatalf("want 400 got %d", code)
	}
}

func TestCopyRoleStripsTransientMetadata(t *testing.T) {
	srv, _, b := setup(t)
	code, out := call(t, srv, "es_admin", "goodpass123", "PUT", "/api/roles/app_writer",
		`{"clusters":["prod-dc2"],"definition":{"cluster":[],"indices":[{"names":["app-*"],"privileges":["write"]}],"transient_metadata":{"enabled":true}}}`)
	if code != 200 || !out["results"].([]any)[0].(map[string]any)["ok"].(bool) {
		t.Fatalf("copy role failed: %d %v", code, out)
	}
	if _, ok := b.roles["app_writer"]; !ok {
		t.Fatal("role not created on prod-dc2")
	}
}

func TestRejectsNonJSONWrites(t *testing.T) {
	srv, _, _ := setup(t)
	req, _ := http.NewRequest("POST", srv.URL+"/api/users/alice/delete", strings.NewReader(`clusters=prod-dc1`))
	c, _ := login(t, srv, "es_admin", "goodpass123")
	req.AddCookie(c)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, _ := http.DefaultClient.Do(req)
	if resp.StatusCode != 415 {
		t.Fatalf("want 415 got %d", resp.StatusCode)
	}
}

func TestTamperedCookieRejected(t *testing.T) {
	srv, _, _ := setup(t)
	c, _ := login(t, srv, "es_audit", "goodpass123")
	// flip viewer -> admin in payload without re-signing
	payload, sig, _ := strings.Cut(c.Value, ".")
	raw, _ := base64.RawURLEncoding.DecodeString(payload)
	forged := strings.Replace(string(raw), `"a":false`, `"a":true`, 1)
	c.Value = base64.RawURLEncoding.EncodeToString([]byte(forged)) + "." + sig
	req, _ := http.NewRequest("GET", srv.URL+"/api/me", nil)
	req.AddCookie(c)
	resp, _ := http.DefaultClient.Do(req)
	if resp.StatusCode != 401 {
		t.Fatalf("forged cookie must be rejected, got %d", resp.StatusCode)
	}
}

func TestLoginRateLimit(t *testing.T) {
	srv, _, _ := setup(t)
	for i := 0; i < maxFails; i++ {
		login(t, srv, "es_admin", "wrong")
	}
	if _, code := login(t, srv, "es_admin", "goodpass123"); code != 429 {
		t.Fatalf("want 429 after %d failures, got %d", maxFails, code)
	}
}

func TestCreateDoesNotOverwriteExistingUser(t *testing.T) {
	srv, a, b := setup(t)
	code, out := call(t, srv, "es_admin", "goodpass123", "PUT", "/api/users/svc_app",
		`{"create":true,"clusters":["prod-dc1","prod-dc2"],"roles":["logs_reader"],"password":"Tr0ub4dor&3-Horse"}`)
	if code != 200 {
		t.Fatalf("code %d %v", code, out)
	}
	res := out["results"].([]any)
	if res[0].(map[string]any)["ok"].(bool) {
		t.Fatal("create must fail where user already exists (prod-dc1)")
	}
	if !res[1].(map[string]any)["ok"].(bool) {
		t.Fatalf("create should succeed where user is new (prod-dc2): %v", res[1])
	}
	if r := a.users["svc_app"]["roles"].([]string); len(r) != 1 || r[0] != "app_writer" {
		t.Fatalf("existing user on prod-dc1 was overwritten: %v", r)
	}
	if _, ok := b.users["svc_app"]; !ok {
		t.Fatal("user not created on prod-dc2")
	}
}

func result(t *testing.T, out map[string]any, i int) (bool, string) {
	t.Helper()
	r := out["results"].([]any)[i].(map[string]any)
	e, _ := r["error"].(string)
	return r["ok"].(bool), e
}

func TestProtection(t *testing.T) {
	srv, a, _ := setup(t)
	adm := func(method, path, body string) (int, map[string]any) {
		return call(t, srv, "es_admin", "goodpass123", method, path, body)
	}
	// protected user: even password reset is refused
	if code, _ := adm("POST", "/api/users/elastic/password", `{"clusters":["prod-dc1"],"generate":true}`); code != 403 {
		t.Fatalf("protected user reset: want 403 got %d", code)
	}
	// self: cannot disable / delete / change own roles, but may reset own password
	if code, _ := adm("POST", "/api/users/es_admin/disable", `{"clusters":["prod-dc1"]}`); code != 403 {
		t.Fatalf("self disable: want 403 got %d", code)
	}
	if code, _ := adm("PUT", "/api/users/es_admin", `{"clusters":["prod-dc1"],"roles":[]}`); code != 403 {
		t.Fatalf("self role change: want 403 got %d", code)
	}
	// granting a protected role is refused per cluster...
	code, out := adm("PUT", "/api/users/alice", `{"clusters":["prod-dc1"],"roles":["logs_reader","superuser"]}`)
	if ok, e := result(t, out, 0); code != 200 || ok || !strings.Contains(e, "protected") {
		t.Fatalf("grant superuser must fail: %d %v", code, out)
	}
	if r := a.users["alice"]["roles"].([]string); len(r) != 1 {
		t.Fatalf("alice changed: %v", r)
	}
	// ...but a user who already holds it keeps it on an unrelated edit
	a.users["bob"] = map[string]any{"username": "bob", "roles": []string{"superuser"}, "enabled": true}
	_, out = adm("PUT", "/api/users/bob", `{"clusters":["prod-dc1"],"roles":["superuser","logs_reader"]}`)
	if ok, e := result(t, out, 0); !ok {
		t.Fatalf("keeping existing protected role must be allowed: %s", e)
	}
	// protected role definition cannot be edited
	if code, _ := adm("PUT", "/api/roles/superuser", `{"clusters":["prod-dc1"],"definition":{"cluster":[]}}`); code != 403 {
		t.Fatalf("edit protected role: want 403 got %d", code)
	}
	// overview is annotated for the UI
	_, ov := adm("GET", "/api/overview", "")
	for _, u := range ov["users"].([]any) {
		m := u.(map[string]any)
		if m["username"] == "elastic" && m["protected"] == nil {
			t.Fatal("elastic should be marked protected")
		}
	}
}

func TestPasswordPolicyOnReset(t *testing.T) {
	srv, _, _ := setup(t)
	for _, pw := range []string{"alllowercase-123", "NoDigitsHere!!", "Alice-is-great-1", "Welcome2024!!ab"} {
		code, out := call(t, srv, "es_admin", "goodpass123", "POST", "/api/users/alice/password",
			`{"clusters":["prod-dc1"],"password":"`+pw+`"}`)
		if code != 400 {
			t.Fatalf("%q should be rejected, got %d %v", pw, code, out)
		}
	}
	if code, out := call(t, srv, "es_admin", "goodpass123", "POST", "/api/users/alice/password",
		`{"clusters":["prod-dc1"],"password":"Gx7#kLm2-Qp9zR"}`); code != 200 {
		t.Fatalf("strong password rejected: %v", out)
	}
}

func TestExportCSV(t *testing.T) {
	srv, a, _ := setup(t)
	a.users["=cmd|calc"] = map[string]any{"username": "=cmd|calc", "roles": []string{}, "enabled": true}
	c, _ := login(t, srv, "es_audit", "goodpass123") // viewers (auditors) may export
	req, _ := http.NewRequest("GET", srv.URL+"/api/export/users.csv", nil)
	req.AddCookie(c)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	text := string(body)
	if resp.StatusCode != 200 || !strings.HasPrefix(text, "\ufeffgenerated_at,generated_by,") {
		t.Fatalf("bad export: %d %.200s", resp.StatusCode, text)
	}
	if resp.Header.Get("X-Esum-Incomplete") != "true" || !strings.Contains(text, "uat,ERROR:") {
		t.Fatal("down cluster must be reported in the export")
	}
	if !strings.Contains(text, ",'=cmd|calc,") {
		t.Fatal("formula injection not neutralised")
	}
	if !strings.Contains(text, ",es_audit,prod-dc2,ok,alice,true,kibana_admin;logs_reader,") {
		t.Fatalf("missing alice row:\n%s", text)
	}
}

func TestAPIKeys(t *testing.T) {
	srv, a, _ := setup(t)
	a.keys = []map[string]any{
		{"id": "k1", "name": "logstash", "username": "svc_app", "realm": "native", "creation": 1, "invalidated": false},
		{"id": "k2", "name": "root-key", "username": "elastic", "realm": "reserved", "creation": 1, "invalidated": false},
	}
	_, out := call(t, srv, "es_audit", "goodpass123", "GET", "/api/apikeys", "")
	cl := out["clusters"].([]any)[0].(map[string]any)
	if len(cl["keys"].([]any)) != 2 || cl["protected_ids"].([]any)[0] != "k2" {
		t.Fatalf("unexpected keys view: %v", cl)
	}
	_, out = call(t, srv, "es_admin", "goodpass123", "POST", "/api/apikeys/invalidate", `{"cluster":"prod-dc1","ids":["k2"]}`)
	if ok, _ := result(t, out, 0); ok {
		t.Fatal("key of protected user must not be invalidated")
	}
	_, out = call(t, srv, "es_admin", "goodpass123", "POST", "/api/apikeys/invalidate", `{"cluster":"prod-dc1","ids":["k1"]}`)
	if ok, e := result(t, out, 0); !ok || a.keys[0]["invalidated"] != true {
		t.Fatalf("invalidate failed: %s", e)
	}
}

// The UI must use relative URLs ("api/...", not "/api/...") so it keeps
// working behind a reverse proxy that serves it under a sub-path (/esum/).
func TestWebUsesRelativePaths(t *testing.T) {
	for _, f := range []string{"web/index.html", "web/app.js"} {
		b, err := webFS.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(b), "\n") {
			for _, bad := range []string{`'/api/`, "`/api/", `"/api/`, `href="/`, `src="/`} {
				if strings.Contains(line, bad) {
					t.Errorf("%s:%d uses an absolute path (%s): %s", f, i+1, bad, strings.TrimSpace(line))
				}
			}
		}
	}
}

func TestCookiePathFollowsForwardedPrefix(t *testing.T) {
	srv, _, _ := setup(t)
	loginWith := func(prefix string) *http.Cookie {
		req, _ := http.NewRequest("POST", srv.URL+"/api/auth/login",
			strings.NewReader(`{"username":"es_admin","password":"goodpass123"}`))
		req.Header.Set("Content-Type", "application/json")
		if prefix != "" {
			req.Header.Set("X-Forwarded-Prefix", prefix)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		for _, c := range resp.Cookies() {
			if c.Name == cookieName {
				return c
			}
		}
		t.Fatalf("no session cookie for prefix %q (status %d)", prefix, resp.StatusCode)
		return nil
	}
	for prefix, want := range map[string]string{
		"":                      "/",
		"/esum":                 "/esum",
		"/esum/":                "/esum",
		"/tools/esum, /other":   "/tools/esum",
		"/esum;Domain=evil.com": "/",
		"esum":                  "/",
		"/../admin":             "/",
		"//evil.com":            "/",
		"/esum/../../":          "/",
		"/esum%2F..":            "/",
	} {
		if got := loginWith(prefix).Path; got != want {
			t.Errorf("X-Forwarded-Prefix %q: cookie path %q, want %q", prefix, got, want)
		}
	}

	// logout behind a prefix also clears a pre-v0.1.1 cookie at "/"
	req, _ := http.NewRequest("POST", srv.URL+"/api/auth/logout", strings.NewReader(`{}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Forwarded-Prefix", "/esum")
	req.AddCookie(loginWith("/esum"))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	cleared := map[string]bool{}
	for _, c := range resp.Cookies() {
		if c.Name == cookieName && c.MaxAge < 0 {
			cleared[c.Path] = true
		}
	}
	if !cleared["/esum"] || !cleared["/"] {
		t.Fatalf("logout must clear /esum and /, cleared %v", cleared)
	}
}
