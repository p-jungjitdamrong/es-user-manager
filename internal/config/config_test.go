package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPolicyCheck(t *testing.T) {
	p := PasswordPolicyConfig{}.Resolve(0)
	cases := map[string]int{ // password -> expected violation count (username "somchai")
		"Gx7#kLm2-Qp9zR":   0,
		"short1A!":         1, // length
		"gx7#klm2-qp9zr":   1, // no upper
		"Somchai#2024xyz":  1, // contains username
		"MyPassword#2024":  1, // banned word
		"Gx7 kLm2-Qp9zR":   1, // space
		"abcdefghijklmnop": 3, // upper, digit, symbol
	}
	for pw, want := range cases {
		if got := p.Check("somchai", pw); len(got) != want {
			t.Errorf("%q: want %d violations, got %v", pw, want, got)
		}
	}
	off := false
	relaxed := PasswordPolicyConfig{MinLength: 8, RequireSymbol: &off, BannedWords: []string{}}.Resolve(0)
	if v := relaxed.Check("x", "Password1"); len(v) != 0 {
		t.Errorf("relaxed policy should accept, got %v", v)
	}
}

func TestLoadDefaults(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "c.yaml")
	os.WriteFile(p, []byte(`
clusters:
  - {name: dev, url: "http://x", username: esum_svc, password: "${NOPE}"}
`), 0o600)
	c, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if c.Policy.MinLength != 12 || !c.Policy.RequireSymbol {
		t.Errorf("policy defaults: %+v", c.Policy)
	}
	if c.ProtectedUser("elastic") == "" || c.ProtectedUser("esum_svc") == "" || c.ProtectedUser("alice") != "" {
		t.Error("protected users wrong")
	}
	if !c.ProtectedRole("superuser") {
		t.Error("superuser should be protected by default")
	}
}
