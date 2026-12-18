package config

import (
	"fmt"
	"slices"
	"strings"
	"unicode"
)

// PasswordPolicyConfig is the YAML form. Pointer bools let "not set" mean
// "use the secure default" while still allowing an explicit false.
type PasswordPolicyConfig struct {
	MinLength        int      `yaml:"min_length"`
	RequireUpper     *bool    `yaml:"require_upper"`
	RequireLower     *bool    `yaml:"require_lower"`
	RequireDigit     *bool    `yaml:"require_digit"`
	RequireSymbol    *bool    `yaml:"require_symbol"`
	DisallowUsername *bool    `yaml:"disallow_username"`
	BannedWords      []string `yaml:"banned_words"`
}

// PasswordPolicy is the resolved policy, also sent to the UI for live hints.
type PasswordPolicy struct {
	MinLength        int      `json:"min_length"`
	RequireUpper     bool     `json:"require_upper"`
	RequireLower     bool     `json:"require_lower"`
	RequireDigit     bool     `json:"require_digit"`
	RequireSymbol    bool     `json:"require_symbol"`
	DisallowUsername bool     `json:"disallow_username"`
	BannedWords      []string `json:"banned_words"`
}

var defaultBanned = []string{"password", "passw0rd", "p@ssw0rd", "welcome", "qwerty", "123456", "admin", "changeme", "letmein"}

func orTrue(b *bool) bool { return b == nil || *b }

func (p PasswordPolicyConfig) Resolve(legacyMin int) PasswordPolicy {
	min := p.MinLength
	if min == 0 {
		min = legacyMin
	}
	if min == 0 {
		min = 12
	}
	banned := p.BannedWords
	if banned == nil {
		banned = defaultBanned
	}
	lower := make([]string, 0, len(banned))
	for _, w := range banned {
		if w = strings.ToLower(strings.TrimSpace(w)); w != "" {
			lower = append(lower, w)
		}
	}
	return PasswordPolicy{
		MinLength: min, RequireUpper: orTrue(p.RequireUpper), RequireLower: orTrue(p.RequireLower),
		RequireDigit: orTrue(p.RequireDigit), RequireSymbol: orTrue(p.RequireSymbol),
		DisallowUsername: orTrue(p.DisallowUsername), BannedWords: lower,
	}
}

// Check returns every rule the password breaks (empty = OK). Messages are
// shown to the operator, never logged with the password.
func (p PasswordPolicy) Check(username, pw string) []string {
	var v []string
	if n := len([]rune(pw)); n < p.MinLength {
		v = append(v, fmt.Sprintf("ต้องยาวอย่างน้อย %d ตัว", p.MinLength))
	}
	if len(pw) > 128 {
		v = append(v, "ยาวได้ไม่เกิน 128 ตัว")
	}
	has := func(f func(rune) bool) bool { return strings.IndexFunc(pw, f) >= 0 }
	isSym := func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) && !unicode.IsSpace(r) }
	if p.RequireUpper && !has(unicode.IsUpper) {
		v = append(v, "ต้องมีตัวพิมพ์ใหญ่")
	}
	if p.RequireLower && !has(unicode.IsLower) {
		v = append(v, "ต้องมีตัวพิมพ์เล็ก")
	}
	if p.RequireDigit && !has(unicode.IsDigit) {
		v = append(v, "ต้องมีตัวเลข")
	}
	if p.RequireSymbol && !has(isSym) {
		v = append(v, "ต้องมีอักขระพิเศษ")
	}
	if has(unicode.IsSpace) {
		v = append(v, "ห้ามมีช่องว่าง")
	}
	low := strings.ToLower(pw)
	if p.DisallowUsername && len(username) >= 3 && strings.Contains(low, strings.ToLower(username)) {
		v = append(v, "ห้ามมี username อยู่ใน password")
	}
	if i := slices.IndexFunc(p.BannedWords, func(w string) bool { return strings.Contains(low, w) }); i >= 0 {
		v = append(v, fmt.Sprintf("ห้ามมีคำที่เดาง่าย (%q)", p.BannedWords[i]))
	}
	return v
}

// Protection lists accounts and roles this tool must never touch or hand out.
type Protection struct {
	// Users: no change of any kind (incl. password reset). Default [elastic].
	// Each cluster's own service account username is always added.
	Users []string `yaml:"users"`
	// Roles: cannot be granted to a user who does not already hold it, and
	// the role itself cannot be edited or deleted. Default [superuser].
	Roles []string `yaml:"roles"`
	// DangerousClusterPrivileges: a role with any of these (or with run_as, or
	// access to restricted / .security indices) is "privileged". Operators who
	// are not superuser cannot create, edit, delete or grant privileged roles,
	// nor change users who hold one. The tool's own service account needs
	// manage_security, so without this an esum admin could make themselves
	// superuser through it. Default: DefaultDangerousClusterPrivileges.
	DangerousClusterPrivileges []string `yaml:"dangerous_cluster_privileges"`
}

// DefaultDangerousClusterPrivileges are cluster privileges that let a holder
// manage security or act as other users, i.e. become superuser-equivalent.
var DefaultDangerousClusterPrivileges = []string{
	"all", "manage_security", "manage_api_key", "manage_service_account", "manage_token",
	"grant_api_key", "manage_saml", "manage_oidc", "manage_user_profile",
}

// Dangerous returns the configured list, or the default when unset.
func (p Protection) Dangerous() []string {
	if p.DangerousClusterPrivileges == nil {
		return DefaultDangerousClusterPrivileges
	}
	return p.DangerousClusterPrivileges
}
