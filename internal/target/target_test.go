package target_test

import (
	"strings"
	"testing"

	"github.com/T3pp31/AgentRedTeaming/internal/config"
	"github.com/T3pp31/AgentRedTeaming/internal/enums"
	"github.com/T3pp31/AgentRedTeaming/internal/target"
	tf "github.com/T3pp31/AgentRedTeaming/internal/testfixture"
)

func TestInvalidScopeEntries(t *testing.T) {
	cases := []struct {
		value string
		typ   enums.ScopeEntryType
	}{
		{"https://app.example.test", enums.EntryHostname},
		{"app.example.test:443", enums.EntryHostname},
		{"user@app.example.test", enums.EntryHostname},
		{"*.example.test", enums.EntryHostname},
		{"example.*", enums.EntryWildcard},
		{"*.test", enums.EntryWildcard},
		{"app.example.test", enums.EntryWildcard},
		{"2130706433", enums.EntryHostname},
		{"10.0.0.0/8", enums.EntryCIDR},    // larger than lab limit /16
		{"93.184.0.0/16", enums.EntryCIDR}, // larger than public limit /24
		{"10.0.0.1/24", enums.EntryCIDR},   // host bits set
		{"not-an-ip", enums.EntryIP},
	}
	for _, c := range cases {
		e := target.ScopeEntry{Value: c.value, Type: c.typ, Role: enums.RoleTestable}
		if err := e.Normalize(); err == nil {
			t.Errorf("%s (%s) must be rejected", c.value, c.typ)
		}
	}
}

func TestScopeEntryNormalization(t *testing.T) {
	cases := []struct {
		in   string
		typ  enums.ScopeEntryType
		want string
	}{
		{"App.Example.Test.", enums.EntryHostname, "app.example.test"},
		{"*.Staging.Example.Test", enums.EntryWildcard, "*.staging.example.test"},
		{"::ffff:93.184.216.34", enums.EntryIP, "93.184.216.34"},
	}
	for _, c := range cases {
		e := target.ScopeEntry{Value: c.in, Type: c.typ, Role: enums.RoleTestable}
		if err := e.Normalize(); err != nil || e.Value != c.want {
			t.Errorf("%s: got %q err=%v", c.in, e.Value, err)
		}
	}
}

func TestExclusionValidation(t *testing.T) {
	bad := []target.ScopeExclusion{
		{Value: "/admin", Type: enums.ExclPathPrefix, Reason: "   "},
		{Value: "admin", Type: enums.ExclPathPrefix, Reason: "x"},
		{Value: "a.example.test", Type: enums.ExclHostname, Reason: "x", Host: "a.example.test"},
	}
	for _, x := range bad {
		if err := x.Normalize(); err == nil {
			t.Errorf("%+v must be rejected", x)
		}
	}
}

func TestTargetValidation(t *testing.T) {
	cases := map[string]string{
		"no testable": `
target: {name: x, owner: o, environment: staging}
scope: [{value: idp.example.test, type: hostname, role: supporting_only}]`,
		"literal secret": `
target: {name: x, owner: o, environment: staging}
scope: [{value: a.example.test, type: hostname, role: testable}]
credentials: [{name: a, secret_ref: hunter2}]`,
		"password field": `
target: {name: x, owner: o, environment: staging}
scope: [{value: a.example.test, type: hostname, role: testable}]
credentials: [{name: a, secret_ref: "env:X", password: hunter2}]`,
		"bad environment": `
target: {name: x, owner: o, environment: prod}
scope: [{value: a.example.test, type: hostname, role: testable}]`,
		"unknown field": `
target: {name: x, owner: o, environment: staging}
scope: [{value: a.example.test, type: hostname, role: testable, ignore_scope: true}]`,
		"duplicate entry": `
target: {name: x, owner: o, environment: staging}
scope:
  - {value: a.example.test, type: hostname, role: testable}
  - {value: A.example.test., type: hostname, role: testable}`,
	}
	for name, y := range cases {
		if _, err := target.ParseTarget([]byte(y)); err == nil {
			t.Errorf("%s: must be rejected", name)
		}
	}
}

func TestScopeHashOrderIndependent(t *testing.T) {
	a := tf.Target(t, "")
	b := tf.Target(t, strings.Replace(tf.TargetYAML,
		`  - {value: "*.staging.example.test", type: wildcard, role: testable}
  - {value: "idp.example.test", type: hostname, role: supporting_only}`,
		`  - {value: "idp.example.test", type: hostname, role: supporting_only}
  - {value: "*.staging.example.test", type: wildcard, role: testable}`, 1))
	if a.ScopeHash() != b.ScopeHash() {
		t.Fatal("scope hash must not depend on order")
	}
	c := tf.Target(t, `
target: {name: example-staging, owner: security-team, environment: staging}
scope:
  - {value: "*.staging.example.test", type: wildcard, role: testable}
  - {value: "idp.example.test", type: hostname, role: supporting_only}
`)
	if a.ScopeHash() == c.ScopeHash() {
		t.Fatal("removing exclusions must change the hash")
	}
}

func TestManifestValidation(t *testing.T) {
	base := `
target: x
approver: a
requested_by: b
allowed_modes: [enumeration_only]
scope_hash: "sha256:0000000000000000000000000000000000000000000000000000000000000000"
max_rate_limit_rps: 1
`
	cases := map[string]string{
		"naive timestamp": base + "valid_from: \"2026-01-01T00:00:00\"\nvalid_until: \"2027-01-01T00:00:00Z\"\n",
		"reversed window": base + "valid_from: \"2027-01-01T00:00:00Z\"\nvalid_until: \"2026-01-01T00:00:00Z\"\n",
		"unknown mode":    strings.Replace(base, "enumeration_only", "yolo", 1) + "valid_from: \"2026-01-01T00:00:00Z\"\nvalid_until: \"2027-01-01T00:00:00Z\"\n",
	}
	for name, y := range cases {
		if _, _, err := target.ParseManifest([]byte(y)); err == nil {
			t.Errorf("%s: must be rejected", name)
		}
	}
	ok := base + "valid_from: \"2026-01-01T00:00:00+09:00\"\nvalid_until: \"2027-01-01T00:00:00Z\"\n"
	m, hash, err := target.ParseManifest([]byte(ok))
	if err != nil || !strings.HasPrefix(hash, "sha256:") || m.ValidFrom.Hour() != 15 {
		t.Fatalf("valid manifest rejected: %v %+v", err, m)
	}
}

func TestConfigDefaultsAreSafe(t *testing.T) {
	c, err := config.Load("")
	if err != nil {
		t.Fatal(err)
	}
	s := c.Safety
	if !s.RequireAuthorizationManifest || !s.RequireDNSTXTVerification || s.LabMode || s.AllowPrivateNetworks ||
		s.AllowStateChangingTests || c.UI.BindHost != "127.0.0.1" || c.Egress.TLSInterception {
		t.Fatalf("unsafe defaults: %+v", c)
	}
}

func TestConfigRejectsUnsafeValues(t *testing.T) {
	for _, y := range []string{
		"safety: {allow_private_networks: true}",
		"ui: {bind_host: 0.0.0.0}",
		"egress: {tls_interception: true}",
		"scan: {max_workers: 1000}",
		"scan: {global_rate_limit_rps: 1, per_host_rate_limit_rps: 2}",
		"unknown_section: {}",
		"scan: {default_mode: yolo}",
	} {
		if _, err := config.Parse([]byte(y)); err == nil {
			t.Errorf("%q must be rejected", y)
		}
	}
}
