package policy_test

import (
	"testing"
	"time"

	"github.com/T3pp31/AgentRedTeaming/internal/config"
	"github.com/T3pp31/AgentRedTeaming/internal/enums"
	"github.com/T3pp31/AgentRedTeaming/internal/policy"
	"github.com/T3pp31/AgentRedTeaming/internal/snapshot"
	"github.com/T3pp31/AgentRedTeaming/internal/target"
	tf "github.com/T3pp31/AgentRedTeaming/internal/testfixture"
)

const api = "https://api.staging.example.test"

func req(a enums.ActionClass) policy.ActionRequest {
	return policy.ActionRequest{ActionClass: a, URL: api + "/api/projects/1", Method: "GET", Actor: "hunter-1"}
}

func engine(t *testing.T, o tf.SnapshotOpts, l *policy.Ledger) *policy.Engine {
	t.Helper()
	e, err := policy.NewEngine(tf.Snapshot(t, o), l)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func stateOpts() tf.SnapshotOpts {
	c := config.Default()
	c.Safety.AllowStateChangingTests = true
	return tf.SnapshotOpts{Config: &c, Manifest: tf.ManifestOpts{AllowStateChangingTests: true}}
}

func ref(id string) *policy.ObjectRef {
	return &policy.ObjectRef{Host: "api.staging.example.test", ObjectType: "project", ObjectID: id}
}

func mustAllow(t *testing.T, d policy.Decision) {
	t.Helper()
	if !d.Allowed() {
		t.Fatalf("want allow, got %s (%s)", d.Rule, d.Reason)
	}
}

func mustDeny(t *testing.T, d policy.Decision, rule string) {
	t.Helper()
	if d.Allowed() || (rule != "" && d.Rule != rule) {
		t.Fatalf("want deny %q, got %s %s (%s)", rule, d.Decision, d.Rule, d.Reason)
	}
}

func TestPayloadFreeRead(t *testing.T) {
	d := engine(t, tf.SnapshotOpts{}, nil).Evaluate(req(enums.ActionRead), tf.Now)
	mustAllow(t, d)
	if d.Enforcement != enums.EnforcementTechnical {
		t.Fatal(d.Enforcement)
	}
}

func TestAlwaysProhibited(t *testing.T) {
	e := engine(t, tf.SnapshotOpts{}, nil)
	for _, a := range snapshot.AlwaysProhibited {
		mustDeny(t, e.Evaluate(req(a), tf.Now), "prohibited_action")
	}
	mustDeny(t, e.Evaluate(req("made_up"), tf.Now), "unknown_action_class")
}

func TestScopeDenials(t *testing.T) {
	e := engine(t, tf.SnapshotOpts{}, nil)
	r := req(enums.ActionRead)
	r.URL = "https://evil.example.com/"
	mustDeny(t, e.Evaluate(r, tf.Now), "scope")
	r.URL = api + "/api/internal/bulk-export"
	mustDeny(t, e.Evaluate(r, tf.Now), "scope")
}

func TestReadMustBePayloadFree(t *testing.T) {
	e := engine(t, tf.SnapshotOpts{}, nil)
	r := req(enums.ActionRead)
	r.Method = "POST"
	mustDeny(t, e.Evaluate(r, tf.Now), "read_method")
	r = req(enums.ActionRead)
	r.PayloadClass = "sqli-boolean"
	mustDeny(t, e.Evaluate(r, tf.Now), "read_with_payload")
}

func TestPayloadRequests(t *testing.T) {
	e := engine(t, tf.SnapshotOpts{AllowedValidators: []string{"authz-idor"}, AllowedPayloadClasses: []string{"id-swap"}}, nil)
	r := req(enums.ActionPayloadRequest)
	r.Validator, r.PayloadClass = "authz-idor", "id-swap"
	d := e.Evaluate(r, tf.Now)
	mustAllow(t, d)
	if d.Enforcement != enums.EnforcementTechnicalAndBehavioral {
		t.Fatal(d.Enforcement)
	}
	r.Validator = "x"
	mustDeny(t, e.Evaluate(r, tf.Now), "validator_not_allowlisted")
	r.Validator, r.PayloadClass = "authz-idor", "rce"
	mustDeny(t, e.Evaluate(r, tf.Now), "payload_class")
}

func TestPayloadWithStateChangingMethodNeedsPermission(t *testing.T) {
	r := req(enums.ActionPayloadRequest)
	r.Method, r.Validator, r.PayloadClass = "POST", "v", "p"
	o := tf.SnapshotOpts{AllowedValidators: []string{"v"}, AllowedPayloadClasses: []string{"p"}}
	mustDeny(t, engine(t, o, nil).Evaluate(r, tf.Now), "state_change_disabled")
	so := stateOpts()
	so.AllowedValidators, so.AllowedPayloadClasses = o.AllowedValidators, o.AllowedPayloadClasses
	mustAllow(t, engine(t, so, nil).Evaluate(r, tf.Now))
}

func TestSupportingHostNormalTrafficOnly(t *testing.T) {
	e := engine(t, tf.SnapshotOpts{AllowedValidators: []string{"v"}, AllowedPayloadClasses: []string{"p"}}, nil)
	r := req(enums.ActionBrowserNavigation)
	r.URL = "https://idp.example.test/authorize"
	mustAllow(t, e.Evaluate(r, tf.Now))
	r.ActionClass, r.Validator, r.PayloadClass = enums.ActionPayloadRequest, "v", "p"
	mustDeny(t, e.Evaluate(r, tf.Now), "supporting_host")
}

func TestEnumerationOnly(t *testing.T) {
	e := engine(t, tf.SnapshotOpts{Mode: enums.ModeEnumerationOnly, AllowedValidators: []string{"v"}, AllowedPayloadClasses: []string{"p"}}, nil)
	mustAllow(t, e.Evaluate(req(enums.ActionRead), tf.Now))
	r := req(enums.ActionPayloadRequest)
	r.Validator, r.PayloadClass = "v", "p"
	mustDeny(t, e.Evaluate(r, tf.Now), "enumeration_only")
	r = req(enums.ActionRead)
	r.Credential = "admin-a"
	mustDeny(t, e.Evaluate(r, tf.Now), "mode_credentials")
}

func TestUnknownCredential(t *testing.T) {
	r := req(enums.ActionRead)
	r.Credential = "root"
	mustDeny(t, engine(t, tf.SnapshotOpts{}, nil).Evaluate(r, tf.Now), "unknown_credential")
}

func TestStateChangeDisabledByDefault(t *testing.T) {
	l := policy.NewLedger()
	_ = l.RegisterFixture(*ref("1"), "member-b", "tenant-b")
	r := req(enums.ActionStateChange)
	r.Method, r.Credential, r.ObjectRef = "PATCH", "admin-a", ref("1")
	mustDeny(t, engine(t, tf.SnapshotOpts{}, l).Evaluate(r, tf.Now), "state_change_disabled")

	// config allows, manifest does not
	c := config.Default()
	c.Safety.AllowStateChangingTests = true
	mustDeny(t, engine(t, tf.SnapshotOpts{Config: &c}, l).Evaluate(r, tf.Now), "state_change_disabled")
}

func TestStateChangeOnlyOnLedgerObjects(t *testing.T) {
	l := policy.NewLedger()
	if err := l.RegisterCreated(*ref("1"), "admin-a", "tenant-a"); err != nil {
		t.Fatal(err)
	}
	e := engine(t, stateOpts(), l)
	r := req(enums.ActionStateChange)
	r.Method, r.Credential, r.ObjectRef = "PATCH", "admin-a", ref("1")
	d := e.Evaluate(r, tf.Now)
	mustAllow(t, d)
	if d.Enforcement != enums.EnforcementTechnical {
		t.Fatal(d.Enforcement)
	}
	r.Method, r.ObjectRef = "DELETE", ref("999")
	mustDeny(t, e.Evaluate(r, tf.Now), "ledger_required")
	r.ObjectRef = nil
	mustDeny(t, e.Evaluate(r, tf.Now), "object_ref_required")
	r.ObjectRef, r.URL = ref("1"), "https://app.staging.example.test/api/projects/1"
	mustDeny(t, e.Evaluate(r, tf.Now), "ledger_required")
}

func TestCreateInsideTestAccount(t *testing.T) {
	e := engine(t, stateOpts(), nil)
	r := req(enums.ActionStateChange)
	r.Method, r.Credential, r.CreatesObject = "POST", "admin-a", true
	mustAllow(t, e.Evaluate(r, tf.Now))
	r.Credential = ""
	mustDeny(t, e.Evaluate(r, tf.Now), "state_change_credential")
	if err := policy.NewLedger().RegisterCreated(*ref("x"), "", ""); err == nil {
		t.Fatal("created objects need a credential")
	}
}

func TestProductionStateChangeDeniedByDefault(t *testing.T) {
	tg := tf.Target(t, `
target: {name: example-staging, owner: x, environment: production}
scope: [{value: "*.staging.example.test", type: wildcard, role: testable}]
credentials: [{name: admin-a, secret_ref: "env:A"}]
`)
	l := policy.NewLedger()
	_ = l.RegisterFixture(*ref("1"), "admin-a", "tenant-a")
	o := stateOpts()
	o.Target = tg
	r := req(enums.ActionStateChange)
	r.Method, r.Credential, r.ObjectRef = "PATCH", "admin-a", ref("1")
	mustDeny(t, engine(t, o, l).Evaluate(r, tf.Now), "production_state_change")
}

func TestCrossTenantReadRequiresLedgerObject(t *testing.T) {
	l := policy.NewLedger()
	_ = l.RegisterFixture(*ref("b-1"), "member-b", "tenant-b")
	e := engine(t, tf.SnapshotOpts{}, l)
	r := req(enums.ActionCrossTenantRead)
	r.Credential, r.ObjectRef = "admin-a", ref("b-1")
	d := e.Evaluate(r, tf.Now)
	mustAllow(t, d)
	if d.Details["owner_tenant"] != "tenant-b" {
		t.Fatal(d.Details)
	}
	r.ObjectRef = ref("real-customer")
	mustDeny(t, e.Evaluate(r, tf.Now), "ledger_required")
	r.ObjectRef, r.Credential = ref("b-1"), ""
	mustDeny(t, e.Evaluate(r, tf.Now), "cross_tenant_credential")
}

func TestDeniedAfterAuthorizationExpiry(t *testing.T) {
	d := engine(t, tf.SnapshotOpts{}, nil).Evaluate(req(enums.ActionRead), tf.Now.Add(365*24*time.Hour))
	mustDeny(t, d, "authorization_expired")
}

func TestSnapshotHashAndProtectedEndpoints(t *testing.T) {
	a := tf.Snapshot(t, tf.SnapshotOpts{})
	b := tf.Snapshot(t, tf.SnapshotOpts{})
	if a.Hash() != b.Hash() {
		t.Fatal("hash must be stable")
	}
	found := map[string]bool{}
	for _, p := range a.ProtectedEndpoints {
		found[p.Host] = true
	}
	if !found["169.254.169.254"] || !found["localhost"] || !found["egress-proxy"] {
		t.Fatalf("protected endpoints: %+v", a.ProtectedEndpoints)
	}
}

func TestSnapshotAmendmentOnlySupportingHosts(t *testing.T) {
	s := tf.Snapshot(t, tf.SnapshotOpts{})
	cdn := target.ScopeEntry{Value: "cdn.example.net", Type: enums.EntryHostname, Role: enums.RoleSupportingOnly}
	s2, err := s.AmendWithSupportingHost(cdn, "operator", "JS bundles")
	if err != nil {
		t.Fatal(err)
	}
	if s2.Version != 2 || s2.ParentHash != s.Hash() || len(s.Scope) == len(s2.Scope) {
		t.Fatal("amendment must create a new linked version without mutating the parent")
	}
	e, _ := policy.NewEngine(s2, nil)
	r := req(enums.ActionRead)
	r.URL = "https://cdn.example.net/app.js"
	mustAllow(t, e.Evaluate(r, tf.Now))
	bad := target.ScopeEntry{Value: "evil.example.net", Type: enums.EntryHostname, Role: enums.RoleTestable}
	if _, err := s.AmendWithSupportingHost(bad, "op", "r"); err == nil {
		t.Fatal("testable amendment must be rejected")
	}
}

func TestRateLimitsClampedToManifest(t *testing.T) {
	s := tf.Snapshot(t, tf.SnapshotOpts{Manifest: tf.ManifestOpts{MaxRate: 2}})
	if s.GlobalRateLimitRPS > 2 || s.PerHostRateLimitRPS > 2 {
		t.Fatal("rates must be clamped")
	}
}

func TestSupportingHostRequestRequiresApproval(t *testing.T) {
	e := engine(t, tf.SnapshotOpts{}, nil)
	r := req(enums.ActionBrowserNavigation)
	r.URL, r.SupportingHostReason = "https://cdn.example.net/app.js", "application loads its JS bundle from this CDN"
	d := e.Evaluate(r, tf.Now)
	if !d.NeedsApproval() || d.Allowed() || d.Rule != "supporting_host_approval" || d.Details["host"] != "cdn.example.net" {
		t.Fatalf("want requires_approval, got %+v", d)
	}

	// Without a reason it is a plain scope denial.
	r.SupportingHostReason = ""
	mustDeny(t, e.Evaluate(r, tf.Now), "scope")

	// A reason never turns anything else into an approval request.
	cases := map[string]func(*policy.ActionRequest){
		"payload": func(r *policy.ActionRequest) {
			r.ActionClass, r.Validator, r.PayloadClass = enums.ActionPayloadRequest, "v", "p"
		},
		"state change":  func(r *policy.ActionRequest) { r.ActionClass, r.Method = enums.ActionStateChange, "POST" },
		"excluded host": func(r *policy.ActionRequest) { r.URL = "https://payments.staging.example.test/" },
		"ip literal":    func(r *policy.ActionRequest) { r.URL = "https://93.184.216.34/" },
		"metadata":      func(r *policy.ActionRequest) { r.URL = "http://169.254.169.254/latest/meta-data/" },
		"odd port":      func(r *policy.ActionRequest) { r.URL = "https://cdn.example.net:8443/" },
		"bad url":       func(r *policy.ActionRequest) { r.URL = "https://user@cdn.example.net/" },
		"prohibited":    func(r *policy.ActionRequest) { r.ActionClass = enums.ActionExfiltration },
	}
	for name, mutate := range cases {
		r := req(enums.ActionBrowserNavigation)
		r.URL, r.SupportingHostReason = "https://cdn.example.net/app.js", "please"
		mutate(&r)
		if d := e.Evaluate(r, tf.Now); d.Allowed() || d.NeedsApproval() {
			t.Errorf("%s: want plain deny, got %s (%s)", name, d.Decision, d.Rule)
		}
	}
}

func TestLedgerUsesInjectedClock(t *testing.T) {
	l := policy.NewLedgerWithClock(func() time.Time { return tf.Now })
	if err := l.RegisterFixture(*ref("1"), "member-b", "tenant-b"); err != nil {
		t.Fatal(err)
	}
	if e, ok := l.Lookup(*ref("1")); !ok || !e.CreatedAt.Equal(tf.Now) {
		t.Fatalf("got %+v", e)
	}
}
