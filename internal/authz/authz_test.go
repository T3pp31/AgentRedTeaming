package authz_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/T3pp31/AgentRedTeaming/internal/authz"
	"github.com/T3pp31/AgentRedTeaming/internal/config"
	"github.com/T3pp31/AgentRedTeaming/internal/enums"
	"github.com/T3pp31/AgentRedTeaming/internal/target"
	tf "github.com/T3pp31/AgentRedTeaming/internal/testfixture"
)

type opts struct {
	target    *target.Target
	manifest  *target.Manifest
	noMan     bool
	cfg       *config.Config
	mode      enums.ScanMode
	resolvers []authz.TXTResolver
	noRes     bool
	token     *string
	now       time.Time
}

func verify(t *testing.T, o opts) authz.Result {
	t.Helper()
	if o.target == nil {
		o.target = tf.Target(t, "")
	}
	if o.manifest == nil && !o.noMan {
		o.manifest = tf.Manifest(o.target, tf.ManifestOpts{})
	}
	cfg := config.Default()
	if o.cfg != nil {
		cfg = *o.cfg
	}
	if o.mode == "" {
		o.mode = enums.ModeAuthenticated
	}
	if o.resolvers == nil && !o.noRes {
		o.resolvers = tf.VerifiedResolvers()
	}
	token := tf.Token
	if o.token != nil {
		token = *o.token
	}
	if o.now.IsZero() {
		o.now = tf.Now
	}
	return authz.Verify(context.Background(), authz.Input{
		Target: o.target, Manifest: o.manifest, ManifestHash: tf.ManifestHash, Config: cfg, Mode: o.mode,
		Resolvers: o.resolvers, DNSToken: token,
	}, o.now)
}

func hasErr(r authz.Result, sub string) bool {
	for _, e := range r.Errors {
		if strings.Contains(e, sub) {
			return true
		}
	}
	return false
}

func labCfg() *config.Config {
	c := config.Default()
	c.Safety.LabMode = true
	c.Safety.AllowPrivateNetworks = true
	return &c
}

func TestHappyPath(t *testing.T) {
	r := verify(t, opts{})
	if !r.OK {
		t.Fatal(r.Errors)
	}
	if len(r.DNSChecks) != 1 || r.DNSChecks[0].Domain != "staging.example.test" {
		t.Fatalf("dns checks: %+v", r.DNSChecks)
	}
}

func TestSupportingHostsDoNotNeedTXT(t *testing.T) {
	got := authz.VerificationDomains(tf.Target(t, ""))
	if len(got) != 1 || got[0] != "staging.example.test" {
		t.Fatal(got)
	}
}

func TestManifestRequired(t *testing.T) {
	if r := verify(t, opts{noMan: true}); r.OK || !hasErr(r, "required") {
		t.Fatal(r.Errors)
	}
}

func TestDNSFailures(t *testing.T) {
	good := map[string][]string{"_agentredteam-verify.staging.example.test": {authz.ExpectedTXTValue(tf.Token)}}
	failing := map[string][]string{"_agentredteam-verify.staging.example.test": nil}
	other := "other-token"
	cases := map[string]opts{
		"missing":          {resolvers: []authz.TXTResolver{&tf.FakeResolver{ID: "r1"}, &tf.FakeResolver{ID: "r2"}}},
		"disagree":         {resolvers: []authz.TXTResolver{&tf.FakeResolver{ID: "r1", Records: good}, &tf.FakeResolver{ID: "r2"}}},
		"lookup failed":    {resolvers: []authz.TXTResolver{&tf.FakeResolver{ID: "r1", Records: good}, &tf.FakeResolver{ID: "r2", Records: failing}}},
		"wrong token":      {token: &other},
		"no resolvers":     {resolvers: []authz.TXTResolver{}, noRes: true},
		"single resolver":  {resolvers: []authz.TXTResolver{&tf.FakeResolver{ID: "r1", Records: good}}},
		"same resolver x2": {resolvers: []authz.TXTResolver{&tf.FakeResolver{ID: "r1", Records: good}, &tf.FakeResolver{ID: "r1", Records: good}}},
		"token not issued": {token: new(string)},
	}
	for name, o := range cases {
		if r := verify(t, o); r.OK {
			t.Errorf("%s: must fail", name)
		}
	}
	r := verify(t, cases["lookup failed"])
	if !hasErr(r, "lookup_failed") {
		t.Errorf("want lookup_failed, got %v", r.Errors)
	}
	if r := verify(t, cases["single resolver"]); !hasErr(r, "at least 2 distinct resolvers") {
		t.Errorf("single resolver must be rejected explicitly, got %v", r.Errors)
	}
}

func TestExpiryAndWindow(t *testing.T) {
	tg := tf.Target(t, "")
	r := verify(t, opts{target: tg, manifest: tf.Manifest(tg, tf.ManifestOpts{
		ValidFrom: tf.Now.Add(-48 * time.Hour), ValidUntil: tf.Now.Add(-time.Second)})})
	if r.OK || !r.Expired {
		t.Fatal("expired manifest must fail with Expired")
	}
	r = verify(t, opts{target: tg, manifest: tf.Manifest(tg, tf.ManifestOpts{ValidFrom: tf.Now.Add(time.Hour)})})
	if r.OK || r.Expired {
		t.Fatal("not-yet-valid manifest must fail without Expired")
	}
}

func TestModeNotAllowed(t *testing.T) {
	tg := tf.Target(t, "")
	m := tf.Manifest(tg, tf.ManifestOpts{AllowedModes: []enums.ScanMode{enums.ModeEnumerationOnly}})
	if verify(t, opts{target: tg, manifest: m}).OK {
		t.Fatal("authenticated mode must be rejected")
	}
}

func TestScopeHashMismatchAfterEdit(t *testing.T) {
	orig := tf.Target(t, "")
	m := tf.Manifest(orig, tf.ManifestOpts{})
	edited := tf.Target(t, `
target: {name: example-staging, owner: security-team, environment: staging}
scope:
  - {value: "*.staging.example.test", type: wildcard, role: testable}
`)
	if r := verify(t, opts{target: edited, manifest: m}); r.OK || !hasErr(r, "scope_hash") {
		t.Fatal(r.Errors)
	}
}

func TestRateLimitAboveManifest(t *testing.T) {
	c := config.Default()
	c.Scan.GlobalRateLimitRPS = 10
	if verify(t, opts{cfg: &c}).OK {
		t.Fatal("rate above manifest must fail")
	}
}

func TestSelfAttestedFlagged(t *testing.T) {
	tg := tf.Target(t, "")
	r := verify(t, opts{target: tg, manifest: tf.Manifest(tg, tf.ManifestOpts{Approver: "me@example.test", RequestedBy: "ME@example.test"})})
	if !r.OK || !r.SelfAttested || len(r.Warnings) == 0 {
		t.Fatalf("%+v", r)
	}
}

func TestPrivateEntryRequiresLabMode(t *testing.T) {
	tg := tf.Target(t, `
target: {name: x, owner: o, environment: staging}
scope: [{value: 10.0.0.0/24, type: cidr, role: testable}]
`)
	if r := verify(t, opts{target: tg}); r.OK || !hasErr(r, "lab_mode") {
		t.Fatal(r.Errors)
	}
}

func TestLabModeRejectsPublicAndWildcards(t *testing.T) {
	tg := tf.Target(t, `
target: {name: x, owner: o, environment: lab}
scope:
  - {value: 10.0.0.0/24, type: cidr, role: testable}
  - {value: 93.184.216.34, type: ip, role: testable}
`)
	if verify(t, opts{target: tg, cfg: labCfg()}).OK {
		t.Fatal("public entry in lab mode must fail")
	}
	if verify(t, opts{cfg: labCfg()}).OK {
		t.Fatal("wildcard in lab mode must fail")
	}
}

func TestLabModeHappyPathWithoutDNS(t *testing.T) {
	tg := tf.Target(t, `
target: {name: lab, owner: me, environment: lab}
scope:
  - {value: 172.30.0.0/24, type: cidr, role: testable}
  - {value: lab-app, type: hostname, role: testable}
`)
	empty := ""
	if r := verify(t, opts{target: tg, cfg: labCfg(), noRes: true, resolvers: []authz.TXTResolver{}, token: &empty}); !r.OK {
		t.Fatal(r.Errors)
	}
}

func TestPublicIPNeedsOwnershipEvidence(t *testing.T) {
	tg := tf.Target(t, `
target: {name: x, owner: o, environment: staging}
scope: [{value: 93.184.216.0/24, type: cidr, role: testable}]
`)
	if verify(t, opts{target: tg}).OK {
		t.Fatal("missing evidence must fail")
	}
	m := tf.Manifest(tg, tf.ManifestOpts{IPEvidence: []target.IPOwnershipEvidence{
		{Entry: "93.184.216.0/23", Method: "rdap", Reference: "NET-93-184-216", VerifiedBy: "netops"},
	}})
	if r := verify(t, opts{target: tg, manifest: m}); !r.OK {
		t.Fatal(r.Errors)
	}
}

func TestMonitor(t *testing.T) {
	tg := tf.Target(t, "")
	in := authz.Input{
		Target: tg, Manifest: tf.Manifest(tg, tf.ManifestOpts{ValidUntil: tf.Now.Add(10 * time.Minute)}),
		ManifestHash: tf.ManifestHash, Config: config.Default(), Mode: enums.ModeAuthenticated,
		Resolvers: tf.VerifiedResolvers(), DNSToken: tf.Token,
	}
	mon := authz.NewMonitor(in)
	ctx := context.Background()
	if out := mon.Recheck(ctx, tf.Now); out.Action != authz.MonitorContinue {
		t.Fatal(out.Result.Errors)
	}
	out := mon.Recheck(ctx, tf.Now.Add(11*time.Minute))
	if out.Action != authz.MonitorPause || out.Resumable {
		t.Fatal("expiry must pause non-resumably")
	}

	rec := func() map[string][]string {
		return map[string][]string{"_agentredteam-verify.staging.example.test": {authz.ExpectedTXTValue(tf.Token)}}
	}
	res := &tf.FakeResolver{ID: "r1", Records: rec()}
	in.Manifest = tf.Manifest(tg, tf.ManifestOpts{})
	in.Resolvers = []authz.TXTResolver{res, &tf.FakeResolver{ID: "r2", Records: rec()}}
	mon = authz.NewMonitor(in)
	if mon.Recheck(ctx, tf.Now).Action != authz.MonitorContinue {
		t.Fatal("should continue")
	}
	delete(res.Records, "_agentredteam-verify.staging.example.test")
	out = mon.Recheck(ctx, tf.Now)
	if out.Action != authz.MonitorPause || !out.Resumable {
		t.Fatal("TXT removal must pause resumably")
	}
}
