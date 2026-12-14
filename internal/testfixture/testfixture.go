// Package testfixture provides shared fixtures for unit tests. It must not be imported by
// production code.
package testfixture

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/T3pp31/AgentRedTeaming/internal/authz"
	"github.com/T3pp31/AgentRedTeaming/internal/config"
	"github.com/T3pp31/AgentRedTeaming/internal/enums"
	"github.com/T3pp31/AgentRedTeaming/internal/snapshot"
	"github.com/T3pp31/AgentRedTeaming/internal/target"
)

// Now is the fixed reference time used by tests instead of the wall clock.
var Now = time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)

// Token and ManifestHash are placeholder values for authorization tests.
const (
	Token        = "test-token-123"
	ManifestHash = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
)

// TargetYAML is the default staging target used by tests.
const TargetYAML = `
target:
  name: example-staging
  owner: security-team
  environment: staging
scope:
  - {value: "*.staging.example.test", type: wildcard, role: testable}
  - {value: "idp.example.test", type: hostname, role: supporting_only}
exclusions:
  - {value: payments.staging.example.test, type: hostname, reason: payments out of scope}
  - {value: /api/internal/bulk-export, type: path_prefix, host: api.staging.example.test, reason: bulk export out of scope}
credentials:
  - {name: admin-a, role: admin, tenant: tenant-a, secret_ref: "env:ADMIN_A_PW"}
  - {name: member-b, role: member, tenant: tenant-b, secret_ref: "env:MEMBER_B_PW"}
`

// Target parses yaml (or TargetYAML when empty) and fails the test on error.
func Target(t testing.TB, yaml string) *target.Target {
	t.Helper()
	if yaml == "" {
		yaml = TargetYAML
	}
	tg, err := target.ParseTarget([]byte(yaml))
	if err != nil {
		t.Fatalf("parse target: %v", err)
	}
	return tg
}

// ManifestOpts tweak the default manifest.
type ManifestOpts struct {
	ValidFrom, ValidUntil       time.Time
	AllowedModes                []enums.ScanMode
	ScopeHash                   string
	MaxRate                     float64
	Approver, RequestedBy       string
	AllowStateChangingTests     bool
	AllowProductionStateChanges bool
	IPEvidence                  []target.IPOwnershipEvidence
	ProhibitedActions           []enums.ActionClass
}

// Manifest returns a valid manifest for tg with optional overrides.
func Manifest(tg *target.Target, o ManifestOpts) *target.Manifest {
	m := &target.Manifest{
		Target:                      tg.Target.Name,
		Approver:                    "ciso@example.test",
		RequestedBy:                 "engineer@example.test",
		ValidFrom:                   target.Timestamp{Time: Now.Add(-24 * time.Hour)},
		ValidUntil:                  target.Timestamp{Time: Now.Add(30 * 24 * time.Hour)},
		AllowedModes:                []enums.ScanMode{enums.ModeEnumerationOnly, enums.ModeUnauthenticated, enums.ModeAuthenticated},
		ScopeHash:                   tg.ScopeHash(),
		MaxRateLimitRPS:             5,
		AllowStateChangingTests:     o.AllowStateChangingTests,
		AllowProductionStateChanges: o.AllowProductionStateChanges,
		IPOwnershipEvidence:         o.IPEvidence,
		ProhibitedActions:           o.ProhibitedActions,
	}
	if !o.ValidFrom.IsZero() {
		m.ValidFrom.Time = o.ValidFrom
	}
	if !o.ValidUntil.IsZero() {
		m.ValidUntil.Time = o.ValidUntil
	}
	if o.AllowedModes != nil {
		m.AllowedModes = o.AllowedModes
	}
	if o.ScopeHash != "" {
		m.ScopeHash = o.ScopeHash
	}
	if o.MaxRate != 0 {
		m.MaxRateLimitRPS = o.MaxRate
	}
	if o.Approver != "" {
		m.Approver = o.Approver
	}
	if o.RequestedBy != "" {
		m.RequestedBy = o.RequestedBy
	}
	return m
}

// FakeResolver is an in-memory TXT resolver. A nil record value simulates a lookup failure.
type FakeResolver struct {
	ID      string
	Records map[string][]string
	Queries []string
}

// Name implements authz.TXTResolver.
func (f *FakeResolver) Name() string { return f.ID }

// LookupTXT implements authz.TXTResolver and records the queried name.
func (f *FakeResolver) LookupTXT(_ context.Context, name string) ([]string, error) {
	f.Queries = append(f.Queries, name)
	v, ok := f.Records[name]
	if !ok {
		return []string{}, nil
	}
	if v == nil {
		return nil, fmt.Errorf("%w: simulated", authz.ErrLookupFailed)
	}
	return v, nil
}

// VerifiedResolvers returns two resolvers that both serve the expected TXT record.
func VerifiedResolvers() []authz.TXTResolver {
	rec := func() map[string][]string {
		return map[string][]string{"_agentredteam-verify.staging.example.test": {authz.ExpectedTXTValue(Token)}}
	}
	return []authz.TXTResolver{&FakeResolver{ID: "r1", Records: rec()}, &FakeResolver{ID: "r2", Records: rec()}}
}

// SnapshotOpts configure Snapshot.
type SnapshotOpts struct {
	Mode                  enums.ScanMode
	Target                *target.Target
	Config                *config.Config
	Manifest              ManifestOpts
	AllowedValidators     []string
	AllowedPayloadClasses []string
}

// Snapshot builds an authorized policy snapshot or fails the test.
func Snapshot(t testing.TB, o SnapshotOpts) snapshot.PolicySnapshot {
	t.Helper()
	if o.Mode == "" {
		o.Mode = enums.ModeAuthenticated
	}
	if o.Target == nil {
		o.Target = Target(t, "")
	}
	cfg := config.Default()
	if o.Config != nil {
		cfg = *o.Config
	}
	m := Manifest(o.Target, o.Manifest)
	res := authz.Verify(context.Background(), authz.Input{
		Target: o.Target, Manifest: m, ManifestHash: ManifestHash, Config: cfg, Mode: o.Mode,
		Resolvers: VerifiedResolvers(), DNSToken: Token,
	}, Now)
	if !res.OK {
		t.Fatalf("authorization failed: %s", strings.Join(res.Errors, "; "))
	}
	s, err := snapshot.Build(snapshot.BuildInput{
		ScanID: "scan-1", Target: o.Target, Manifest: m, Authorization: res, Config: cfg, Mode: o.Mode,
		AllowedPayloadClasses: o.AllowedPayloadClasses, AllowedValidators: o.AllowedValidators, Now: Now,
	})
	if err != nil {
		t.Fatalf("build snapshot: %v", err)
	}
	return s
}
