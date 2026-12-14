package snapshot_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/T3pp31/AgentRedTeaming/internal/authz"
	"github.com/T3pp31/AgentRedTeaming/internal/config"
	"github.com/T3pp31/AgentRedTeaming/internal/enums"
	"github.com/T3pp31/AgentRedTeaming/internal/snapshot"
	tf "github.com/T3pp31/AgentRedTeaming/internal/testfixture"
)

func TestBuildRequiresSuccessfulAuthorization(t *testing.T) {
	tg := tf.Target(t, "")
	in := snapshot.BuildInput{ScanID: "s", Target: tg, Manifest: tf.Manifest(tg, tf.ManifestOpts{}),
		Config: config.Default(), Mode: enums.ModeAuthenticated, Now: tf.Now}
	if _, err := snapshot.Build(in); err == nil {
		t.Fatal("a failed / absent authorization result must not yield a snapshot")
	}
	in.Authorization = authz.Result{OK: true} // no manifest hash
	if _, err := snapshot.Build(in); err == nil {
		t.Fatal("authorization without a manifest hash must not yield a snapshot")
	}
}

func TestAlwaysProhibitedCannotBeRemovedAndManifestCanAdd(t *testing.T) {
	s := tf.Snapshot(t, tf.SnapshotOpts{Manifest: tf.ManifestOpts{ProhibitedActions: []enums.ActionClass{enums.ActionStateChange}}})
	has := map[enums.ActionClass]bool{}
	for _, a := range s.ProhibitedActions {
		has[a] = true
	}
	for _, a := range snapshot.AlwaysProhibited {
		if !has[a] {
			t.Errorf("%s must always be prohibited", a)
		}
	}
	if !has[enums.ActionStateChange] {
		t.Error("manifest prohibitions must be added")
	}
}

func TestSnapshotExposesOnlyCredentialLabels(t *testing.T) {
	s := tf.Snapshot(t, tf.SnapshotOpts{})
	b, _ := json.Marshal(s)
	for _, leak := range []string{"ADMIN_A_PW", "MEMBER_B_PW", "secret_ref", "env:"} {
		if strings.Contains(string(b), leak) {
			t.Errorf("snapshot must not carry secret references (%q)", leak)
		}
	}
	if len(s.Credentials) != 2 || s.Credentials[0].Name != "admin-a" || s.Credentials[0].Tenant != "tenant-a" {
		t.Fatalf("labels: %+v", s.Credentials)
	}
}

func TestAmendmentDoesNotMutateParent(t *testing.T) {
	s := tf.Snapshot(t, tf.SnapshotOpts{})
	before := s.Hash()
	if _, err := s.AmendWithSupportingHost(tf.Target(t, `
target: {name: x, owner: o, environment: staging}
scope:
  - {value: a.example.test, type: hostname, role: testable}
  - {value: cdn.example.net, type: hostname, role: supporting_only}
`).Scope[1], "operator", "CDN"); err != nil {
		t.Fatal(err)
	}
	if s.Hash() != before || len(s.Amendments) != 0 {
		t.Fatal("parent snapshot must stay unchanged")
	}
	if _, err := s.AmendWithSupportingHost(s.Scope[1], "operator", "dup"); err == nil {
		t.Error("duplicate host must be rejected")
	}
	if _, err := s.AmendWithSupportingHost(tf.Target(t, `
target: {name: x, owner: o, environment: staging}
scope:
  - {value: a.example.test, type: hostname, role: testable}
  - {value: cdn2.example.net, type: hostname, role: supporting_only}
`).Scope[1], " ", "r"); err == nil {
		t.Error("approver is required")
	}
}

func TestMatcherOptionsCarryInternalNetworks(t *testing.T) {
	c := config.Default()
	c.Egress.InternalNetworkCIDRs = []string{"172.28.0.0/24"}
	if o := snapshot.MatcherOptions(c); len(o.InternalNetworkCIDRs) != 1 || len(o.ProtectedEndpoints) == 0 {
		t.Fatalf("%+v", o)
	}
	s := tf.Snapshot(t, tf.SnapshotOpts{Config: &c})
	if len(s.InternalNetworkCIDRs) != 1 {
		t.Fatal("snapshot must record the internal networks")
	}
}
