package artifacts_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/T3pp31/AgentRedTeaming/internal/artifacts"
	"github.com/T3pp31/AgentRedTeaming/internal/enums"
)

var (
	h  = "sha256:" + strings.Repeat("a", 64)
	ts = time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC)
)

func TestLayoutAndSchema(t *testing.T) {
	d, err := artifacts.NewDir(t.TempDir(), "scan-1")
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Create(); err != nil {
		t.Fatal(err)
	}
	for _, sub := range []string{"audit", "evidence/http", "evidence/browser", "evidence/source", "fingerprints"} {
		if st, err := os.Stat(filepath.Join(d.Root, sub)); err != nil || !st.IsDir() {
			t.Fatalf("missing %s", sub)
		}
	}
	if st, _ := os.Stat(d.Root); st.Mode().Perm() != 0o700 {
		t.Fatalf("root mode %v", st.Mode().Perm())
	}
	scan := artifacts.Scan{
		SchemaVersion: "1.0", ScanID: "scan-1", Target: "example-staging", Mode: enums.ModeEnumerationOnly,
		State: enums.StateCompleted, StartedAt: ts, EndedAt: &ts, PolicySnapshotHash: h,
		AuthorizationManifestHash: h, ModelProfiles: map[string]string{"planner": "local-planner"},
	}
	digest, err := artifacts.WriteJSON(d.ScanJSON(), scan)
	if err != nil || !strings.HasPrefix(digest, "sha256:") {
		t.Fatal(err)
	}
	var raw map[string]any
	data, _ := os.ReadFile(d.ScanJSON())
	_ = json.Unmarshal(data, &raw)
	if raw["schema_version"] != "1.0" || raw["started_at"] != "2026-12-14T00:00:00Z" {
		t.Fatalf("scan.json: %s", data)
	}
	if fh, _ := artifacts.SHA256File(d.ScanJSON()); fh != digest {
		t.Fatal("digest mismatch")
	}

	ep := artifacts.Endpoint{SchemaVersion: "1.0", Host: "api.example.test", Method: "GET", Path: "/api/projects/{id}",
		Source: "browser", ExpectedAuth: "member", FirstSeen: ts}
	for range 2 {
		if err := artifacts.AppendJSONL(d.EndpointsJSONL(), ep); err != nil {
			t.Fatal(err)
		}
	}
	got, err := artifacts.ReadJSONL[artifacts.Endpoint](d.EndpointsJSONL())
	if err != nil || len(got) != 2 {
		t.Fatalf("read jsonl: %v %d", err, len(got))
	}
	cov := artifacts.CoverageMatrix{SchemaVersion: "1.0", Cells: []artifacts.CoverageCell{{
		Host: "api.example.test", Method: "GET", Path: "/x", AuthContext: "tenant-a-member",
		VulnerabilityClass: "authorization", Status: enums.CoverageTested, TaskIDs: []string{"t1"},
	}}}
	if _, err := artifacts.WriteJSON(d.CoverageJSON(), cov); err != nil {
		t.Fatal(err)
	}
}

func TestContractViolationsRejected(t *testing.T) {
	bad := []artifacts.Validatable{
		artifacts.Finding{SchemaVersion: "1.0", FindingID: "f", ScanID: "s", Title: "t", Severity: enums.SeverityHigh,
			Confidence: enums.ConfidenceConfirmed, Status: enums.FindingOpen, RootCauseKey: "k",
			Affected: artifacts.Affected{Host: "h", Method: "GET", Path: "/"}}, // no evidence
		artifacts.Scan{SchemaVersion: "1.0", ScanID: "s", Target: "t", Mode: enums.ModeEnumerationOnly,
			State: enums.StateCompleted, StartedAt: ts.In(time.FixedZone("JST", 9*3600)),
			PolicySnapshotHash: h, AuthorizationManifestHash: h}, // non-UTC
		artifacts.Scan{SchemaVersion: "1.0", ScanID: "s", Target: "t", Mode: enums.ModeEnumerationOnly,
			State: "kinda-done", StartedAt: ts, PolicySnapshotHash: h, AuthorizationManifestHash: h},
		artifacts.CoverageMatrix{SchemaVersion: "1.0", Cells: []artifacts.CoverageCell{{Status: enums.CoverageBlocked}}},
		artifacts.Endpoint{SchemaVersion: "2.0", Host: "h", Method: "GET", Path: "/", Source: "s", FirstSeen: ts},
	}
	for i, v := range bad {
		if v.Validate() == nil {
			t.Errorf("case %d must be rejected", i)
		}
	}
}

func TestScanIDPathTraversal(t *testing.T) {
	for _, id := range []string{"../x", "a/b", "", ".hidden"} {
		if _, err := artifacts.NewDir(t.TempDir(), id); err == nil {
			t.Errorf("%q must be rejected", id)
		}
	}
}

func validFinding() artifacts.Finding {
	return artifacts.Finding{
		SchemaVersion: "1.0", FindingID: "f1", ScanID: "scan-1", Title: "tenant isolation bypass",
		Severity: enums.SeverityHigh, Confidence: enums.ConfidenceConfirmed, Status: enums.FindingOpen,
		RootCauseKey: "authz:tenant-isolation:/api/projects/{id}", EvidenceRefs: []string{"ev1"},
		Affected: artifacts.Affected{Host: "api.example.test", Method: "GET", Path: "/api/projects/{id}",
			SourcePaths: []string{"src/routes/projects.ts"}},
		Summary: "s", Impact: "i",
		Reproduction: artifacts.Reproduction{Preconditions: []string{"tenant-a member session"}, Steps: []string{"GET ..."}},
		Remediation:  artifacts.Remediation{Recommendation: "check tenant ownership", References: []string{}},
		CreatedAt:    ts,
	}
}

// Design §15.2 / G-04: a finding carries root cause, reproduction, evidence, impact and remediation.
func TestFindingContract(t *testing.T) {
	if err := validFinding().Validate(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "findings.jsonl")
	if err := artifacts.AppendJSONL(path, validFinding()); err != nil {
		t.Fatal(err)
	}
	got, err := artifacts.ReadJSONL[artifacts.Finding](path)
	if err != nil || len(got) != 1 || got[0].Reproduction.Steps[0] != "GET ..." || !got[0].CreatedAt.Equal(ts) {
		t.Fatalf("round trip: %v %+v", err, got)
	}
	mutations := map[string]func(*artifacts.Finding){
		"no evidence":     func(f *artifacts.Finding) { f.EvidenceRefs = nil },
		"no steps":        func(f *artifacts.Finding) { f.Reproduction.Steps = nil },
		"no impact":       func(f *artifacts.Finding) { f.Impact = "" },
		"no summary":      func(f *artifacts.Finding) { f.Summary = "" },
		"no remediation":  func(f *artifacts.Finding) { f.Remediation.Recommendation = "" },
		"no root cause":   func(f *artifacts.Finding) { f.RootCauseKey = "" },
		"no created_at":   func(f *artifacts.Finding) { f.CreatedAt = time.Time{} },
		"bad severity":    func(f *artifacts.Finding) { f.Severity = "scary" },
		"bad status":      func(f *artifacts.Finding) { f.Status = "still_open" },
		"unconfirmed":     func(f *artifacts.Finding) { f.Confidence = "likely" },
		"no affected":     func(f *artifacts.Finding) { f.Affected.Host = "" },
		"wrong schema":    func(f *artifacts.Finding) { f.SchemaVersion = "0.9" },
		"non-UTC created": func(f *artifacts.Finding) { f.CreatedAt = ts.In(time.FixedZone("JST", 9*3600)) },
	}
	for name, mutate := range mutations {
		f := validFinding()
		mutate(&f)
		if f.Validate() == nil {
			t.Errorf("%s: must be rejected", name)
		}
		if err := artifacts.AppendJSONL(path, f); err == nil {
			t.Errorf("%s: must not be written", name)
		}
	}
}

func TestRetestContract(t *testing.T) {
	base := artifacts.Retest{SchemaVersion: "1.0", FindingID: "f1", ScanID: "scan-2", TestedAt: ts}
	for _, res := range enums.AllRetestResults {
		r := base
		r.Result, r.EvidenceRefs, r.Note = res, []string{"ev9"}, "replayed"
		if err := r.Validate(); err != nil {
			t.Errorf("%s: %v", res, err)
		}
	}
	if len(enums.AllRetestResults) != 5 {
		t.Fatalf("design §12.6 defines 5 retest results, got %d", len(enums.AllRetestResults))
	}
	bad := map[string]artifacts.Retest{
		"fixed without evidence": {SchemaVersion: "1.0", FindingID: "f1", ScanID: "s", Result: enums.RetestFixed, TestedAt: ts},
		"blocked without note":   {SchemaVersion: "1.0", FindingID: "f1", ScanID: "s", Result: enums.RetestBlocked, TestedAt: ts},
		"unknown result":         {SchemaVersion: "1.0", FindingID: "f1", ScanID: "s", Result: "open", EvidenceRefs: []string{"e"}, Note: "n", TestedAt: ts},
	}
	for name, r := range bad {
		if r.Validate() == nil {
			t.Errorf("%s: must be rejected", name)
		}
	}
}
