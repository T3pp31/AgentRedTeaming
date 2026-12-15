package db_test

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/T3pp31/AgentRedTeaming/internal/db"
	"github.com/T3pp31/AgentRedTeaming/internal/enums"
	tf "github.com/T3pp31/AgentRedTeaming/internal/testfixture"
)

func newScanDB(t *testing.T) (*sql.DB, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "t.db")
	conn, err := db.Init(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	ctx := context.Background()
	id, err := db.UpsertTarget(ctx, conn, tf.Target(t, `
target: {name: lab, owner: me, environment: lab}
scope:
  - {value: 127.0.0.1, type: ip, role: testable}
`), tf.Now)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.CreateScan(ctx, conn, "scan-1", id, enums.ModeEnumerationOnly, t.TempDir(), tf.Now); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveHostResult(ctx, conn, "scan-1", "", db.HostResult{Hostname: "127.0.0.1", Kind: "answering",
		Endpoints: []db.EndpointRow{{Host: "127.0.0.1:80", Method: "GET", Path: "/a/{id}", Source: "html_link"},
			{Host: "127.0.0.1:80", Method: "GET", Path: "/b", Source: "js"}},
		Responses: []db.ResponseRow{{Host: "127.0.0.1:80", Method: "GET", Path: "/a/{id}", Status: 200},
			{Host: "127.0.0.1:80", Method: "GET", Path: "/a/{id}", Status: 500},
			{Host: "127.0.0.1:80", Method: "GET", Path: "/a/{id}", Status: 404},
			{Host: "127.0.0.1:80", Method: "GET", Path: "/unknown", Status: 200}},
	}, tf.Now); err != nil {
		t.Fatal(err)
	}
	return conn, path
}

func TestEndpointResponsesKeepTheWorstStatus(t *testing.T) {
	conn, _ := newScanDB(t)
	ctx := context.Background()
	eps, err := db.ListEndpoints(ctx, conn, "scan-1", db.EndpointFilter{Sort: "status"}, 10)
	if err != nil || len(eps) != 2 {
		t.Fatalf("%v %v", eps, err)
	}
	if eps[0].Path != "/a/{id}" || eps[0].Status != 500 || eps[1].Status != 0 {
		t.Fatalf("statuses: %+v", eps)
	}
	resp, err := db.EndpointResponses(ctx, conn, "scan-1")
	if err != nil || resp[eps[0].ID][db.UnauthenticatedContext] != 500 || len(resp) != 1 {
		t.Fatalf("responses: %v %v", resp, err)
	}
	// Coverage aggregation and filter.
	if err := db.InitCoverage(ctx, conn, "scan-1", db.UnauthenticatedContext, []string{"injection", "authorization"}, enums.CoverageOpen, ""); err != nil {
		t.Fatal(err)
	}
	if err := db.BlockCoverage(ctx, conn, "scan-1", eps[1].ID, "excluded"); err != nil {
		t.Fatal(err)
	}
	blocked, _ := db.ListEndpoints(ctx, conn, "scan-1", db.EndpointFilter{Coverage: enums.CoverageBlocked}, 10)
	if len(blocked) != 1 || blocked[0].Path != "/b" || blocked[0].Coverage != enums.CoverageBlocked {
		t.Fatalf("blocked filter: %+v", blocked)
	}
	byCov, _ := db.ListEndpoints(ctx, conn, "scan-1", db.EndpointFilter{Sort: "coverage"}, 10)
	if byCov[0].Path != "/b" {
		t.Fatalf("coverage sort must put blocked before open: %+v", byCov)
	}
	counts, err := db.CoverageByContext(ctx, conn, "scan-1")
	if err != nil || len(counts) != 4 {
		t.Fatalf("matrix counts: %+v %v", counts, err)
	}
	// Unknown sort keys fall back to the default order instead of reaching the query.
	if _, err := db.ListEndpoints(ctx, conn, "scan-1", db.EndpointFilter{Sort: "1; DROP TABLE endpoints"}, 10); err != nil {
		t.Fatal(err)
	}
}

func TestFindingsNeedEvidence(t *testing.T) {
	conn, _ := newScanDB(t)
	ctx := context.Background()
	f := db.FindingRow{ID: "f1", ScanID: "scan-1", RootCauseKey: "k", Title: "t", Severity: enums.SeverityLow,
		Confidence: enums.ConfidenceConfirmed, Status: enums.FindingOpen}
	if err := db.InsertFinding(ctx, conn, f, nil, tf.Now); err == nil {
		t.Fatal("a finding without evidence must be refused")
	}
	for _, bad := range []string{"", "/etc/passwd", "evidence/../scan.json", "scan.json", `evidence\x.json`, "evidence//x", "evidence/./x"} {
		if err := db.InsertFinding(ctx, conn, f, []db.EvidenceRow{{ID: "e", Kind: "http_transcript", Path: bad, SHA256: "s"}}, tf.Now); err == nil {
			t.Errorf("evidence path %q must be refused", bad)
		}
	}
	ev := db.EvidenceRow{ID: "e1", Kind: "http_transcript", Path: "evidence/http/e1.json", SHA256: "sha256:1", Redacted: true, Summary: "s"}
	f.Reproduction = db.Reproduction{Steps: []string{"GET /a/1"}}
	f.VerifierVerdict = enums.VerdictConfirmed
	if err := db.InsertFinding(ctx, conn, f, []db.EvidenceRow{ev}, tf.Now); err != nil {
		t.Fatal(err)
	}
	got, evs, err := db.GetFinding(ctx, conn, "scan-1", "f1")
	if err != nil || got.Title != "t" || len(evs) != 1 || !evs[0].Redacted || got.Reproduction.Steps[0] != "GET /a/1" ||
		got.VerifierVerdict != enums.VerdictConfirmed || got.SourceRefs == nil {
		t.Fatalf("%+v %+v %v", got, evs, err)
	}
	if _, _, err := db.GetFinding(ctx, conn, "other-scan", "f1"); !errors.Is(err, db.ErrFindingNotFound) {
		t.Errorf("a finding must only be reachable through its scan: %v", err)
	}
	if err := db.SetFindingStatus(ctx, conn, "scan-1", "f1", enums.FindingFixed, tf.Now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := db.SetFindingStatus(ctx, conn, "scan-1", "f1", "deleted", tf.Now); err == nil {
		t.Error("unknown finding status must be refused")
	}
	if err := db.SetFindingStatus(ctx, conn, "scan-1", "nope", enums.FindingFixed, tf.Now); !errors.Is(err, db.ErrFindingNotFound) {
		t.Errorf("missing finding: %v", err)
	}
	list, _ := db.ListFindings(ctx, conn, "scan-1")
	if n, _ := db.CountFindings(ctx, conn, "scan-1"); n != 1 || len(list) != 1 || list[0].Status != enums.FindingFixed {
		t.Fatalf("list: %+v", list)
	}
}

func TestSchemaMigratesFromVersion3(t *testing.T) {
	conn, path := newScanDB(t)
	// Turn the database back into version 3: drop the columns version 4 added.
	for _, stmt := range []string{
		"ALTER TABLE findings DROP COLUMN vuln_class", "ALTER TABLE findings DROP COLUMN validator",
		"ALTER TABLE findings DROP COLUMN auth_context", "ALTER TABLE findings DROP COLUMN endpoint_id",
		"ALTER TABLE findings DROP COLUMN affected_host", "ALTER TABLE findings DROP COLUMN affected_method",
		"ALTER TABLE findings DROP COLUMN affected_path", "ALTER TABLE findings DROP COLUMN reproduction_json",
		"ALTER TABLE findings DROP COLUMN verifier_verdict", "ALTER TABLE findings DROP COLUMN verifier_note",
		"ALTER TABLE findings DROP COLUMN source_refs_json", "ALTER TABLE findings DROP COLUMN updated_at",
		"ALTER TABLE evidence DROP COLUMN summary", "DROP TABLE endpoint_responses",
		"UPDATE schema_meta SET value = '3' WHERE key = 'schema_version'",
	} {
		if _, err := conn.Exec(stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
	conn.Close()
	conn2, err := db.Init(path)
	if err != nil {
		t.Fatalf("migration from version 3: %v", err)
	}
	defer conn2.Close()
	var v string
	if err := conn2.QueryRow(`SELECT value FROM schema_meta WHERE key = 'schema_version'`).Scan(&v); err != nil || v != "4" {
		t.Fatalf("schema version after migration: %q %v", v, err)
	}
	// Data from before the migration is still there, and the new columns work.
	if eps, err := db.ListEndpoints(context.Background(), conn2, "scan-1", db.EndpointFilter{}, 10); err != nil || len(eps) != 2 {
		t.Fatalf("endpoints after migration: %v %v", eps, err)
	}
	f := db.FindingRow{ID: "f1", ScanID: "scan-1", RootCauseKey: "k", Title: "t", Severity: enums.SeverityLow,
		Confidence: enums.ConfidenceConfirmed, Status: enums.FindingOpen, VulnClass: "injection"}
	if err := db.InsertFinding(context.Background(), conn2, f, []db.EvidenceRow{{ID: "e", Kind: "k", Path: "evidence/http/e.json", SHA256: "s"}}, tf.Now); err != nil {
		t.Fatal(err)
	}
	conn2.Close()

	for _, version := range []string{"2", "99", "x"} {
		c, err := db.Init(path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Exec(`UPDATE schema_meta SET value = ? WHERE key = 'schema_version'`, version); err != nil {
			t.Fatal(err)
		}
		c.Close()
		if c, err := db.Init(path); err == nil || !strings.Contains(err.Error(), "schema version") {
			if c != nil {
				c.Close()
			}
			t.Errorf("schema version %s must be refused: %v", version, err)
		}
		// Put it back for the next case.
		raw, err := db.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = raw.Exec(`UPDATE schema_meta SET value = '4' WHERE key = 'schema_version'`)
		raw.Close()
	}
}
