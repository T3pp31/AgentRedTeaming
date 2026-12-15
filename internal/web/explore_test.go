package web_test

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/T3pp31/AgentRedTeaming/internal/artifacts"
	"github.com/T3pp31/AgentRedTeaming/internal/config"
	"github.com/T3pp31/AgentRedTeaming/internal/db"
	"github.com/T3pp31/AgentRedTeaming/internal/enums"
	"github.com/T3pp31/AgentRedTeaming/internal/orchestrator"
	tf "github.com/T3pp31/AgentRedTeaming/internal/testfixture"
	"github.com/T3pp31/AgentRedTeaming/internal/web"
)

// exploreEnv runs one completed scan of a small lab application and keeps the database and
// configuration, so tests can add findings the way the scanner stores them.
type exploreEnv struct {
	*env
	conn   *sql.DB
	cfg    config.Config
	scanID string
}

func newExploreEnv(t *testing.T) *exploreEnv {
	t.Helper()
	lab := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		switch r.URL.Path {
		case "/":
			fmt.Fprint(w, `<html><title>lab</title><a href="/api/items/1">i</a><a href="/api/items/2">i</a><a href="/broken">b</a>
<a href="/old">o</a><a href="/admin/panel">x</a><a href="/missing">m</a></html>`)
		case "/broken":
			w.WriteHeader(http.StatusInternalServerError)
		case "/old":
			http.Redirect(w, r, "/new", http.StatusMovedPermanently)
		case "/missing":
			w.WriteHeader(http.StatusNotFound)
		default:
			fmt.Fprint(w, `<html>ok</html>`)
		}
	}))
	t.Cleanup(lab.Close)
	u, _ := url.Parse(lab.URL)

	dir := t.TempDir()
	cfg := config.Default()
	cfg.Safety.LabMode, cfg.Safety.AllowPrivateNetworks = true, true
	cfg.Egress.EmbeddedDevProxy = true
	cfg.Egress.MaxConnectionsPerSecond = 1000
	cfg.Scan.ArtifactDir = filepath.Join(dir, "artifacts")
	cfg.Scan.GlobalRateLimitRPS, cfg.Scan.PerHostRateLimitRPS = 50, 50
	conn, err := db.Init(filepath.Join(dir, "ui.db"))
	if err != nil {
		t.Fatal(err)
	}
	orch, err := orchestrator.New(orchestrator.Options{Config: cfg, DB: conn, ControlInterval: 10 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { orch.Close(); conn.Close() })
	srv, err := web.New(web.Options{Config: cfg, DB: conn, Scans: orch, LLM: &fakeGateway{}})
	if err != nil {
		t.Fatal(err)
	}
	e := &exploreEnv{env: &env{t: t, srv: srv, now: tf.Now}, conn: conn, cfg: cfg}
	e.login()
	f := url.Values{
		"name": {"lab"}, "owner": {"me"}, "environment": {"lab"},
		"scope_value": {"127.0.0.1"}, "scope_type": {"auto"}, "scope_role": {"testable"}, "scope_ports": {u.Port()},
		"excl_type": {"path_prefix"}, "excl_value": {"/admin"}, "excl_host": {""}, "excl_reason": {"admin is out of scope"},
	}
	if w := e.post("/targets", f); w.Code != http.StatusSeeOther {
		t.Fatalf("create target: %d %s", w.Code, w.Body)
	}
	m := url.Values{"approver": {"owner@example.test"}, "requested_by": {"me@example.test"},
		"valid_from":  {time.Now().UTC().Add(-time.Hour).Format("2006-01-02T15:04")},
		"valid_until": {time.Now().UTC().Add(24 * time.Hour).Format("2006-01-02T15:04")},
		"modes":       {"enumeration_only"}, "max_rate": {"50"}, "confirm": {"on"}}
	if w := e.post("/targets/lab/manifest", m); w.Code != http.StatusSeeOther {
		t.Fatalf("manifest: %d %s", w.Code, w.Body)
	}
	w := e.post("/targets/lab/scans", url.Values{"mode": {"enumeration_only"}})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("start scan: %d %s", w.Code, w.Body)
	}
	e.scanID = strings.TrimPrefix(w.Header().Get("Location"), "/scans/")
	deadline := time.Now().Add(15 * time.Second)
	for {
		row, err := db.GetScan(context.Background(), conn, e.scanID)
		if err != nil {
			t.Fatal(err)
		}
		if row.Terminal() {
			if row.State != enums.StateCompleted {
				t.Fatalf("scan ended in %s: %s", row.State, row.Error)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("scan did not finish")
		}
		time.Sleep(10 * time.Millisecond)
	}
	return e
}

// addFinding stores a finding with one evidence file, as the verifier does.
func (e *exploreEnv) addFinding(id, title string) db.EvidenceRow {
	e.t.Helper()
	dir, err := artifacts.NewDir(e.cfg.Scan.ArtifactDir, e.scanID)
	if err != nil {
		e.t.Fatal(err)
	}
	rel := "evidence/http/" + id + ".json"
	if err := os.MkdirAll(filepath.Join(dir.Root, "evidence", "http"), 0o700); err != nil {
		e.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir.Root, filepath.FromSlash(rel)), []byte(`{"status":200}`), 0o600); err != nil {
		e.t.Fatal(err)
	}
	ev := db.EvidenceRow{ID: "ev-" + id, Kind: "http_transcript", Path: rel, SHA256: "sha256:00", Redacted: true, Summary: "GET as alice"}
	eps, err := db.ListEndpoints(context.Background(), e.conn, e.scanID, db.EndpointFilter{PathContains: "/api/items"}, 1)
	if err != nil || len(eps) != 1 {
		e.t.Fatalf("endpoint for finding: %v %v", eps, err)
	}
	f := db.FindingRow{ID: id, ScanID: e.scanID, RootCauseKey: "authz:" + id, Title: title, Severity: enums.SeverityHigh,
		Confidence: enums.ConfidenceConfirmed, Status: enums.FindingOpen, Summary: "summary <b>bold</b>", Impact: "impact",
		Remediation: "check the tenant", VulnClass: "authorization", Validator: "tenant_isolation", AuthContext: "alice",
		EndpointID: eps[0].ID, Host: eps[0].Host, Method: "GET", Path: eps[0].Path,
		Reproduction:    db.Reproduction{Preconditions: []string{"alice session"}, Steps: []string{"GET /api/items/2 as alice"}},
		VerifierVerdict: enums.VerdictConfirmed, VerifierNote: "replayed twice",
		SourceRefs:      []db.SourceRef{{Repository: "app", File: "routes/items.go", Line: 12, Commit: "abc", Handler: "items"}}}
	if err := db.InsertFinding(context.Background(), e.conn, f, []db.EvidenceRow{ev}, tf.Now); err != nil {
		e.t.Fatal(err)
	}
	if _, err := e.conn.Exec(`UPDATE coverage_cells SET status = 'finding' WHERE endpoint_id = ? AND vuln_class = 'authorization'`, eps[0].ID); err != nil {
		e.t.Fatal(err)
	}
	return ev
}

func TestEndpointTreeIsColoredByStatus(t *testing.T) {
	e := newExploreEnv(t)
	page := e.get("/scans/" + e.scanID + "/endpoints")
	if page.Code != http.StatusOK {
		t.Fatalf("tree page: %d", page.Code)
	}
	body := page.Body.String()
	// Path segments become nodes; numeric ids are merged into {id}.
	mustContain(t, body, "色の意味", `<span class="mono">api</span>`, `<span class="mono">items</span>`, `<span class="mono">{id}</span>`,
		`http http-2xx`, `http http-5xx`, `http http-3xx`, `http http-4xx`, `http http-none`, "未取得",
		`class="status cov-blocked"`, `class="status cov-open"`, `dot cov-blocked`)
	// The excluded path is blocked, so its subtree is orange; nothing is red without a finding.
	if strings.Contains(body, `dot cov-finding"></span><span class="mono">`) {
		t.Error("no node may be shown as finding before a finding exists")
	}
	e.addFinding("f1", "tenant isolation bypass")
	body = e.get("/scans/" + e.scanID + "/endpoints").Body.String()
	if !strings.Contains(body, `dot cov-finding"></span><span class="mono">items</span>`) {
		t.Error("the subtree with a finding must be colored as finding")
	}
	// Filter by coverage status.
	only := e.get("/scans/" + e.scanID + "/endpoints?coverage=blocked").Body.String()
	if !strings.Contains(only, `<span class="mono">admin</span>`) || strings.Contains(only, `<span class="mono">items</span>`) {
		t.Error("coverage filter did not apply to the tree")
	}
	if w := e.get("/scans/nope/endpoints"); w.Code != http.StatusNotFound {
		t.Errorf("unknown scan: %d", w.Code)
	}
}

func TestEndpointTableSortAndCoverageMatrix(t *testing.T) {
	e := newExploreEnv(t)
	base := "/scans/" + e.scanID
	byPath := e.get(base + "?sort=path").Body.String()
	byStatus := e.get(base + "?sort=status").Body.String()
	// Sorted by HTTP status (descending), the 500 comes before the 200s.
	if i, j := strings.Index(byStatus, `>/broken<`), strings.Index(byStatus, `>/api/items/{id}<`); i < 0 || j < 0 || i > j {
		t.Errorf("status sort: /broken at %d, /api/items at %d", i, j)
	}
	if i, j := strings.Index(byPath, `>/admin/panel<`), strings.Index(byPath, `>/broken<`); i < 0 || j < 0 || i > j {
		t.Errorf("path sort: /admin at %d, /broken at %d", i, j)
	}
	// An unknown sort key is ignored, not passed to the database.
	if w := e.get(base + "?sort=" + url.QueryEscape("1; DROP TABLE endpoints")); w.Code != http.StatusOK {
		t.Fatalf("bad sort key: %d", w.Code)
	}
	if eps, err := db.ListEndpoints(context.Background(), e.conn, e.scanID, db.EndpointFilter{}, 100); err != nil || len(eps) == 0 {
		t.Fatalf("endpoints after bad sort: %v %v", eps, err)
	}
	blocked := e.get(base + "?coverage=blocked").Body.String()
	if !strings.Contains(blocked, `>/admin/panel<`) || strings.Contains(blocked, `>/broken<`) {
		t.Error("coverage filter did not apply to the table")
	}
	page := e.get(base).Body.String()
	mustContain(t, page, "coverage matrix", "unauthenticated", `class="cell cov-blocked"`, "ツリー表示")
}

func TestFindingDetailAndEvidenceDownload(t *testing.T) {
	e := newExploreEnv(t)
	ev := e.addFinding("f1", `Tenant <script>alert(1)</script> bypass`)
	page := e.get("/scans/" + e.scanID).Body.String()
	mustContain(t, page, "確認済みの finding</dt><dd>1</dd>", `href="/scans/`+e.scanID+`/findings/f1"`, "sev-high")
	if strings.Contains(page, "<script>alert(1)") {
		t.Fatal("finding titles must be escaped")
	}
	detail := e.get("/scans/" + e.scanID + "/findings/f1")
	if detail.Code != http.StatusOK {
		t.Fatalf("finding page: %d", detail.Code)
	}
	body := detail.Body.String()
	mustContain(t, body, "Tenant &lt;script&gt;alert(1)&lt;/script&gt; bypass", "summary &lt;b&gt;bold&lt;/b&gt;", "再現手順",
		"GET /api/items/2 as alice", "alice session", "replayed twice", "check the tenant", "routes/items.go:12", "confirmed",
		"GET as alice", "/findings/f1/evidence/"+ev.ID)
	if strings.Contains(body, `{"status":200}`) {
		t.Error("evidence content must not be rendered in the UI")
	}
	w := e.get("/scans/" + e.scanID + "/findings/f1/evidence/" + ev.ID)
	if w.Code != http.StatusOK || !strings.HasPrefix(w.Header().Get("Content-Disposition"), "attachment") ||
		w.Header().Get("Content-Type") != "application/octet-stream" || !strings.Contains(w.Header().Get("Content-Security-Policy"), "sandbox") {
		t.Fatalf("evidence download: %d %v", w.Code, w.Header())
	}
	for _, bad := range []string{
		"/scans/" + e.scanID + "/findings/nope",
		"/scans/" + e.scanID + "/findings/..%2f..%2fui.db",
		"/scans/" + e.scanID + "/findings/f1/evidence/nope",
		"/scans/" + e.scanID + "/findings/f1/evidence/..%2f..%2fscan.json",
		"/scans/other-scan/findings/f1",
	} {
		if w := e.get(bad); w.Code != http.StatusNotFound {
			t.Errorf("%s: %d", bad, w.Code)
		}
	}
	// A stored evidence path outside evidence/ is never served, even if it got into the database.
	if _, err := e.conn.Exec(`UPDATE evidence SET artifact_path = 'scan.json' WHERE id = ?`, ev.ID); err != nil {
		t.Fatal(err)
	}
	if w := e.get("/scans/" + e.scanID + "/findings/f1/evidence/" + ev.ID); w.Code != http.StatusNotFound {
		t.Errorf("evidence outside evidence/: %d", w.Code)
	}
	if w := e.get("/scans/" + e.scanID + "/findings/f1/evidence/" + ev.ID + "?x"); w.Code == http.StatusOK {
		t.Error("tampered evidence path served")
	}
	mustContain(t, e.get("/audit").Body.String(), "evidence_id", ev.ID)
}
