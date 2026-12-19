package web_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/T3pp31/AgentRedTeaming/internal/config"
	"github.com/T3pp31/AgentRedTeaming/internal/db"
	"github.com/T3pp31/AgentRedTeaming/internal/enums"
	"github.com/T3pp31/AgentRedTeaming/internal/orchestrator"
	tf "github.com/T3pp31/AgentRedTeaming/internal/testfixture"
	"github.com/T3pp31/AgentRedTeaming/internal/web"
)

type scanEnv struct {
	*env
	hits atomic.Int64
	port string
	dbq  func(id string) db.ScanRow
}

// newScanEnv wires the UI to a real orchestrator and a lab application on 127.0.0.1.
func newScanEnv(t *testing.T, rps float64, embedded bool, mutate ...func(*config.Config)) *scanEnv {
	t.Helper()
	se := &scanEnv{}
	lab := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		se.hits.Add(1)
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/" {
			fmt.Fprint(w, `<html><title><img src=x onerror=alert(1)></title><a href="/a">a</a><a href="/b">b</a><a href="/c">c</a><a href="/d">d</a><a href="/e">e</a></html>`)
			return
		}
		fmt.Fprint(w, `<html>ok</html>`)
	}))
	t.Cleanup(lab.Close)
	u, _ := url.Parse(lab.URL)
	se.port = u.Port()

	dir := t.TempDir()
	cfg := config.Default()
	cfg.Safety.LabMode, cfg.Safety.AllowPrivateNetworks = true, true
	cfg.Egress.EmbeddedDevProxy = embedded
	cfg.Egress.MaxConnectionsPerSecond = 1000
	cfg.Scan.ArtifactDir = filepath.Join(dir, "artifacts")
	cfg.Scan.GlobalRateLimitRPS, cfg.Scan.PerHostRateLimitRPS = rps, rps
	for _, m := range mutate {
		m(&cfg)
	}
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
	se.env = &env{t: t, srv: srv, now: tf.Now}
	se.dbq = func(id string) db.ScanRow {
		row, err := db.GetScan(context.Background(), conn, id)
		if err != nil {
			t.Fatal(err)
		}
		return row
	}
	se.login()

	f := url.Values{
		"name": {"lab"}, "owner": {"me"}, "environment": {"lab"},
		"scope_value": {"127.0.0.1"}, "scope_type": {"auto"}, "scope_role": {"testable"}, "scope_ports": {se.port},
	}
	if w := se.post("/targets", f); w.Code != http.StatusSeeOther {
		t.Fatalf("create target: %d %s", w.Code, w.Body)
	}
	return se
}

func (se *scanEnv) addManifest() {
	se.t.Helper()
	m := url.Values{"approver": {"owner@example.test"}, "requested_by": {"me@example.test"},
		"valid_from":  {time.Now().UTC().Add(-time.Hour).Format("2006-01-02T15:04")},
		"valid_until": {time.Now().UTC().Add(24 * time.Hour).Format("2006-01-02T15:04")},
		"modes":       {"enumeration_only"}, "max_rate": {"50"}, "confirm": {"on"}}
	if w := se.post("/targets/lab/manifest", m); w.Code != http.StatusSeeOther {
		se.t.Fatalf("manifest: %d %s", w.Code, w.Body)
	}
}

func (se *scanEnv) startScan() string {
	se.t.Helper()
	w := se.post("/targets/lab/scans", url.Values{"mode": {"enumeration_only"}})
	loc := w.Header().Get("Location")
	if w.Code != http.StatusSeeOther || !strings.HasPrefix(loc, "/scans/") {
		se.t.Fatalf("start scan: %d %s %s", w.Code, loc, w.Body)
	}
	return strings.TrimPrefix(loc, "/scans/")
}

func (se *scanEnv) wait(id string, states ...enums.ScanState) db.ScanRow {
	se.t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		row := se.dbq(id)
		for _, s := range states {
			if row.State == s {
				return row
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	se.t.Fatalf("scan did not reach %v: %+v", states, se.dbq(id))
	return db.ScanRow{}
}

func TestScanFromTheUI(t *testing.T) {
	se := newScanEnv(t, 50, true, func(c *config.Config) { c.UI.AttackMapMaxEndpoints = 4 })

	// Without a manifest the start is refused and nothing is sent.
	w := se.post("/targets/lab/scans", url.Values{"mode": {"enumeration_only"}})
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "対象へは何も送信していません") {
		t.Fatalf("unauthorized start: %d %s", w.Code, w.Body)
	}
	if se.hits.Load() != 0 {
		t.Fatal("the target was contacted without authorization")
	}
	se.addManifest()
	mustContain(t, se.get("/targets/lab").Body.String(), "scan を開始", "enumeration_only")

	// A scan can only be started by POST with a CSRF token.
	if w := se.get("/targets/lab/scans?mode=enumeration_only"); w.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET must not start a scan: %d", w.Code)
	}
	if w := se.do(http.MethodPost, "/targets/lab/scans", url.Values{"mode": {"enumeration_only"}}); w.Code != http.StatusForbidden {
		t.Errorf("POST without CSRF must not start a scan: %d", w.Code)
	}
	if w := se.post("/targets/lab/scans", url.Values{"mode": {"authenticated"}}); w.Code != http.StatusConflict {
		t.Errorf("unimplemented mode: %d", w.Code)
	}
	if se.hits.Load() != 0 {
		t.Fatal("rejected starts must not contact the target")
	}

	id := se.startScan()
	se.wait(id, enums.StateCompleted)
	page := se.get("/scans/" + id).Body.String()
	mustContain(t, page, "completed", "endpoint map", "/a", "html_link", "report.html", "authorization",
		"finding が 0 件であることは", "&lt;img src=x onerror=alert(1)&gt;")
	if strings.Contains(page, "<img src=x") {
		t.Fatal("the target's page title must be escaped in the UI")
	}
	if strings.Contains(page, `http-equiv="refresh"`) {
		t.Error("a finished scan must not auto-refresh")
	}
	mustContain(t, page, "/scans/"+id+"/map", "ER図風マップで見る")
	mapPage := se.get("/scans/" + id + "/map")
	if mapPage.Code != http.StatusOK {
		t.Fatalf("attack surface map: %d %s", mapPage.Code, mapPage.Body)
	}
	mapHTML := mapPage.Body.String()
	mustContain(t, mapHTML, "attack surface map", `<svg class="attack-map"`, `class="attack-map-node host"`,
		`class="attack-map-node service"`, `class="attack-map-node endpoint"`, "GET /a", "source: html_link",
		"&lt;img src=x onerror=alert(1)&gt;", "endpoint ノードは", "件中 4 件だけを表示しています")
	if got := strings.Count(mapHTML, `class="attack-map-node endpoint"`); got != 4 {
		t.Errorf("endpoint nodes must respect attack_map_max_endpoints: %d", got)
	}
	if got := strings.Count(mapHTML, `<path class="attack-map-edge" d="M `); got != 5 {
		t.Errorf("one host/service edge and four service/endpoint edges expected, got %d", got)
	}
	if strings.Contains(mapHTML, "<img src=x") || strings.Contains(mapHTML, "<script") {
		t.Fatal("target-derived content must stay escaped and no inline script is allowed")
	}
	for _, bad := range []string{"/scans/nope/map", "/scans/" + id + "/map/extra"} {
		if w := se.get(bad); w.Code != http.StatusNotFound {
			t.Errorf("%s: %d", bad, w.Code)
		}
	}
	// Endpoint filter.
	filtered := se.get("/scans/" + id + "?path=/c").Body.String()
	if !strings.Contains(filtered, `<td class="mono">/c</td>`) || strings.Contains(filtered, `<td class="mono">/a</td>`) {
		t.Error("endpoint filter by path did not apply")
	}
	mustContain(t, se.get("/scans").Body.String(), id, "lab")
	mustContain(t, se.get("/targets/lab").Body.String(), id)

	// Downloads are attachments and never rendered in the UI origin.
	for _, f := range []string{"report.html", "report.md", "scan.json", "endpoints.jsonl", "coverage_matrix.json", "audit-events.jsonl"} {
		w := se.get("/scans/" + id + "/files/" + f)
		if w.Code != http.StatusOK || !strings.HasPrefix(w.Header().Get("Content-Disposition"), "attachment") ||
			w.Header().Get("Content-Type") != "application/octet-stream" || w.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s: %d %v", f, w.Code, w.Header())
		}
	}
	for _, f := range []string{"../../ui.db", "..%2f..%2fui.db", "evidence", "nope.txt", "audit/events.jsonl"} {
		if w := se.get("/scans/" + id + "/files/" + f); w.Code == http.StatusOK {
			t.Errorf("download of %q must be refused", f)
		}
	}
	for _, bad := range []string{"/scans/nope", "/scans/..%2f..%2fetc", "/scans/" + id + "/confirm/delete"} {
		if w := se.get(bad); w.Code != http.StatusNotFound {
			t.Errorf("%s: %d", bad, w.Code)
		}
	}
	mustContain(t, se.get("/audit").Body.String(), "scan.start", "report.exported")
}

func TestScanControlNeedsConfirmation(t *testing.T) {
	se := newScanEnv(t, 2, true)
	se.addManifest()
	id := se.startScan()
	for se.hits.Load() == 0 {
		time.Sleep(5 * time.Millisecond)
	}
	running := se.get("/scans/" + id).Body.String()
	mustContain(t, running, `http-equiv="refresh"`, "/scans/"+id+"/confirm/pause", "/scans/"+id+"/confirm/stop")

	// The confirmation page is a GET and changes nothing.
	confirm := se.get("/scans/" + id + "/confirm/pause").Body.String()
	mustContain(t, confirm, "一時停止する", `name="confirm" value="yes"`)
	if se.dbq(id).RequestedState != "" {
		t.Fatal("opening the confirmation page must not change anything")
	}
	// A POST that did not come from the confirmation page is sent there instead of acting.
	w := se.post("/scans/"+id+"/pause", nil)
	if w.Code != http.StatusSeeOther || !strings.HasSuffix(w.Header().Get("Location"), "/confirm/pause") || se.dbq(id).RequestedState != "" {
		t.Fatalf("unconfirmed pause: %d %s", w.Code, w.Header().Get("Location"))
	}
	if w := se.get("/scans/" + id + "/pause"); w.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET must not pause: %d", w.Code)
	}

	if w := se.post("/scans/"+id+"/pause", url.Values{"confirm": {"yes"}}); w.Code != http.StatusSeeOther {
		t.Fatalf("pause: %d %s", w.Code, w.Body)
	}
	se.wait(id, enums.StatePaused)
	before := se.hits.Load()
	paused := se.get("/scans/" + id).Body.String()
	mustContain(t, paused, "一時停止中です", "/confirm/resume")
	if strings.Contains(paused, `http-equiv="refresh"`) {
		t.Error("a paused scan page must not auto-refresh")
	}
	time.Sleep(700 * time.Millisecond)
	if se.hits.Load() != before {
		t.Fatal("a paused scan must send nothing")
	}

	if w := se.post("/scans/"+id+"/stop", url.Values{"confirm": {"yes"}}); w.Code != http.StatusSeeOther {
		t.Fatalf("stop: %d", w.Code)
	}
	se.wait(id, enums.StateStopped)
	stopped := se.get("/scans/" + id).Body.String()
	if regexp.MustCompile(`/confirm/(pause|resume|stop)`).MatchString(stopped) {
		t.Error("a stopped scan offers no controls")
	}
	if w := se.post("/scans/"+id+"/resume", url.Values{"confirm": {"yes"}}); w.Code != http.StatusConflict {
		t.Errorf("resume of a stopped scan: %d", w.Code)
	}
	mustContain(t, se.get("/audit").Body.String(), "scan.pause", "scan.stop", "scan.resume")
}

func TestScanUnavailableWithoutEgressProxy(t *testing.T) {
	se := newScanEnv(t, 50, false)
	se.addManifest()
	page := se.get("/targets/lab").Body.String()
	mustContain(t, page, "この構成では scan を開始できません", "embedded_dev_proxy")
	if strings.Contains(page, `action="/targets/lab/scans"`) {
		t.Error("the start form must not be offered")
	}
	if w := se.post("/targets/lab/scans", url.Values{"mode": {"enumeration_only"}}); w.Code != http.StatusConflict {
		t.Errorf("start without proxy: %d", w.Code)
	}
	if se.hits.Load() != 0 {
		t.Fatal("the target must not be contacted")
	}
}
