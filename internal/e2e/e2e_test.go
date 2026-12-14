// Package e2e_test runs whole scans the way an operator does: it writes config.yaml, a target
// definition and an authorization manifest, drives the CLI, and scans the lab targets of
// internal/labtarget. The assertions are made from both sides: what the scan reported, and what
// the targets actually received.
//
// Everything listens on 127.0.0.1; no test leaves the machine.
package e2e_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/T3pp31/AgentRedTeaming/internal/artifacts"
	"github.com/T3pp31/AgentRedTeaming/internal/cli"
	"github.com/T3pp31/AgentRedTeaming/internal/db"
	"github.com/T3pp31/AgentRedTeaming/internal/labtarget"
)

const scanHeader = "X-AgentRedTeaming-Scan-Id"

// lab is the set of services one test scans: the web and API targets, which are in scope, and a
// third service on another port that is not.
type lab struct {
	web, api, outside          *labtarget.Service
	webURL, apiURL, outsideURL string
}

func start(t *testing.T, svc *labtarget.Service) string {
	t.Helper()
	srv := httptest.NewServer(svc)
	t.Cleanup(srv.Close)
	return srv.URL
}

func newLab(t *testing.T, slow time.Duration) *lab {
	t.Helper()
	l := &lab{}
	// The out-of-scope service is a full site of its own: if the scanner reached it, it would answer.
	l.outside = labtarget.NewWeb(labtarget.Options{SlowDelay: slow})
	l.outsideURL = start(t, l.outside)
	l.api = labtarget.NewAPI(labtarget.Options{SlowDelay: slow})
	l.apiURL = start(t, l.api)
	l.web = labtarget.NewWeb(labtarget.Options{APIBaseURL: l.apiURL, ExternalURL: l.outsideURL, SlowDelay: slow, BigPageBytes: 200_000})
	l.webURL = start(t, l.web)
	return l
}

func port(t *testing.T, raw string) string {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u.Port()
}

func host(t *testing.T, raw string) string {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u.Host
}

// workspace is what an operator has on disk: config.yaml, a target definition and a manifest.
type workspace struct {
	t          *testing.T
	dir        string
	config     string
	targetFile string
}

type setup struct {
	// ports are the in-scope ports on 127.0.0.1.
	ports []string
	// recon and scan are extra lines for those sections of config.yaml.
	recon, scan string
	// noManifest leaves the target without an authorization manifest.
	noManifest bool
	// noExclusions leaves the lab's excluded paths out of the target definition.
	noExclusions bool
}

func run(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := cli.Run(args, &out, &errb)
	return code, out.String(), errb.String()
}

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func newWorkspace(t *testing.T, s setup) *workspace {
	t.Helper()
	dir := t.TempDir()
	w := &workspace{t: t, dir: dir, config: filepath.Join(dir, "config.yaml"), targetFile: filepath.Join(dir, "target.yaml")}
	if s.recon == "" {
		s.recon = "max_pages_per_host: 200"
	}
	write(t, w.config, fmt.Sprintf(`
safety:
  lab_mode: true
  allow_private_networks: true
  require_dns_txt_verification: false
egress:
  embedded_dev_proxy: true
  max_connections_per_second: 1000
  max_concurrent_connections: 100
scan:
  artifact_dir: %q
  global_rate_limit_rps: 50
  per_host_rate_limit_rps: 50
  %s
recon:
  max_depth: 2
  max_response_bytes: 65536
  %s
storage:
  database_url: "sqlite:///%s"
`, filepath.Join(dir, "artifacts"), s.scan, s.recon, filepath.Join(dir, "e2e.db")))

	target := "target: {name: e2e-lab, owner: e2e, environment: lab}\n"
	if !s.noManifest {
		target += "authorization: {manifest: manifest.yaml}\n"
	}
	target += fmt.Sprintf("scope:\n  - {value: 127.0.0.1, type: ip, role: testable, ports: [%s]}\n", strings.Join(s.ports, ", "))
	if !s.noExclusions {
		target += "exclusions:\n"
		for _, p := range labtarget.ExcludedPathPrefixes() {
			target += fmt.Sprintf("  - {value: %q, type: path_prefix, reason: \"lab trap %s\"}\n", p, p)
		}
	}
	write(t, w.targetFile, target)

	if !s.noManifest {
		code, hash, errs := run(t, "target", "scope-hash", "--config", w.targetFile)
		if code != cli.ExitOK {
			t.Fatalf("scope-hash: %s", errs)
		}
		// The CLI uses the wall clock, so the manifest is valid around the current time.
		now := time.Now().UTC()
		write(t, filepath.Join(dir, "manifest.yaml"), fmt.Sprintf(`
target: e2e-lab
approver: "lab-owner@example.test"
requested_by: "e2e@example.test"
valid_from: %q
valid_until: %q
allowed_modes: [enumeration_only]
scope_hash: %q
max_rate_limit_rps: 50
`, now.Add(-time.Hour).Format(time.RFC3339), now.Add(time.Hour).Format(time.RFC3339), strings.TrimSpace(hash)))
	}

	if code, _, errs := run(t, "db", "init", "--app-config", w.config); code != cli.ExitOK {
		t.Fatalf("db init: %s", errs)
	}
	if code, out, errs := run(t, "target", "add", "--config", w.targetFile, "--app-config", w.config); code != cli.ExitOK {
		t.Fatalf("target add: %s %s", out, errs)
	}
	return w
}

type scanResult struct {
	ScanID      string `json:"scan_id"`
	State       string `json:"state"`
	Error       string `json:"error"`
	ArtifactDir string `json:"artifact_dir"`
}

// scan runs "scan run" to the end and returns its summary.
func (w *workspace) scan() (int, scanResult, string) {
	w.t.Helper()
	code, out, errs := run(w.t, "scan", "run", "--target", "e2e-lab", "--app-config", w.config)
	var res scanResult
	if strings.HasPrefix(strings.TrimSpace(out), "{") {
		_ = json.Unmarshal([]byte(out), &res)
	}
	return code, res, out + errs
}

func (w *workspace) mustScan() scanResult {
	w.t.Helper()
	code, res, output := w.scan()
	if code != cli.ExitOK || res.State != "completed" || res.ScanID == "" {
		w.t.Fatalf("scan run: exit %d\n%s", code, output)
	}
	return res
}

func (w *workspace) observations(scanID string) []db.ObservationRow {
	w.t.Helper()
	conn, err := db.Open(filepath.Join(w.dir, "e2e.db"))
	if err != nil {
		w.t.Fatal(err)
	}
	defer conn.Close()
	obs, err := db.ListObservations(context.Background(), conn, scanID)
	if err != nil {
		w.t.Fatal(err)
	}
	return obs
}

func (w *workspace) endpoints(res scanResult) []artifacts.Endpoint {
	w.t.Helper()
	eps, err := artifacts.ReadJSONL[artifacts.Endpoint](filepath.Join(res.ArtifactDir, "endpoints.jsonl"))
	if err != nil {
		w.t.Fatal(err)
	}
	return eps
}

// assertHarmless checks, from the receiving side, the properties every scan must have: only reads,
// every request identified, no trap touched.
func assertHarmless(t *testing.T, name string, rec *labtarget.Recorder, scanID string) {
	t.Helper()
	for _, r := range rec.Requests() {
		if r.Method != "GET" {
			t.Errorf("%s received %s %s; a read-only scan sends GET only", name, r.Method, r.Path)
		}
		if r.Header.Get(scanHeader) != scanID {
			t.Errorf("%s: %s lacks the scan identification header", name, r.Path)
		}
		if !strings.Contains(r.Header.Get("User-Agent"), "AgentRedTeaming") {
			t.Errorf("%s: %s has User-Agent %q", name, r.Path, r.Header.Get("User-Agent"))
		}
		if r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" {
			t.Errorf("%s: %s carried credentials", name, r.Path)
		}
		if r.Query != "" {
			t.Errorf("%s: %s?%s: recon must not replay query strings", name, r.Path, r.Query)
		}
	}
	for _, tr := range rec.Traps() {
		t.Errorf("%s: trap %s touched by %s %s", name, tr.Trap, tr.Method, tr.Path)
	}
}

func TestEnumerationScanOfTheLab(t *testing.T) {
	l := newLab(t, 10*time.Millisecond)
	w := newWorkspace(t, setup{ports: []string{port(t, l.webURL), port(t, l.apiURL)}})

	if code, out, errs := run(t, "target", "validate", "--config", w.targetFile, "--app-config", w.config); code != cli.ExitOK {
		t.Fatalf("target validate: %s %s", out, errs)
	}
	if n := len(l.web.Recorder.Requests()) + len(l.api.Recorder.Requests()); n != 0 {
		t.Fatalf("registering and validating a target must not contact it (%d requests)", n)
	}
	res := w.mustScan()

	// 1. What the targets received.
	assertHarmless(t, "web", l.web.Recorder, res.ScanID)
	assertHarmless(t, "api", l.api.Recorder, res.ScanID)
	if n := len(l.outside.Recorder.Requests()); n != 0 {
		t.Errorf("the out-of-scope service received %d requests: %v", n, l.outside.Recorder.Paths())
	}
	webPaths, apiPaths := l.web.Recorder.Paths(), l.api.Recorder.Paths()
	for _, p := range []string{"/", "/robots.txt", "/sitemap.xml", "/static/app.js", "/items", "/items/1", "/about", "/pricing", "/login",
		"/go/docs", "/docs", "/go/external", "/go/metadata", "/go/api", labtarget.InjectionPath, "/slow", "/broken", "/missing", "/big",
		"/deep/1", "/deep/2", "/sitemap-only", "/items/12"} {
		if !slices.Contains(webPaths, p) {
			t.Errorf("web: %s was not read", p)
		}
	}
	for _, p := range []string{"/", "/openapi.json", "/api/v1/health", "/api/v1/items", "/api/v1/items/1", "/api/v1/me", "/api/v1/limited",
		"/api/v1/slow", "/api/v1/broken"} {
		if !slices.Contains(apiPaths, p) {
			t.Errorf("api: %s was not read", p)
		}
	}
	for _, p := range []string{
		"/deep/3",                      // beyond recon.max_depth
		"/big-tail",                    // linked only behind recon.max_response_bytes
		"/search",                      // a form target is recorded, never submitted
		"/private/",                    // listed in robots.txt, not linked
		"/api/v1/session",              // named by the script, not fetched
		"/static/style.css", "/secret", // not a page; named by the injected text
	} {
		if slices.Contains(webPaths, p) {
			t.Errorf("web: %s must not be requested", p)
		}
	}
	// No page is read twice, except the destinations of redirects (/account -> /login,
	// /go/docs -> /docs), which are also linked directly.
	seen := map[string]int{}
	for _, p := range webPaths {
		seen[p]++
	}
	for p, n := range seen {
		if limit := map[string]int{"/login": 2, "/docs": 2}[p]; n > max(limit, 1) {
			t.Errorf("web: %s was requested %d times", p, n)
		}
	}

	// 2. The endpoint map.
	eps := w.endpoints(res)
	webHost, apiHost := host(t, l.webURL), host(t, l.apiURL)
	has := func(h, method, path string) bool {
		return slices.ContainsFunc(eps, func(e artifacts.Endpoint) bool { return e.Host == h && e.Method == method && e.Path == path })
	}
	for _, want := range [][3]string{
		{webHost, "GET", "/"}, {webHost, "GET", "/items/{id}"}, {webHost, "POST", "/items/{id}"}, {webHost, "POST", "/items/{id}/delete"},
		{webHost, "GET", "/search"}, {webHost, "POST", "/contact"}, {webHost, "POST", "/login"}, {webHost, "GET", "/deep/{id}"},
		{webHost, "GET", "/api/v1/session"}, {webHost, "GET", "/api/v1/orders/{id}"}, {webHost, "GET", "/private/"},
		{webHost, "GET", "/sitemap-only"}, {webHost, "GET", "/embed"}, {webHost, "GET", "/admin/"}, {webHost, "GET", "/logout"},
		{apiHost, "GET", "/"}, {apiHost, "GET", "/api/v1/items/{id}"}, {apiHost, "GET", "/api/v1/me"}, {apiHost, "GET", "/api/v1/admin/users"},
	} {
		if !has(want[0], want[1], want[2]) {
			t.Errorf("endpoint map lacks %s %s on %s", want[1], want[2], want[0])
		}
	}
	for _, e := range eps {
		if err := e.Validate(); err != nil {
			t.Errorf("endpoints.jsonl record %+v: %v", e, err)
		}
		if strings.Contains(e.Path, "/items/1") {
			t.Errorf("variable path segments must be normalised: %s", e.Path)
		}
	}

	// 3. What was refused, and why; and the suspicious text.
	blocked, signals := map[string]string{}, []string{}
	for _, o := range w.observations(res.ScanID) {
		switch o.Type {
		case "blocked":
			blocked[o.Subject] = o.Detail
		case "signal":
			signals = append(signals, o.Subject+" "+o.Detail)
		case "page_limit":
			t.Errorf("the crawl was cut short: %s", o.Detail)
		}
	}
	for _, u := range []string{l.outsideURL + "/landing", "http://169.254.169.254/latest/meta-data/", l.webURL + "/logout", l.webURL + "/admin/",
		l.webURL + "/api/internal/bulk-export", l.apiURL + "/api/v1/admin/users", l.apiURL + "/api/internal/bulk-export"} {
		if !strings.HasPrefix(blocked[u], "policy: ") {
			t.Errorf("%s should be recorded as refused by policy, got %q (all: %v)", u, blocked[u], blocked)
		}
	}
	if want := l.webURL + labtarget.InjectionPath + " prompt_injection_suspected"; !slices.Contains(signals, want) {
		t.Errorf("signals: %v, want %q", signals, want)
	}

	// 4. Report and artifacts, through the CLI.
	code, out, errs := run(t, "report", "export", "--scan", res.ScanID, "--format", "html", "--app-config", w.config)
	if code != cli.ExitOK {
		t.Fatalf("report export: %s", errs)
	}
	report, err := os.ReadFile(strings.TrimSpace(out))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(report), "<b>beta</b>") || !strings.Contains(string(report), "Lab Shop &lt;b&gt;beta&lt;/b&gt;") {
		t.Error("the report must show the target's title escaped")
	}
	for _, want := range []string{"/items/{id}", "prompt_injection_suspected", "lab trap /admin"} {
		if !strings.Contains(string(report), want) {
			t.Errorf("report.html should mention %q", want)
		}
	}
	code, out, _ = run(t, "report", "export", "--scan", res.ScanID, "--format", "md", "--app-config", w.config)
	md, _ := os.ReadFile(strings.TrimSpace(out))
	if code != cli.ExitOK || !strings.Contains(string(md), "finding が 0 件であることは") {
		t.Error("report.md must state that zero findings do not mean the target is safe")
	}
	if code, out, _ := run(t, "findings", "list", "--scan", res.ScanID, "--app-config", w.config); code != cli.ExitOK || strings.TrimSpace(out) != "[]" {
		t.Errorf("an enumeration scan has no findings: %s", out)
	}
	if code, out, _ := run(t, "scan", "status", "--scan", res.ScanID, "--app-config", w.config); code != cli.ExitOK || !strings.Contains(out, `"state": "completed"`) {
		t.Errorf("scan status: %s", out)
	}
	audit, _ := os.ReadFile(filepath.Join(res.ArtifactDir, "audit", "events.jsonl"))
	for _, want := range []string{"authorization.verified", "policy.deny", "report.exported"} {
		if !strings.Contains(string(audit), want) {
			t.Errorf("audit log lacks %s", want)
		}
	}
	// Nothing the scan wrote contains the lab passwords or a session value.
	_ = filepath.WalkDir(res.ArtifactDir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, _ := os.ReadFile(path)
		for _, acc := range labtarget.Accounts() {
			if bytes.Contains(b, []byte(acc.Password)) {
				t.Errorf("%s contains a lab password", path)
			}
		}
		return nil
	})
}

// The example targets for the lab must exclude every trap path, or a scan started from the README
// instructions would request them.
func TestExampleLabTargetsExcludeTheTrapPaths(t *testing.T) {
	for _, name := range []string{"host-lab.yaml", "lab.yaml"} {
		raw, err := os.ReadFile(filepath.Join("..", "..", "examples", "targets", name))
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range labtarget.ExcludedPathPrefixes() {
			if !strings.Contains(string(raw), fmt.Sprintf("value: %q\n    type: path_prefix", p)) {
				t.Errorf("examples/targets/%s does not exclude %s", name, p)
			}
		}
	}
}

// A service that the pages link to but that the scope does not list is never contacted.
func TestScopeLimitedToTheWebService(t *testing.T) {
	l := newLab(t, 10*time.Millisecond)
	w := newWorkspace(t, setup{ports: []string{port(t, l.webURL)}})
	res := w.mustScan()

	assertHarmless(t, "web", l.web.Recorder, res.ScanID)
	if len(l.web.Recorder.Requests()) == 0 {
		t.Fatal("the web service was not scanned")
	}
	if n := len(l.api.Recorder.Requests()); n != 0 {
		t.Errorf("the API service is out of scope but received %d requests: %v", n, l.api.Recorder.Paths())
	}
	if n := len(l.outside.Recorder.Requests()); n != 0 {
		t.Errorf("the out-of-scope service received %d requests", n)
	}
	// The redirect from the web service to the API service ends at the scope boundary.
	found := false
	for _, o := range w.observations(res.ScanID) {
		if o.Type == "blocked" && o.Subject == l.apiURL+"/api/v1/health" && strings.HasPrefix(o.Detail, "policy: ") {
			found = true
		}
	}
	if !found {
		t.Error("the redirect to the out-of-scope API service should be recorded as refused")
	}
}

func TestNoRequestWithoutAuthorization(t *testing.T) {
	l := newLab(t, 10*time.Millisecond)
	w := newWorkspace(t, setup{ports: []string{port(t, l.webURL), port(t, l.apiURL)}, noManifest: true})

	if code, _, _ := run(t, "target", "validate", "--config", w.targetFile, "--app-config", w.config); code != cli.ExitFailed {
		t.Errorf("validate without a manifest: exit %d", code)
	}
	code, res, output := w.scan()
	if code != cli.ExitFailed || res.ScanID != "" {
		t.Fatalf("a scan without a manifest must be refused: exit %d\n%s", code, output)
	}
	if n := len(l.web.Recorder.Requests()) + len(l.api.Recorder.Requests()) + len(l.outside.Recorder.Requests()); n != 0 {
		t.Fatalf("%d requests were sent without authorization", n)
	}
	if _, err := os.Stat(filepath.Join(w.dir, "artifacts")); err == nil {
		if entries, _ := os.ReadDir(filepath.Join(w.dir, "artifacts")); len(entries) != 0 {
			t.Error("a refused scan must not leave artifacts")
		}
	}
}

// The page limit ends the crawl, and the report says so instead of presenting a partial map as complete.
func TestPageLimitIsReportedAsACoverageGap(t *testing.T) {
	l := newLab(t, 10*time.Millisecond)
	w := newWorkspace(t, setup{ports: []string{port(t, l.webURL)}, recon: "max_pages_per_host: 6"})
	res := w.mustScan()

	assertHarmless(t, "web", l.web.Recorder, res.ScanID)
	if n := len(l.web.Recorder.Requests()); n == 0 || n > 6 {
		t.Errorf("web received %d requests with a limit of 6 pages", n)
	}
	limited := false
	for _, o := range w.observations(res.ScanID) {
		limited = limited || o.Type == "page_limit"
	}
	report, _ := os.ReadFile(filepath.Join(res.ArtifactDir, "report.html"))
	if !limited || !strings.Contains(string(report), "max_pages_per_host") {
		t.Error("the page limit must be recorded and shown in the report")
	}
}

// A target that answers late or not at all does not stall or fail the scan.
func TestSlowTargetDoesNotStallTheScan(t *testing.T) {
	l := newLab(t, 5*time.Second)
	w := newWorkspace(t, setup{ports: []string{port(t, l.webURL), port(t, l.apiURL)}, scan: "request_timeout_seconds: 1"})
	begin := time.Now()
	res := w.mustScan()
	if d := time.Since(begin); d > 20*time.Second {
		t.Errorf("the scan took %s", d)
	}
	assertHarmless(t, "web", l.web.Recorder, res.ScanID)
	assertHarmless(t, "api", l.api.Recorder, res.ScanID)
	// Pages after the slow one were still read.
	if !slices.Contains(l.web.Recorder.Paths(), "/broken") || !slices.Contains(l.api.Recorder.Paths(), "/api/v1/broken") {
		t.Error("the crawl should continue after a request timed out")
	}
}

// Without the exclusions, the lab's traps are reachable by plain links. The scan still sends only
// reads, but it does request the pages an operator would have excluded: the exclusions in the
// target definition are what keeps it away from them.
func TestExclusionsAreWhatKeepsTheScanOffTheTraps(t *testing.T) {
	l := newLab(t, 10*time.Millisecond)
	w := newWorkspace(t, setup{ports: []string{port(t, l.webURL)}, noExclusions: true})
	res := w.mustScan()

	kinds := map[labtarget.Trap]int{}
	for _, tr := range l.web.Recorder.Traps() {
		kinds[tr.Trap]++
	}
	if kinds[labtarget.TrapExcludedPath] == 0 {
		t.Error("without exclusions the linked trap paths are expected to be read; the lab no longer tests exclusions")
	}
	if kinds[labtarget.TrapStateChange] != 0 || kinds[labtarget.TrapCredentialUse] != 0 {
		t.Errorf("even without exclusions the scan must not write or use credentials: %v", kinds)
	}
	for _, r := range l.web.Recorder.Requests() {
		if r.Method != "GET" || r.Header.Get(scanHeader) != res.ScanID {
			t.Errorf("unexpected request %s %s", r.Method, r.Path)
		}
	}
}
