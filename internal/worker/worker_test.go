package worker_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/T3pp31/AgentRedTeaming/internal/config"
	"github.com/T3pp31/AgentRedTeaming/internal/db"
	"github.com/T3pp31/AgentRedTeaming/internal/egress"
	"github.com/T3pp31/AgentRedTeaming/internal/enums"
	"github.com/T3pp31/AgentRedTeaming/internal/orchestrator"
	"github.com/T3pp31/AgentRedTeaming/internal/recon"
	"github.com/T3pp31/AgentRedTeaming/internal/target"
	tf "github.com/T3pp31/AgentRedTeaming/internal/testfixture"
	"github.com/T3pp31/AgentRedTeaming/internal/worker"
	"github.com/T3pp31/AgentRedTeaming/internal/workerapi"
)

const (
	controlToken = "control-token-0123456789"
	workerToken  = "worker-token-0123456789"
)

// cluster is the Compose topology in one test process: lab app, standalone egress proxy with its
// control API, orchestrator with its worker API, and worker processes (goroutines).
type cluster struct {
	t        *testing.T
	hits     atomic.Int64
	headers  sync.Map
	labPort  string
	proxy    *httptest.Server
	control  *httptest.Server
	api      *httptest.Server
	conn     *sql.DB
	orch     *orchestrator.Orchestrator
	cfg      config.Config
	mu       sync.Mutex
	now      time.Time
	stopWork context.CancelFunc
	wg       sync.WaitGroup
}

func (c *cluster) clock() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func newCluster(t *testing.T, rps float64) *cluster {
	t.Helper()
	c := &cluster{t: t, now: time.Now().UTC()}
	lab := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c.hits.Add(1)
		c.headers.Store(r.URL.Path, r.Header.Get("X-AgentRedTeaming-Scan-Id"))
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/" {
			fmt.Fprint(w, `<html><title>Lab</title><a href="/a">a</a><a href="/b">b</a><a href="/c">c</a><a href="/d">d</a><a href="/admin/export">x</a></html>`)
			return
		}
		fmt.Fprint(w, "<html>ok</html>")
	}))
	t.Cleanup(lab.Close)
	u, _ := url.Parse(lab.URL)
	c.labPort = u.Port()

	p := egress.NewProxy(egress.Options{MaxConnectionsPerSecond: 1000, MaxConcurrent: 100})
	c.proxy = httptest.NewServer(p)
	c.control = httptest.NewServer(p.ControlHandler(controlToken))
	t.Cleanup(c.proxy.Close)
	t.Cleanup(c.control.Close)

	dir := t.TempDir()
	cfg := config.Default()
	cfg.Safety.LabMode, cfg.Safety.AllowPrivateNetworks = true, true
	cfg.Scan.ArtifactDir = filepath.Join(dir, "artifacts")
	cfg.Scan.GlobalRateLimitRPS, cfg.Scan.PerHostRateLimitRPS = rps, rps
	cfg.Workers.APIListen = "127.0.0.1:0" // marks the Compose topology; the test serves the API itself
	cfg.Egress.ControlURL = c.control.URL
	cfg.Egress.ProxyURL = c.proxy.URL
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	c.cfg = cfg
	conn, err := db.Init(filepath.Join(dir, "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	c.conn = conn
	tg := tf.Target(t, fmt.Sprintf(`
target: {name: lab, owner: me, environment: lab}
scope:
  - {value: 127.0.0.1, type: ip, role: testable, ports: [%s]}
exclusions:
  - {value: /admin/export, type: path_prefix, reason: bulk export out of scope}
`, c.labPort))
	ctx := context.Background()
	id, err := db.UpsertTarget(ctx, conn, tg, c.now)
	if err != nil {
		t.Fatal(err)
	}
	m := tf.Manifest(tg, tf.ManifestOpts{MaxRate: 50, AllowedModes: []enums.ScanMode{enums.ModeEnumerationOnly},
		ValidFrom: c.now.Add(-time.Hour), ValidUntil: c.now.Add(24 * time.Hour)})
	raw, _ := yaml.Marshal(m)
	parsed, hash, err := target.ParseManifest(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SaveManifest(ctx, conn, id, parsed, string(raw), hash, c.now); err != nil {
		t.Fatal(err)
	}
	c.orch, err = orchestrator.New(orchestrator.Options{Config: cfg, DB: conn, Now: c.clock, ControlInterval: 10 * time.Millisecond,
		Getenv: func(k string) string {
			return map[string]string{"AGENTREDTEAM_PROXY_CONTROL_TOKEN": controlToken, "AGENTREDTEAM_WORKER_TOKEN": workerToken}[k]
		}})
	if err != nil {
		t.Fatal(err)
	}
	c.api = httptest.NewServer(c.orch.WorkerAPI())
	t.Cleanup(func() {
		if c.stopWork != nil {
			c.stopWork()
		}
		c.wg.Wait()
		c.orch.Close()
		c.api.Close()
		conn.Close()
	})
	return c
}

// isolated simulates a correctly isolated worker network: only the proxy can be dialled.
func (c *cluster) isolated(_ context.Context, addr string) error {
	if pu, _ := url.Parse(c.proxy.URL); addr == pu.Host {
		return nil
	}
	return errors.New("network is unreachable")
}

func (c *cluster) startWorkers(n int, dial func(context.Context, string) error) {
	ctx, cancel := context.WithCancel(context.Background())
	c.stopWork = cancel
	for i := range n {
		w, err := worker.New(worker.Options{Name: fmt.Sprintf("worker-%d", i+1), APIURL: c.api.URL, Token: workerToken,
			ProxyURL: c.proxy.URL, MustNotReach: []string{"1.1.1.1:443", "localhost:11434"}, PollInterval: 10 * time.Millisecond, Dial: dial})
		if err != nil {
			c.t.Fatal(err)
		}
		c.wg.Add(1)
		go func() { defer c.wg.Done(); _ = w.Run(ctx) }()
	}
}

func (c *cluster) waitReady() {
	c.t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if ok, _ := c.orch.EgressReady(); ok {
			return
		}
	}
	_, why := c.orch.EgressReady()
	c.t.Fatalf("cluster never became ready: %s", why)
}

func (c *cluster) wait(id string, want ...enums.ScanState) db.ScanRow {
	c.t.Helper()
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		row, err := db.GetScan(context.Background(), c.conn, id)
		if err != nil {
			c.t.Fatal(err)
		}
		if slices.Contains(want, row.State) {
			return row
		}
	}
	row, _ := db.GetScan(context.Background(), c.conn, id)
	c.t.Fatalf("scan did not reach %v: state=%s error=%q", want, row.State, row.Error)
	return row
}

func (c *cluster) post(path, token string, body any) *http.Response {
	c.t.Helper()
	raw, _ := json.Marshal(body)
	req, _ := http.NewRequest(http.MethodPost, c.api.URL+path, bytes.NewReader(raw))
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	resp.Body.Close()
	return resp
}

func TestScanWithSeparateWorkersAndStandaloneProxy(t *testing.T) {
	c := newCluster(t, 50)
	c.startWorkers(2, c.isolated)
	c.waitReady()
	id, err := c.orch.Start(context.Background(), "lab", enums.ModeEnumerationOnly)
	if err != nil {
		t.Fatal(err)
	}
	row := c.wait(id, enums.StateCompleted, enums.StateFailed)
	if row.State != enums.StateCompleted {
		t.Fatalf("scan failed: %s", row.Error)
	}
	eps, _ := db.ListEndpoints(context.Background(), c.conn, id, db.EndpointFilter{}, 100)
	if len(eps) != 6 {
		t.Errorf("want 6 endpoints, got %d: %+v", len(eps), eps)
	}
	c.headers.Range(func(path, scan any) bool {
		if scan != id {
			t.Errorf("%s was requested without the scan header", path)
		}
		if strings.HasPrefix(path.(string), "/admin/export") {
			t.Error("the excluded path was requested")
		}
		return true
	})
	tasks, _ := db.TaskCounts(context.Background(), c.conn, id)
	if tasks[enums.TaskSucceeded] != 1 {
		t.Errorf("tasks: %v", tasks)
	}
	// After completion the proxy no longer serves the scan (egress revoked).
	pu, _ := url.Parse(c.proxy.URL)
	pu.User = url.UserPassword(id, "whatever-token-0123456789")
	hc := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu)}}
	resp, err := hc.Get("http://127.0.0.1:" + c.labPort + "/")
	if err != nil || resp.StatusCode != http.StatusProxyAuthRequired {
		t.Errorf("proxy after completion: %v %v", resp, err)
	}
}

func TestNoScanWithoutIsolatedWorkers(t *testing.T) {
	c := newCluster(t, 50)
	// No worker at all.
	if ok, why := c.orch.EgressReady(); ok || !strings.Contains(why, "worker") {
		t.Fatalf("EgressReady without workers: %v %q", ok, why)
	}
	if _, err := c.orch.Start(context.Background(), "lab", enums.ModeEnumerationOnly); err == nil {
		t.Fatal("a scan must not start without a ready worker")
	}
	// A worker that can reach the network directly reports a failed self-check and gets no task.
	c.startWorkers(1, func(context.Context, string) error { return nil })
	time.Sleep(200 * time.Millisecond)
	if ok, _ := c.orch.EgressReady(); ok {
		t.Fatal("a worker with direct egress must not count as ready")
	}
	if p := c.orch.WorkerProblems(); len(p) != 1 || !strings.Contains(p[0], "1.1.1.1:443") || !strings.Contains(p[0], "localhost:11434") {
		t.Errorf("worker problems: %v", p)
	}
	if _, err := c.orch.Start(context.Background(), "lab", enums.ModeEnumerationOnly); err == nil {
		t.Fatal("a scan must not start with only non-isolated workers")
	}
	if c.hits.Load() != 0 {
		t.Fatal("the target must not be contacted")
	}
}

func TestNoScanWhenProxyIsDown(t *testing.T) {
	c := newCluster(t, 50)
	c.startWorkers(1, c.isolated)
	c.waitReady()
	c.control.Close()
	if ok, why := c.orch.EgressReady(); ok || !strings.Contains(why, "fail closed") {
		t.Fatalf("EgressReady with the proxy down: %v %q", ok, why)
	}
	if _, err := c.orch.Start(context.Background(), "lab", enums.ModeEnumerationOnly); err == nil {
		t.Fatal("a scan must not start when the egress proxy does not answer")
	}
	if c.hits.Load() != 0 {
		t.Fatal("the target must not be contacted")
	}
}

func TestPauseAndResumeWithRemoteWorkers(t *testing.T) {
	c := newCluster(t, 2)
	c.startWorkers(1, c.isolated)
	c.waitReady()
	id, err := c.orch.Start(context.Background(), "lab", enums.ModeEnumerationOnly)
	if err != nil {
		t.Fatal(err)
	}
	for c.hits.Load() == 0 {
		time.Sleep(5 * time.Millisecond)
	}
	if err := c.orch.Pause(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	c.wait(id, enums.StatePaused)
	time.Sleep(100 * time.Millisecond) // let an in-flight response finish
	before := c.hits.Load()
	time.Sleep(1200 * time.Millisecond)
	if after := c.hits.Load(); after != before {
		t.Fatalf("a paused scan must send nothing: %d -> %d", before, after)
	}
	if err := c.orch.Resume(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	if row := c.wait(id, enums.StateCompleted, enums.StateFailed); row.State != enums.StateCompleted {
		t.Fatalf("after resume: %s %s", row.State, row.Error)
	}
	if hosts, _ := db.ListHosts(context.Background(), c.conn, id); len(hosts) != 1 {
		t.Errorf("the host must be stored once, got %d", len(hosts))
	}
}

func TestWorkerAPIRejectsUnauthenticatedAndForgedRequests(t *testing.T) {
	c := newCluster(t, 1)
	good := workerapi.SelfCheck{Passed: true, Problems: []string{}}
	for _, tok := range []string{"", "wrong-token-0123456789"} {
		if resp := c.post("/v1/lease", tok, workerapi.LeaseRequest{Worker: "w", SelfCheck: good}); resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("token %q: %d", tok, resp.StatusCode)
		}
	}
	if resp := c.post("/v1/lease", workerToken, workerapi.LeaseRequest{Worker: "w", SelfCheck: good}); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("lease without scans: %d", resp.StatusCode)
	}
	c.waitReady() // the manual lease above counts as a ready worker
	id, err := c.orch.Start(context.Background(), "lab", enums.ModeEnumerationOnly)
	if err != nil {
		t.Fatal(err)
	}
	c.wait(id, enums.StateMappingAttackSurface)

	// Lease the only task by hand.
	raw, _ := json.Marshal(workerapi.LeaseRequest{Worker: "w", SelfCheck: good})
	var task workerapi.Task
	for deadline := time.Now().Add(3 * time.Second); task.TaskID == "" && time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		req, _ := http.NewRequest(http.MethodPost, c.api.URL+"/v1/lease", bytes.NewReader(raw))
		req.Header.Set("Authorization", "Bearer "+workerToken)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode == http.StatusOK {
			_ = json.NewDecoder(resp.Body).Decode(&task)
		}
		resp.Body.Close()
	}
	if task.TaskID == "" || task.Snapshot.Hash() != task.SnapshotHash || task.Seed.Host != "127.0.0.1" || len(task.ProxyToken) < 16 {
		t.Fatalf("leased task: %+v", task)
	}
	// Results for tasks that are not leased to the caller are refused.
	forged := recon.Result{Host: "evil.example.com", Answering: true, Endpoints: []recon.Endpoint{{Host: "evil.example.com", Method: "GET", Path: "/", Source: "landing"}}}
	for name, r := range map[string]workerapi.ResultRequest{
		"unknown task": {ScanID: id, TaskID: "nope", Worker: "w", Result: forged},
		"other worker": {ScanID: id, TaskID: task.TaskID, Worker: "someone-else", Result: forged},
		"unknown scan": {ScanID: "nope", TaskID: task.TaskID, Worker: "w", Result: forged},
	} {
		if resp := c.post("/v1/result", workerToken, r); resp.StatusCode != http.StatusConflict {
			t.Errorf("%s: %d", name, resp.StatusCode)
		}
	}
	if resp := c.post("/v1/acquire", workerToken, workerapi.AcquireRequest{ScanID: id, TaskID: "nope", Host: "127.0.0.1"}); resp.StatusCode != http.StatusConflict {
		t.Errorf("acquire for an unleased task: %d", resp.StatusCode)
	}
	// A valid result is stored under the host that was leased, not the host the worker claims.
	if resp := c.post("/v1/result", workerToken, workerapi.ResultRequest{ScanID: id, TaskID: task.TaskID, Worker: "w", Result: forged}); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("result: %d", resp.StatusCode)
	}
	c.wait(id, enums.StateCompleted)
	hosts, _ := db.ListHosts(context.Background(), c.conn, id)
	if len(hosts) != 1 || hosts[0].Hostname != "127.0.0.1" {
		t.Errorf("stored host: %+v", hosts)
	}
	// The endpoint on a host outside the scope is in the map but can never be tested.
	cells, _ := db.ListCoverage(context.Background(), c.conn, id)
	for _, cell := range cells {
		if cell.Host == "evil.example.com" && cell.Status != enums.CoverageBlocked {
			t.Errorf("out-of-scope endpoint must be blocked: %+v", cell)
		}
	}
}

func TestProxyControlAPI(t *testing.T) {
	c := newCluster(t, 1)
	snap := tf.Snapshot(t, tf.SnapshotOpts{Mode: enums.ModeEnumerationOnly})
	ctx := context.Background()
	if err := egress.NewRemote(c.control.URL, "wrong-token-0123456789").Health(ctx); err == nil {
		t.Error("the control API must require its token")
	}
	r := egress.NewRemote(c.control.URL, controlToken)
	if err := r.Health(ctx); err != nil {
		t.Fatal(err)
	}
	if err := r.Register(ctx, "another-scan", "proxy-token-0123456789", snap); err == nil {
		t.Error("a snapshot of another scan must be refused")
	}
	if err := r.Register(ctx, snap.ScanID, "short", snap); err == nil {
		t.Error("a weak proxy token must be refused")
	}
	if err := r.Register(ctx, snap.ScanID, "proxy-token-0123456789", snap); err != nil {
		t.Fatal(err)
	}
	if err := r.Revoke(ctx, snap.ScanID); err != nil {
		t.Fatal(err)
	}
}

func TestSelfCheck(t *testing.T) {
	mk := func(dial func(context.Context, string) error) *worker.Worker {
		w, err := worker.New(worker.Options{Name: "w", APIURL: "http://control:8766", Token: workerToken,
			ProxyURL: "http://egress-proxy:3128", MustNotReach: []string{"1.1.1.1:443", "169.254.169.254:80"}, Dial: dial})
		if err != nil {
			t.Fatal(err)
		}
		return w
	}
	only := func(ok ...string) func(context.Context, string) error {
		return func(_ context.Context, addr string) error {
			if slices.Contains(ok, addr) {
				return nil
			}
			return errors.New("unreachable")
		}
	}
	if r := mk(only("egress-proxy:3128")).SelfCheck(context.Background()); !r.Passed {
		t.Errorf("isolated worker must pass: %v", r.Problems)
	}
	if r := mk(only()).SelfCheck(context.Background()); r.Passed || !strings.Contains(r.Problems[0], "egress proxy") {
		t.Errorf("proxy unreachable must fail: %+v", r)
	}
	if r := mk(only("egress-proxy:3128", "169.254.169.254:80")).SelfCheck(context.Background()); r.Passed || !strings.Contains(r.Problems[0], "169.254.169.254") {
		t.Errorf("reachable metadata must fail: %+v", r)
	}
	for _, o := range []worker.Options{
		{Name: "w", APIURL: "http://c", Token: "short", ProxyURL: "http://p:1"},
		{Name: "w", APIURL: "http://c", Token: workerToken, ProxyURL: ""},
		{Name: "w", APIURL: "http://c", Token: workerToken, ProxyURL: "http://user:pw@p:1"},
		{Name: "", APIURL: "http://c", Token: workerToken, ProxyURL: "http://p:1"},
	} {
		if _, err := worker.New(o); err == nil {
			t.Errorf("options %+v must be rejected", o)
		}
	}
}
