// Package orchestrator implements the Scan Orchestrator (design §7, §9): it authorizes a scan,
// fixes its policy snapshot, dispatches tasks to workers, owns every state transition and handles
// pause, resume and stop.
//
// Only the orchestrator changes scan state. Workers return results; they never touch state.
//
// Supported in this version: mode "enumeration_only" (phases 0, 1 and report). Workers run inside
// the orchestrator process and reach targets only through the scope-aware HTTP client and the
// egress proxy.
package orchestrator

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/T3pp31/AgentRedTeaming/internal/artifacts"
	"github.com/T3pp31/AgentRedTeaming/internal/audit"
	"github.com/T3pp31/AgentRedTeaming/internal/authz"
	"github.com/T3pp31/AgentRedTeaming/internal/config"
	"github.com/T3pp31/AgentRedTeaming/internal/db"
	"github.com/T3pp31/AgentRedTeaming/internal/egress"
	"github.com/T3pp31/AgentRedTeaming/internal/enums"
	"github.com/T3pp31/AgentRedTeaming/internal/policy"
	"github.com/T3pp31/AgentRedTeaming/internal/ratelimit"
	"github.com/T3pp31/AgentRedTeaming/internal/redact"
	"github.com/T3pp31/AgentRedTeaming/internal/scope"
	"github.com/T3pp31/AgentRedTeaming/internal/snapshot"
	"github.com/T3pp31/AgentRedTeaming/internal/target"
)

// VulnerabilityClasses are the coverage classes tracked per endpoint (design §10.1).
var VulnerabilityClasses = []string{"authorization", "injection", "ssrf", "file_upload", "session", "configuration"}

// ErrNotAuthorized is returned by Start when authorization verification fails.
var ErrNotAuthorized = errors.New("scan is not authorized")

// AuthorizationError carries the verification result that blocked a scan.
type AuthorizationError struct{ Result authz.Result }

func (e *AuthorizationError) Error() string {
	return ErrNotAuthorized.Error() + ": " + strings.Join(e.Result.Errors, "; ")
}

// Unwrap lets errors.Is(err, ErrNotAuthorized) succeed.
func (e *AuthorizationError) Unwrap() error { return ErrNotAuthorized }

// Options configure New.
type Options struct {
	Config config.Config
	DB     *sql.DB
	// Resolvers are used for DNS TXT verification; nil builds them from safety.dns_resolvers.
	Resolvers []authz.TXTResolver
	// ProxyResolver resolves target names in the embedded egress proxy; nil uses the system resolver.
	ProxyResolver egress.Resolver
	Redactor      *redact.Redactor
	Logger        *slog.Logger
	// Now is the time source; nil means time.Now.
	Now func() time.Time
	// ControlInterval is how often pause / stop requests are polled; 0 means 500ms.
	ControlInterval time.Duration
	// ModelProfiles and LLMEndpoint are recorded in scan.json (design §12.8).
	ModelProfiles map[string]string
	LLMEndpoint   string
	// Getenv reads the shared secrets of the Compose topology; nil means os.Getenv.
	Getenv func(string) string
}

// Orchestrator runs scans. It is safe for concurrent use.
type Orchestrator struct {
	opts      Options
	cfg       config.Config
	db        *sql.DB
	now       func() time.Time
	log       *slog.Logger
	redactor  *redact.Redactor
	proxy     *egress.Proxy
	proxyAddr string
	proxySrv  *http.Server
	// remote is the standalone egress proxy of the Compose topology (nil in development mode).
	remote *egress.Remote
	// workerToken authenticates worker processes at the worker API.
	workerToken string
	wg          sync.WaitGroup

	mu      sync.Mutex
	running map[string]context.CancelFunc
	// audits maps a scan to its JSONL audit logger, so proxy events can be attributed.
	audits map[string]*audit.Logger
	// runs holds the running scans for the worker API.
	runs map[string]*scanRun
	// workers records when each worker process last asked for work and whether its self-check passed.
	workers map[string]workerInfo
}

// New builds an orchestrator. With egress.embedded_dev_proxy it starts the egress proxy inside this
// process on a loopback port. Scans that were active when the application last stopped are marked
// as failed.
func New(opts Options) (*Orchestrator, error) {
	if opts.DB == nil {
		return nil, errors.New("orchestrator: database is required")
	}
	o := &Orchestrator{opts: opts, cfg: opts.Config, db: opts.DB, now: opts.Now, log: opts.Logger, redactor: opts.Redactor,
		running: map[string]context.CancelFunc{}, audits: map[string]*audit.Logger{},
		runs: map[string]*scanRun{}, workers: map[string]workerInfo{}}
	if o.now == nil {
		o.now = time.Now
	}
	if o.log == nil {
		o.log = slog.New(slog.DiscardHandler)
	}
	if o.redactor == nil {
		o.redactor = redact.New(nil)
	}
	if o.opts.ControlInterval <= 0 {
		o.opts.ControlInterval = 500 * time.Millisecond
	}
	if o.opts.Resolvers == nil {
		for _, r := range o.cfg.Safety.DNSResolvers {
			o.opts.Resolvers = append(o.opts.Resolvers, authz.NewNetResolver(r))
		}
	}
	if n, err := db.FailInterruptedScans(context.Background(), o.db, o.now()); err != nil {
		return nil, err
	} else if n > 0 {
		o.log.Warn("marked interrupted scans as failed", "count", n)
	}
	if o.cfg.Egress.EmbeddedDevProxy {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return nil, fmt.Errorf("orchestrator: embedded egress proxy: %w", err)
		}
		o.proxy = egress.NewProxy(egress.Options{
			Resolver: opts.ProxyResolver, OnEvent: o.onProxyEvent, Now: o.now,
			MaxConnectionsPerSecond: o.cfg.Egress.MaxConnectionsPerSecond, MaxConcurrent: o.cfg.Egress.MaxConcurrentConnections,
		})
		o.proxyAddr = ln.Addr().String()
		o.proxySrv = &http.Server{Handler: o.proxy, ReadHeaderTimeout: 10 * time.Second}
		go func() { _ = o.proxySrv.Serve(ln) }()
	}
	if o.cfg.Workers.APIListen != "" {
		getenv := opts.Getenv
		if getenv == nil {
			getenv = os.Getenv
		}
		controlToken := getenv(o.cfg.Egress.ControlTokenEnv)
		o.workerToken = getenv(o.cfg.Workers.TokenEnv)
		if len(controlToken) < 16 || len(o.workerToken) < 16 {
			return nil, fmt.Errorf("orchestrator: %s and %s must be set to secrets of at least 16 characters",
				o.cfg.Egress.ControlTokenEnv, o.cfg.Workers.TokenEnv)
		}
		o.remote = egress.NewRemote(o.cfg.Egress.ControlURL, controlToken)
	}
	return o, nil
}

// EgressReady reports whether scans can be started, and if not, why (design §17.3: without the
// supported topology a scan does not start unless the developer override is set).
func (o *Orchestrator) EgressReady() (bool, string) {
	if o.proxy != nil {
		return true, "embedded development proxy (no container-level network isolation)"
	}
	if o.remote != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := o.remote.Health(ctx); err != nil {
			return false, "the egress proxy does not answer; scans are not started without it (fail closed)"
		}
		if n := o.readyWorkers(); n == 0 {
			return false, "no worker has passed its network self-check and asked for work yet"
		}
		return true, ""
	}
	return false, "no egress proxy is available: scans need the Docker Compose topology or the explicit developer override egress.embedded_dev_proxy"
}

// Close stops all running scans and the embedded proxy, and waits for them.
func (o *Orchestrator) Close() {
	o.mu.Lock()
	for _, cancel := range o.running {
		cancel()
	}
	o.mu.Unlock()
	o.wg.Wait()
	if o.proxySrv != nil {
		_ = o.proxySrv.Close()
	}
}

// Wait blocks until the scan's goroutines have finished (used by the CLI and tests).
func (o *Orchestrator) Wait() { o.wg.Wait() }

func (o *Orchestrator) onProxyEvent(e egress.Event) {
	if e.Allowed {
		return // allowed connections are covered by the policy decision events
	}
	o.mu.Lock()
	logger := o.audits[e.ScanID]
	o.mu.Unlock()
	if logger != nil {
		_, _ = logger.Emit("scope.violation_attempt", e.ScanID, "", "egress-proxy", e)
	}
	o.dbAudit("scope.violation_attempt", e.ScanID, "egress-proxy", e)
}

func (o *Orchestrator) dbAudit(eventType, scanID, actor string, payload any) {
	ev, err := audit.NewEvent(eventType, scanID, "", actor, payload, o.redactor, o.now())
	if err == nil {
		err = db.InsertAuditEvent(context.Background(), o.db, ev.EventID, scanID, "", ev.Actor, ev.EventType, ev.Payload, ev.CreatedAt)
	}
	if err != nil {
		o.log.Error("audit event not stored", "event_type", eventType, "err", err)
	}
}

// scanRun is the state of one running scan.
type scanRun struct {
	id       string
	target   *target.Target
	snap     snapshot.PolicySnapshot
	matcher  *scope.Matcher
	engine   *policy.Engine
	limiter  *ratelimit.Limiter
	monitor  *authz.Monitor
	dir      *artifacts.Dir
	audit    *audit.Logger
	token    string
	lastAuth time.Time
	// queue and inflight are the dispatch state used by the worker API (remote workers).
	queue    *seedQueue
	dmu      sync.Mutex
	active   bool
	inflight map[string]leased
}

// Start authorizes and starts a scan of the registered target. It returns once the scan is
// running; progress is observed through the database. The error wraps ErrNotAuthorized when
// verification fails; nothing is sent to the target in that case.
func (o *Orchestrator) Start(ctx context.Context, targetName string, mode enums.ScanMode) (string, error) {
	if mode != enums.ModeEnumerationOnly {
		return "", fmt.Errorf("scan mode %q is not implemented yet; only enumeration_only is available", mode)
	}
	if ok, why := o.EgressReady(); !ok {
		return "", errors.New(why)
	}
	t, sum, err := db.LoadTarget(ctx, o.db, targetName)
	if err != nil {
		return "", err
	}
	m, manifestHash, _, err := db.LatestManifest(ctx, o.db, sum.ID)
	if err != nil {
		return "", err
	}
	in := authz.Input{Target: t, Manifest: m, ManifestHash: manifestHash, Config: o.cfg, Mode: mode, Resolvers: o.opts.Resolvers}
	if !o.cfg.Safety.LabMode && o.cfg.Safety.RequireDNSTXTVerification {
		if in.DNSToken, _, err = db.LookupDNSToken(ctx, o.db, t.Target.Name, t.ScopeHash()); err != nil {
			return "", err
		}
	}
	// Phase 0: authorization. Verified again here, at start, whatever an earlier check said.
	res := authz.Verify(ctx, in, o.now())
	status := "verified"
	if !res.OK {
		status = "failed"
	}
	if err := db.SetVerificationStatus(ctx, o.db, sum.ID, status); err != nil {
		return "", err
	}
	if !res.OK {
		o.dbAudit("authorization.failed", "", "orchestrator", map[string]any{"target": targetName, "mode": mode, "result": res})
		return "", &AuthorizationError{Result: res}
	}

	scanID, err := db.NewID()
	if err != nil {
		return "", err
	}
	token, err := db.NewID()
	if err != nil {
		return "", err
	}
	snap, err := snapshot.Build(snapshot.BuildInput{ScanID: scanID, Target: t, Manifest: m, Authorization: res,
		Config: o.cfg, Mode: mode, Now: o.now()})
	if err != nil {
		return "", err
	}
	// The egress proxy itself is a system endpoint that target traffic must never reach.
	// (In the Compose topology it is covered by egress.proxy_url and egress.internal_network_cidrs.)
	if o.proxy != nil {
		ph, pp := egress.HostPort(tcpAddr(o.proxyAddr))
		snap.ProtectedEndpoints = append(snap.ProtectedEndpoints, scope.ProtectedEndpoint{Host: ph, Port: pp})
	}
	matcher, err := snap.Matcher()
	if err != nil {
		return "", err
	}
	engine, err := policy.NewEngine(snap, nil)
	if err != nil {
		return "", err
	}
	dir, err := artifacts.NewDir(o.cfg.Scan.ArtifactDir, scanID)
	if err != nil {
		return "", err
	}
	if err := dir.Create(); err != nil {
		return "", err
	}
	logger, err := audit.NewLoggerWithClock(dir.AuditJSONL(), o.redactor, o.now)
	if err != nil {
		return "", err
	}
	if err := db.CreateScan(ctx, o.db, scanID, sum.ID, mode, dir.Root, o.now()); err != nil {
		return "", err
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		return "", err
	}
	if err := db.SavePolicySnapshot(ctx, o.db, scanID, snap.Version, snap.Hash(), snap.ParentHash, string(raw), o.now()); err != nil {
		return "", err
	}
	run := &scanRun{id: scanID, target: t, snap: snap, matcher: matcher, engine: engine, dir: dir, audit: logger, token: token,
		limiter:  ratelimit.New(snap.GlobalRateLimitRPS, snap.PerHostRateLimitRPS),
		monitor:  authz.NewMonitor(in),
		lastAuth: o.now()}
	o.emit(run, "scan.created", map[string]any{"target": targetName, "mode": mode, "scope_hash": snap.ScopeHash})
	o.emit(run, "authorization.verified", map[string]any{"target": targetName, "mode": mode, "result": res})
	o.emit(run, "policy.snapshot_created", map[string]any{"snapshot_hash": snap.Hash(), "version": snap.Version,
		"manifest_hash": snap.ManifestHash, "self_attested": snap.SelfAttested})

	runCtx, cancel := context.WithCancel(context.Background())
	o.mu.Lock()
	o.running[scanID] = cancel
	o.audits[scanID] = logger
	o.runs[scanID] = run
	o.mu.Unlock()
	o.wg.Add(1)
	go func() {
		defer o.wg.Done()
		defer cancel()
		o.execute(runCtx, run)
		o.mu.Lock()
		delete(o.running, scanID)
		delete(o.audits, scanID)
		delete(o.runs, scanID)
		o.mu.Unlock()
	}()
	return scanID, nil
}

type tcpAddr string

// Network and String implement net.Addr for the proxy address string.
func (a tcpAddr) Network() string { return "tcp" }
func (a tcpAddr) String() string  { return string(a) }

// emit writes an audit event to the scan's JSONL log and to the database.
func (o *Orchestrator) emit(run *scanRun, eventType string, payload any) {
	if _, err := run.audit.Emit(eventType, run.id, "", "orchestrator", payload); err != nil {
		o.log.Error("audit log write failed", "scan_id", run.id, "err", err)
	}
	o.dbAudit(eventType, run.id, "orchestrator", payload)
}

func (o *Orchestrator) setState(run *scanRun, u db.StateUpdate) {
	if err := db.SetScanState(context.Background(), o.db, run.id, u, o.now()); err != nil {
		o.log.Error("state update failed", "scan_id", run.id, "state", u.State, "err", err)
		return
	}
	payload := map[string]any{"state": u.State}
	if u.State == enums.StatePaused {
		payload["paused_by"], payload["resumable"] = u.PausedBy, u.Resumable
	}
	if u.Error != "" {
		payload["error"] = u.Error
	}
	event := "scan.state_changed"
	switch u.State {
	case enums.StatePaused:
		event = "scan.paused"
	case enums.StateStopped:
		event = "scan.stopped"
	}
	o.emit(run, event, payload)
}
