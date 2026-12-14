// Package cli implements the agentredteam command line (design §13.2). The local Web UI is the
// primary interface; the CLI serves automation and CI.
package cli

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/T3pp31/AgentRedTeaming/internal/artifacts"
	"github.com/T3pp31/AgentRedTeaming/internal/authz"
	"github.com/T3pp31/AgentRedTeaming/internal/config"
	"github.com/T3pp31/AgentRedTeaming/internal/db"
	"github.com/T3pp31/AgentRedTeaming/internal/egress"
	"github.com/T3pp31/AgentRedTeaming/internal/enums"
	"github.com/T3pp31/AgentRedTeaming/internal/llm"
	"github.com/T3pp31/AgentRedTeaming/internal/logging"
	"github.com/T3pp31/AgentRedTeaming/internal/orchestrator"
	"github.com/T3pp31/AgentRedTeaming/internal/scope"
	"github.com/T3pp31/AgentRedTeaming/internal/snapshot"
	"github.com/T3pp31/AgentRedTeaming/internal/target"
	"github.com/T3pp31/AgentRedTeaming/internal/web"
	"github.com/T3pp31/AgentRedTeaming/internal/worker"
)

// Exit codes returned by Run.
const (
	ExitOK      = 0
	ExitFailed  = 1 // check ran and failed (e.g. authorization not OK)
	ExitUsage   = 2 // invalid input / usage
	ExitRuntime = 3
)

const usage = `agentredteam: only for systems you own or are explicitly authorized to test.

Usage:
  agentredteam ui                [--app-config CONFIG.yaml]      start the local Web UI (recommended)
  agentredteam proxy             [--app-config CONFIG.yaml]      egress proxy process (Docker Compose)
  agentredteam worker            [--app-config CONFIG.yaml]      worker process (Docker Compose)
  agentredteam target validate   --config TARGET.yaml [--app-config CONFIG.yaml] [--mode MODE]
                                 [--resolver IP --resolver IP ...] [--dns-token TOKEN]
  agentredteam target add        --config TARGET.yaml [--app-config CONFIG.yaml]
  agentredteam target dns-token  --config TARGET.yaml [--app-config CONFIG.yaml]
  agentredteam target scope-hash --config TARGET.yaml
  agentredteam scope check       --config TARGET.yaml [--app-config CONFIG.yaml] URL...
  agentredteam scan run          --target NAME [--mode MODE] [--app-config CONFIG.yaml]
  agentredteam scan status       --scan SCAN_ID
  agentredteam scan pause | resume | stop --scan SCAN_ID
  agentredteam report export     --scan SCAN_ID [--format html|md]
  agentredteam findings list     --scan SCAN_ID
  agentredteam llm check         [--app-config CONFIG.yaml]
  agentredteam db init           [--app-config CONFIG.yaml]

"-c" is accepted as a short form of "--config".
`

// clock is the time source of the CLI boundary; tests replace it.
var clock = time.Now

type multiFlag []string

// String implements flag.Value.
func (m *multiFlag) String() string { return strings.Join(*m, ",") }

// Set implements flag.Value by appending each occurrence.
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

// Run executes the CLI and returns the process exit code.
func Run(args []string, stdout, stderr io.Writer) int {
	if len(args) >= 1 {
		switch args[0] {
		case "ui":
			return ui(args[1:], stdout, stderr)
		case "proxy":
			return proxyCmd(args[1:], stdout, stderr)
		case "worker":
			return workerCmd(args[1:], stdout, stderr)
		}
	}
	if len(args) < 2 {
		fmt.Fprint(stderr, usage)
		return ExitUsage
	}
	cmd := args[0] + " " + args[1]
	rest := args[2:]
	switch cmd {
	case "target scope-hash":
		return targetScopeHash(rest, stdout, stderr)
	case "target add":
		return targetAdd(rest, stdout, stderr)
	case "target dns-token":
		return targetDNSToken(rest, stdout, stderr)
	case "target validate":
		return targetValidate(rest, stdout, stderr)
	case "scope check":
		return scopeCheck(rest, stdout, stderr)
	case "scan run":
		return scanRun(rest, stdout, stderr)
	case "scan status", "scan pause", "scan resume", "scan stop":
		return scanByID(args[1], rest, stdout, stderr)
	case "report export", "findings list":
		return artifactOf(cmd, rest, stdout, stderr)
	case "llm check":
		return llmCheck(rest, stdout, stderr)
	case "db init":
		return dbInit(rest, stdout, stderr)
	}
	fmt.Fprint(stderr, usage)
	return ExitUsage
}

func newFlags(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	return fs
}

// targetFlag registers --config (design §13.2) and its short form -c on fs.
func targetFlag(fs *flag.FlagSet) *string {
	p := fs.String("config", "", "target YAML")
	fs.StringVar(p, "c", "", "target YAML (short for --config)")
	return p
}

func writeJSON(w io.Writer, v any) {
	b, _ := json.MarshalIndent(v, "", "  ")
	fmt.Fprintln(w, string(b))
}

func loadTarget(path string, stderr io.Writer) (*target.Target, bool) {
	if path == "" {
		fmt.Fprintln(stderr, "--config TARGET.yaml is required")
		return nil, false
	}
	t, err := target.LoadTarget(path)
	if err != nil {
		fmt.Fprintf(stderr, "invalid target config: %v\n", err)
		return nil, false
	}
	return t, true
}

func loadConfig(path string, stderr io.Writer) (config.Config, bool) {
	cfg, err := config.Load(path)
	if err != nil {
		fmt.Fprintf(stderr, "invalid config: %v\n", err)
		return config.Config{}, false
	}
	return cfg, true
}

// openDB opens the configured database, creating the schema if needed.
func openDB(cfg config.Config) (*sql.DB, error) {
	path, err := cfg.Storage.SQLitePath()
	if err != nil {
		return nil, err
	}
	return db.Init(path)
}

func targetScopeHash(args []string, stdout, stderr io.Writer) int {
	fs := newFlags("target scope-hash", stderr)
	cfgPath := targetFlag(fs)
	if fs.Parse(args) != nil {
		return ExitUsage
	}
	t, ok := loadTarget(*cfgPath, stderr)
	if !ok {
		return ExitUsage
	}
	fmt.Fprintln(stdout, t.ScopeHash())
	return ExitOK
}

func targetAdd(args []string, stdout, stderr io.Writer) int {
	fs := newFlags("target add", stderr)
	cfgPath := targetFlag(fs)
	appCfg := fs.String("app-config", "", "config.yaml (safe defaults if omitted)")
	if fs.Parse(args) != nil {
		return ExitUsage
	}
	cfg, ok := loadConfig(*appCfg, stderr)
	if !ok {
		return ExitUsage
	}
	t, ok := loadTarget(*cfgPath, stderr)
	if !ok {
		return ExitUsage
	}
	conn, err := openDB(cfg)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return ExitRuntime
	}
	defer conn.Close()
	id, err := db.UpsertTarget(context.Background(), conn, t, clock())
	if err != nil {
		fmt.Fprintln(stderr, err)
		return ExitRuntime
	}
	// The manifest named in the target file is stored with the target, so that scans started from
	// the UI or the CLI verify against the same text (its hash is recorded with every scan).
	out := map[string]any{"target_id": id, "name": t.Target.Name, "scope_hash": t.ScopeHash(), "verification_status": "pending"}
	if p := target.ManifestPath(*cfgPath, t); p != "" {
		raw, err := os.ReadFile(p) //nolint:gosec // operator-supplied path
		if err != nil {
			fmt.Fprintf(stderr, "authorization manifest: %v\n", err)
			return ExitUsage
		}
		m, hash, err := target.ParseManifest(raw)
		if err != nil {
			fmt.Fprintf(stderr, "invalid authorization manifest: %v\n", err)
			return ExitUsage
		}
		if err := db.SaveManifest(context.Background(), conn, id, m, string(raw), hash, clock()); err != nil {
			fmt.Fprintln(stderr, err)
			return ExitRuntime
		}
		out["manifest_hash"] = hash
	}
	writeJSON(stdout, out)
	return ExitOK
}

func targetDNSToken(args []string, stdout, stderr io.Writer) int {
	fs := newFlags("target dns-token", stderr)
	cfgPath := targetFlag(fs)
	appCfg := fs.String("app-config", "", "config.yaml (safe defaults if omitted)")
	if fs.Parse(args) != nil {
		return ExitUsage
	}
	cfg, ok := loadConfig(*appCfg, stderr)
	if !ok {
		return ExitUsage
	}
	t, ok := loadTarget(*cfgPath, stderr)
	if !ok {
		return ExitUsage
	}
	conn, err := openDB(cfg)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return ExitRuntime
	}
	defer conn.Close()
	// The nonce is bound to (target, scope_hash) and persisted, so repeated calls return the same
	// token until the scope changes (design §14.8).
	token, created, err := db.EnsureDNSToken(context.Background(), conn, t.Target.Name, t.ScopeHash(), authz.IssueToken, clock())
	if errors.Is(err, db.ErrTargetNotFound) {
		fmt.Fprintf(stderr, "%v: run \"agentredteam target add\" first\n", err)
		return ExitUsage
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return ExitRuntime
	}
	type record struct {
		Name  string `json:"name"`
		Type  string `json:"type"`
		Value string `json:"value"`
	}
	recs := []record{}
	for _, d := range authz.VerificationDomains(t) {
		recs = append(recs, record{authz.RecordName(d), "TXT", authz.ExpectedTXTValue(token)})
	}
	writeJSON(stdout, map[string]any{
		"target": t.Target.Name, "scope_hash": t.ScopeHash(), "token": token, "newly_issued": created, "records": recs,
	})
	return ExitOK
}

// storedDNSToken returns the token persisted for the target's current scope, or "" when the target
// is not registered or no token was issued. The database is not created as a side effect of
// validation when the target was never added.
func storedDNSToken(cfg config.Config, t *target.Target) (string, error) {
	path, err := cfg.Storage.SQLitePath()
	if err != nil {
		return "", err
	}
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	conn, err := openDB(cfg)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	token, _, err := db.LookupDNSToken(context.Background(), conn, t.Target.Name, t.ScopeHash())
	if errors.Is(err, db.ErrTargetNotFound) {
		return "", nil
	}
	return token, err
}

func targetValidate(args []string, stdout, stderr io.Writer) int {
	fs := newFlags("target validate", stderr)
	cfgPath := targetFlag(fs)
	appCfg := fs.String("app-config", "", "config.yaml (safe defaults if omitted)")
	modeStr := fs.String("mode", string(enums.ModeEnumerationOnly), "scan mode to authorize")
	token := fs.String("dns-token", "", "DNS TXT verification token (default: token stored by \"target dns-token\")")
	var resolvers multiFlag
	fs.Var(&resolvers, "resolver", fmt.Sprintf("DNS resolver IP for TXT checks (repeat; at least %d distinct)", authz.MinResolvers))
	if fs.Parse(args) != nil {
		return ExitUsage
	}
	cfg, ok := loadConfig(*appCfg, stderr)
	if !ok {
		return ExitUsage
	}
	mode, err := enums.ParseScanMode(*modeStr)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return ExitUsage
	}
	t, ok := loadTarget(*cfgPath, stderr)
	if !ok {
		return ExitUsage
	}
	in := authz.Input{Target: t, Config: cfg, Mode: mode, DNSToken: *token}
	needsDNS := !cfg.Safety.LabMode && cfg.Safety.RequireDNSTXTVerification && len(authz.VerificationDomains(t)) > 0
	if in.DNSToken == "" && needsDNS {
		if in.DNSToken, err = storedDNSToken(cfg, t); err != nil {
			fmt.Fprintln(stderr, err)
			return ExitRuntime
		}
	}
	if p := target.ManifestPath(*cfgPath, t); p != "" {
		m, hash, err := target.LoadManifest(p)
		if err != nil {
			fmt.Fprintf(stderr, "invalid authorization manifest: %v\n", err)
			return ExitUsage
		}
		in.Manifest, in.ManifestHash = m, hash
	}
	for _, r := range resolvers {
		in.Resolvers = append(in.Resolvers, authz.NewNetResolver(r))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	res := authz.Verify(ctx, in, clock())
	writeJSON(stdout, res)
	if !res.OK {
		return ExitFailed
	}
	return ExitOK
}

func scopeCheck(args []string, stdout, stderr io.Writer) int {
	fs := newFlags("scope check", stderr)
	cfgPath := targetFlag(fs)
	appCfg := fs.String("app-config", "", "config.yaml (safe defaults if omitted)")
	if fs.Parse(args) != nil {
		return ExitUsage
	}
	if fs.NArg() == 0 {
		fmt.Fprintln(stderr, "at least one URL is required")
		return ExitUsage
	}
	cfg, ok := loadConfig(*appCfg, stderr)
	if !ok {
		return ExitUsage
	}
	t, ok := loadTarget(*cfgPath, stderr)
	if !ok {
		return ExitUsage
	}
	m, err := scope.NewMatcher(t.Scope, t.Exclusions, snapshot.MatcherOptions(cfg))
	if err != nil {
		fmt.Fprintln(stderr, err)
		return ExitUsage
	}
	type out struct {
		URL     string `json:"url"`
		Allowed bool   `json:"allowed"`
		Reason  string `json:"reason"`
		Entry   string `json:"entry,omitempty"`
		Role    string `json:"role,omitempty"`
	}
	results := []out{}
	for _, u := range fs.Args() {
		d := m.CheckURL(u)
		o := out{URL: u, Allowed: d.Allowed, Reason: d.Reason, Role: string(d.Role())}
		if d.Entry != nil {
			o.Entry = d.Entry.Label()
		}
		results = append(results, o)
	}
	writeJSON(stdout, results)
	return ExitOK
}

func dbInit(args []string, stdout, stderr io.Writer) int {
	fs := newFlags("db init", stderr)
	appCfg := fs.String("app-config", "", "config.yaml (safe defaults if omitted)")
	if fs.Parse(args) != nil {
		return ExitUsage
	}
	cfg, ok := loadConfig(*appCfg, stderr)
	if !ok {
		return ExitUsage
	}
	conn, err := openDB(cfg)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return ExitRuntime
	}
	if err := conn.Close(); err != nil {
		fmt.Fprintln(stderr, err)
		return ExitRuntime
	}
	path, _ := cfg.Storage.SQLitePath()
	fmt.Fprintf(stdout, "initialized %s\n", path)
	return ExitOK
}

// ui starts the local Web UI and blocks until interrupted.
func ui(args []string, stdout, stderr io.Writer) int {
	fs := newFlags("ui", stderr)
	appCfg := fs.String("app-config", "", "config.yaml (safe defaults if omitted)")
	if fs.Parse(args) != nil {
		return ExitUsage
	}
	cfg, ok := loadConfig(*appCfg, stderr)
	if !ok {
		return ExitUsage
	}
	if !cfg.UI.Enabled {
		fmt.Fprintln(stderr, "the Web UI is disabled (ui.enabled: false)")
		return ExitUsage
	}
	conn, err := openDB(cfg)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return ExitRuntime
	}
	defer conn.Close()
	logger := logging.New(stderr, logging.Options{})
	orch, err := newOrchestrator(cfg, conn, logger)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return ExitRuntime
	}
	defer orch.Close()
	if cfg.Workers.APIListen != "" {
		// Compose topology: worker processes reach this API on the internal control network.
		api := &http.Server{Addr: cfg.Workers.APIListen, Handler: orch.WorkerAPI(), ReadHeaderTimeout: 10 * time.Second}
		go func() {
			if err := api.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				logger.Error("worker API stopped", "err", err)
			}
		}()
		defer api.Close()
	}
	srv, err := web.New(web.Options{Config: cfg, DB: conn, Logger: logger, Scans: orch})
	if err != nil {
		fmt.Fprintln(stderr, err)
		return ExitRuntime
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	fmt.Fprintln(stdout, "AgentRedTeaming Web UI")
	fmt.Fprintln(stdout, "  Only test systems that you own or are explicitly authorized to test.")
	if cfg.UI.ExposeToNetwork && !cfg.UI.PublishedLocally {
		fmt.Fprintln(stdout, "  WARNING: ui.expose_to_network is enabled. The UI is reachable from other hosts over plain HTTP.")
	}
	fmt.Fprintf(stdout, "\n  Open this URL in your browser (it signs you in):\n    %s\n\n", srv.LoginURL())
	fmt.Fprintf(stdout, "  Or open http://%s/login and enter the token:\n    %s\n\n", srv.BrowserAddr(), srv.Token())
	fmt.Fprintln(stdout, "  The token changes every time the UI starts. Press Ctrl+C to stop.")

	if err := srv.ListenAndServe(ctx); err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintln(stderr, err)
		return ExitRuntime
	}
	return ExitOK
}

// llmCheck verifies connectivity and structured-output capability of the configured endpoint.
func llmCheck(args []string, stdout, stderr io.Writer) int {
	fs := newFlags("llm check", stderr)
	appCfg := fs.String("app-config", "", "config.yaml (safe defaults if omitted)")
	if fs.Parse(args) != nil {
		return ExitUsage
	}
	cfg, ok := loadConfig(*appCfg, stderr)
	if !ok {
		return ExitUsage
	}
	gw, err := llm.New(llm.Options{Config: cfg.LLM})
	if err != nil {
		fmt.Fprintln(stderr, err)
		return ExitUsage
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(cfg.LLM.TimeoutSeconds)*time.Second*5)
	defer cancel()
	res := gw.Check(ctx)
	writeJSON(stdout, res)
	if !res.OK {
		return ExitFailed
	}
	return ExitOK
}

func modelProfiles(cfg config.Config) map[string]string {
	return map[string]string{"planner": cfg.LLM.PlannerModel, "explorer": cfg.LLM.ExplorerModel,
		"verifier": cfg.LLM.VerifierModel, "reporter": cfg.LLM.ReporterModel}
}

func newOrchestrator(cfg config.Config, conn *sql.DB, logger *slog.Logger) (*orchestrator.Orchestrator, error) {
	opts := orchestrator.Options{Config: cfg, DB: conn, Logger: logger, ModelProfiles: modelProfiles(cfg)}
	if !cfg.LLM.EndpointIsLocal() {
		opts.LLMEndpoint = cfg.LLM.BaseURL // recorded because target data may leave this machine
	}
	return orchestrator.New(opts)
}

func scanSummary(row db.ScanRow) map[string]any {
	return map[string]any{
		"scan_id": row.ID, "target": row.TargetName, "mode": row.Mode, "state": row.State, "paused_by": row.PausedBy,
		"resumable": row.Resumable, "requested_state": row.RequestedState, "error": row.Error,
		"started_at": row.StartedAt, "ended_at": row.EndedAt, "artifact_dir": row.ArtifactDir,
	}
}

// scanRun runs a scan in the foreground until it finishes. Ctrl+C stops the scan cleanly.
func scanRun(args []string, stdout, stderr io.Writer) int {
	fs := newFlags("scan run", stderr)
	targetName := fs.String("target", "", "name of a registered target")
	modeStr := fs.String("mode", string(enums.ModeEnumerationOnly), "scan mode")
	appCfg := fs.String("app-config", "", "config.yaml (safe defaults if omitted)")
	if fs.Parse(args) != nil {
		return ExitUsage
	}
	cfg, ok := loadConfig(*appCfg, stderr)
	if !ok {
		return ExitUsage
	}
	mode, err := enums.ParseScanMode(*modeStr)
	if err != nil || *targetName == "" {
		fmt.Fprintln(stderr, "--target NAME and a valid --mode are required")
		return ExitUsage
	}
	conn, err := openDB(cfg)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return ExitRuntime
	}
	defer conn.Close()
	if cfg.Workers.APIListen != "" {
		fmt.Fprintln(stderr, "in the Docker Compose topology scans are started from the Web UI of the running control service")
		return ExitUsage
	}
	orch, err := newOrchestrator(cfg, conn, logging.New(stderr, logging.Options{Level: slog.LevelWarn}))
	if err != nil {
		fmt.Fprintln(stderr, err)
		return ExitRuntime
	}
	defer orch.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	id, err := orch.Start(ctx, *targetName, mode)
	if err != nil {
		var ae *orchestrator.AuthorizationError
		if errors.As(err, &ae) {
			writeJSON(stdout, ae.Result)
			return ExitFailed
		}
		fmt.Fprintln(stderr, err)
		return ExitFailed
	}
	fmt.Fprintf(stderr, "scan %s started\n", id)
	last := enums.ScanState("")
	ticker := time.NewTicker(300 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			fmt.Fprintln(stderr, "interrupted: stopping the scan")
			_ = orch.Stop(context.Background(), id)
			ctx = context.Background() // keep polling until the scan has stopped
		case <-ticker.C:
		}
		row, err := db.GetScan(context.Background(), conn, id)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return ExitRuntime
		}
		if row.State != last {
			fmt.Fprintf(stderr, "state: %s\n", row.State)
			last = row.State
		}
		if row.Terminal() {
			orch.Wait()
			writeJSON(stdout, scanSummary(row))
			if row.State != enums.StateCompleted {
				return ExitFailed
			}
			return ExitOK
		}
	}
}

// scanByID implements "scan status|pause|resume|stop" against the scan's database row. Control
// requests are picked up by the process that runs the scan (the UI or "scan run").
func scanByID(action string, args []string, stdout, stderr io.Writer) int {
	fs := newFlags("scan "+action, stderr)
	scanID := fs.String("scan", "", "scan id")
	appCfg := fs.String("app-config", "", "config.yaml (safe defaults if omitted)")
	if fs.Parse(args) != nil {
		return ExitUsage
	}
	cfg, ok := loadConfig(*appCfg, stderr)
	if !ok || *scanID == "" {
		fmt.Fprintln(stderr, "--scan SCAN_ID is required")
		return ExitUsage
	}
	conn, err := openDB(cfg)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return ExitRuntime
	}
	defer conn.Close()
	ctx := context.Background()
	row, err := db.GetScan(ctx, conn, *scanID)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return ExitFailed
	}
	switch action {
	case "pause":
		err = db.RequestScanState(ctx, conn, row.ID, enums.StatePaused)
	case "stop":
		err = db.RequestScanState(ctx, conn, row.ID, enums.StateStopped)
	case "resume":
		switch {
		case row.State != enums.StatePaused:
			err = errors.New("only a paused scan can be resumed")
		case !row.Resumable:
			err = errors.New("this scan cannot be resumed: its authorization has expired")
		default:
			err = db.RequestScanState(ctx, conn, row.ID, enums.StateResuming)
		}
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return ExitFailed
	}
	if row, err = db.GetScan(ctx, conn, row.ID); err != nil {
		fmt.Fprintln(stderr, err)
		return ExitRuntime
	}
	writeJSON(stdout, scanSummary(row))
	return ExitOK
}

// artifactOf prints an artifact path ("report export") or content ("findings list").
func artifactOf(kind string, args []string, stdout, stderr io.Writer) int {
	fs := newFlags(kind, stderr)
	scanID := fs.String("scan", "", "scan id")
	format := fs.String("format", "html", "report format: html or md")
	appCfg := fs.String("app-config", "", "config.yaml (safe defaults if omitted)")
	if fs.Parse(args) != nil {
		return ExitUsage
	}
	cfg, ok := loadConfig(*appCfg, stderr)
	if !ok || *scanID == "" {
		fmt.Fprintln(stderr, "--scan SCAN_ID is required")
		return ExitUsage
	}
	dir, err := artifacts.NewDir(cfg.Scan.ArtifactDir, *scanID)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return ExitUsage
	}
	if kind == "findings list" {
		findings, err := artifacts.ReadJSONL[artifacts.Finding](dir.FindingsJSONL())
		if err != nil {
			fmt.Fprintln(stderr, err)
			return ExitFailed
		}
		if findings == nil {
			findings = []artifacts.Finding{}
		}
		writeJSON(stdout, findings)
		return ExitOK
	}
	if *format != "html" && *format != "md" {
		fmt.Fprintln(stderr, "--format must be html or md")
		return ExitUsage
	}
	path := dir.ReportPath(*format)
	if _, err := os.Stat(path); err != nil {
		fmt.Fprintln(stderr, "the report does not exist yet: "+path)
		return ExitFailed
	}
	fmt.Fprintln(stdout, path)
	return ExitOK
}

// proxyCmd runs the standalone egress proxy of the Docker Compose topology (design §17.1).
func proxyCmd(args []string, stdout, stderr io.Writer) int {
	fs := newFlags("proxy", stderr)
	appCfg := fs.String("app-config", "", "config.yaml (safe defaults if omitted)")
	if fs.Parse(args) != nil {
		return ExitUsage
	}
	cfg, ok := loadConfig(*appCfg, stderr)
	if !ok {
		return ExitUsage
	}
	token := os.Getenv(cfg.Egress.ControlTokenEnv)
	if len(token) < 16 {
		fmt.Fprintf(stderr, "%s must be set to a secret of at least 16 characters\n", cfg.Egress.ControlTokenEnv)
		return ExitUsage
	}
	logger := logging.New(stderr, logging.Options{})
	p := egress.NewProxy(egress.Options{
		MaxConnectionsPerSecond: cfg.Egress.MaxConnectionsPerSecond, MaxConcurrent: cfg.Egress.MaxConcurrentConnections,
		// Every refused connection is logged: it is either a bug in a tool or an attempt to leave the scope.
		OnEvent: func(e egress.Event) {
			if !e.Allowed {
				logging.Event(context.Background(), logging.With(logger, e.ScanID, "", "egress-proxy"), "scope.violation_attempt",
					"connection refused", slog.String("host", e.Host), slog.Int("port", e.Port), slog.String("reason", e.Reason))
			}
		},
	})
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	proxySrv := &http.Server{Addr: cfg.Egress.Listen, Handler: p, ReadHeaderTimeout: 10 * time.Second}
	controlSrv := &http.Server{Addr: cfg.Egress.ControlListen, Handler: p.ControlHandler(token), ReadHeaderTimeout: 10 * time.Second}
	errc := make(chan error, 2)
	go func() { errc <- proxySrv.ListenAndServe() }()
	go func() { errc <- controlSrv.ListenAndServe() }()
	fmt.Fprintf(stdout, "egress proxy listening on %s (control API on %s); no scan is registered, so all traffic is refused\n",
		cfg.Egress.Listen, cfg.Egress.ControlListen)
	select {
	case err := <-errc:
		fmt.Fprintln(stderr, err)
		return ExitRuntime
	case <-ctx.Done():
		_ = proxySrv.Close()
		_ = controlSrv.Close()
		return ExitOK
	}
}

// workerCmd runs a worker process of the Docker Compose topology (design §17.1).
func workerCmd(args []string, stdout, stderr io.Writer) int {
	fs := newFlags("worker", stderr)
	appCfg := fs.String("app-config", "", "config.yaml (safe defaults if omitted)")
	if fs.Parse(args) != nil {
		return ExitUsage
	}
	cfg, ok := loadConfig(*appCfg, stderr)
	if !ok {
		return ExitUsage
	}
	if cfg.Workers.APIURL == "" {
		fmt.Fprintln(stderr, "workers.api_url is required for a worker process")
		return ExitUsage
	}
	name, _ := os.Hostname()
	// What a worker must never reach directly (design §17.3): the configured canaries, the LLM
	// endpoint, the cloud metadata address and the Docker host gateway.
	mustNot := append([]string{}, cfg.Egress.SelfCheckTargets...)
	if u, err := url.Parse(cfg.LLM.BaseURL); err == nil && u.Host != "" {
		port := u.Port()
		if port == "" {
			port = map[string]string{"http": "80", "https": "443"}[u.Scheme]
		}
		mustNot = append(mustNot, net.JoinHostPort(u.Hostname(), port))
	}
	mustNot = append(mustNot, "169.254.169.254:80", "host.docker.internal:80")
	w, err := worker.New(worker.Options{
		Name: "worker-" + name, APIURL: cfg.Workers.APIURL, Token: os.Getenv(cfg.Workers.TokenEnv),
		ProxyURL: cfg.Egress.ProxyURL, MustNotReach: mustNot, Logger: logging.New(stderr, logging.Options{}),
	})
	if err != nil {
		fmt.Fprintln(stderr, err)
		return ExitUsage
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	fmt.Fprintf(stdout, "worker %s started (worker API %s, egress proxy %s)\n", "worker-"+name, cfg.Workers.APIURL, cfg.Egress.ProxyURL)
	_ = w.Run(ctx)
	return ExitOK
}
