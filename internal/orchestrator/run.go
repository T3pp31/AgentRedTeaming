package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/T3pp31/AgentRedTeaming/internal/authz"
	"github.com/T3pp31/AgentRedTeaming/internal/db"
	"github.com/T3pp31/AgentRedTeaming/internal/egress"
	"github.com/T3pp31/AgentRedTeaming/internal/enums"
	"github.com/T3pp31/AgentRedTeaming/internal/httpclient"
	"github.com/T3pp31/AgentRedTeaming/internal/policy"
	"github.com/T3pp31/AgentRedTeaming/internal/recon"
	"github.com/T3pp31/AgentRedTeaming/internal/report"
)

type outcome int

const (
	outcomeDone outcome = iota
	outcomeStopped
)

// seedQueue is the list of seeds still to be probed. A seed interrupted by a pause is put back.
type seedQueue struct {
	mu    sync.Mutex
	seeds []recon.Seed
}

func (q *seedQueue) pop() (recon.Seed, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.seeds) == 0 {
		return recon.Seed{}, false
	}
	s := q.seeds[0]
	q.seeds = q.seeds[1:]
	return s, true
}

func (q *seedQueue) push(s recon.Seed) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.seeds = append(q.seeds, s)
}

func (q *seedQueue) len() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.seeds)
}

// execute runs the phases of an enumeration_only scan (design §9.1: phase 0 was done by Start).
func (o *Orchestrator) execute(ctx context.Context, run *scanRun) {
	defer o.withdraw(run)
	o.setState(run, db.StateUpdate{State: enums.StateAuthorizing})
	o.setState(run, db.StateUpdate{State: enums.StateMappingAttackSurface})

	seeds, truncated := recon.Seeds(run.snap.Scope, o.cfg.Recon)
	if truncated {
		// Reported as a gap, so a shorter host list is never mistaken for full coverage (§4.4).
		_ = db.AddObservation(context.Background(), o.db, run.id, db.ObservationRow{Type: "host_limit", Subject: run.snap.TargetName,
			Detail: fmt.Sprintf("only %d hosts were probed (recon.max_hosts / CIDR size limit); the rest of the scope was not examined", len(seeds))},
			o.now())
	}
	result, err := o.mapSurface(ctx, run, seeds)
	if err != nil {
		o.setState(run, db.StateUpdate{State: enums.StateFailed, Error: err.Error()})
		return
	}
	if result == outcomeStopped {
		o.setState(run, db.StateUpdate{State: enums.StateStopped})
		// What was collected is kept and reported (design §14.4 "Stop").
		if err := o.writeReport(run, ""); err != nil {
			o.log.Error("report after stop failed", "scan_id", run.id, "err", err)
		}
		return
	}
	// Enumeration tests nothing: every cell starts, and stays, "open" (untested).
	if err := db.InitCoverage(context.Background(), o.db, run.id, "unauthenticated", VulnerabilityClasses, enums.CoverageOpen, ""); err != nil {
		o.setState(run, db.StateUpdate{State: enums.StateFailed, Error: err.Error()})
		return
	}
	// Endpoints that were seen in links but may not be touched (excluded paths, hosts outside the
	// scope) are part of the map, but their cells are "blocked" with the reason: they will never be
	// tested, and the report must not present them as merely untested.
	if eps, err := db.ListEndpoints(context.Background(), o.db, run.id, db.EndpointFilter{}, 1000000); err == nil {
		for _, ep := range eps {
			if d := run.matcher.CheckURL("http://" + ep.Host + ep.Path); !d.Allowed {
				_ = db.BlockCoverage(context.Background(), o.db, run.id, ep.ID, "not testable under the scope: "+d.Reason)
			}
		}
	}
	o.setState(run, db.StateUpdate{State: enums.StateWritingReport})
	// The report is written before the scan is marked completed, so a completed scan always has
	// its report; the report itself records the final state.
	if err := o.writeReport(run, enums.StateCompleted); err != nil {
		o.setState(run, db.StateUpdate{State: enums.StateFailed, Error: "report generation failed: " + err.Error()})
		return
	}
	o.setState(run, db.StateUpdate{State: enums.StateCompleted})
	o.emit(run, "report.exported", map[string]any{"formats": []string{"html", "md", "json"}, "artifact_dir": run.dir.Root})
}

// writeReport writes all artifacts. final, when set, is the state the scan is about to enter.
func (o *Orchestrator) writeReport(run *scanRun, final enums.ScanState) error {
	data, err := report.Load(context.Background(), o.db, run.id, o.now())
	if err != nil {
		return err
	}
	if final != "" {
		data.Scan.State, data.Scan.EndedAt = final, o.now().UTC().Format(time.RFC3339Nano)
	}
	data.ModelProfiles, data.LLMEndpoint = o.opts.ModelProfiles, o.opts.LLMEndpoint
	return report.Write(run.dir, data)
}

// pending reads a pause / resume / stop request left in the database by the UI or the CLI.
func (o *Orchestrator) pending(run *scanRun) enums.ScanState {
	row, err := db.GetScan(context.Background(), o.db, run.id)
	if err != nil {
		return ""
	}
	return enums.ScanState(row.RequestedState)
}

// recheck re-verifies authorization when the configured interval has passed (design §14.8).
func (o *Orchestrator) recheck(run *scanRun, force bool) (authz.RecheckOutcome, bool) {
	interval := time.Duration(o.cfg.Safety.AuthorizationRecheckIntervalSeconds) * time.Second
	if !force && o.now().Sub(run.lastAuth) < interval {
		return authz.RecheckOutcome{}, false
	}
	run.lastAuth = o.now()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out := run.monitor.Recheck(ctx, o.now())
	o.emit(run, "authorization.recheck", map[string]any{"action": out.Action, "resumable": out.Resumable, "result": out.Result})
	return out, true
}

// grant gives the scan egress at the proxy; withdraw takes it away again.
func (o *Orchestrator) grant(run *scanRun) error {
	if o.remote != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return o.remote.Register(ctx, run.id, run.token, run.snap)
	}
	return o.proxy.Register(run.id, run.token, run.matcher)
}

func (o *Orchestrator) withdraw(run *scanRun) {
	if o.remote != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := o.remote.Revoke(ctx, run.id); err != nil {
			// Workers still get no rate-limit tokens, so nothing new is sent; but the failure
			// must be visible because the proxy registration may linger.
			o.log.Error("egress revocation failed", "scan_id", run.id, "err", err)
			o.emit(run, "scope.violation_attempt", map[string]any{"kind": "egress_revocation_failed", "error": err.Error()})
		}
		return
	}
	o.proxy.Revoke(run.id)
}

// startEpoch begins a period in which egress is granted and hosts are probed. It returns a channel
// that is closed when no work is left, and a function that ends the epoch: no new request starts,
// egress is withdrawn, and interrupted hosts are back in the queue when it returns.
func (o *Orchestrator) startEpoch(ctx context.Context, run *scanRun) (done <-chan struct{}, end func(), err error) {
	if err := o.grant(run); err != nil {
		return nil, nil, err
	}
	run.limiter.SetPaused(false)
	finished := make(chan struct{})

	if o.remote != nil {
		// Compose topology: worker processes lease hosts through the worker API.
		run.dmu.Lock()
		run.active = true
		run.dmu.Unlock()
		stop := make(chan struct{})
		go func() {
			t := time.NewTicker(o.opts.ControlInterval)
			defer t.Stop()
			for {
				select {
				case <-stop:
					return
				case <-t.C:
					if o.drained(run) {
						close(finished)
						return
					}
				}
			}
		}()
		var once sync.Once
		return finished, func() {
			once.Do(func() {
				close(stop)
				run.limiter.SetPaused(true)
				o.withdraw(run)
				o.recall(run)
			})
		}, nil
	}

	// Development topology: workers are goroutines of this process.
	client, err := httpclient.New(httpclient.Options{
		ScanID: run.id, Engine: run.engine, Limiter: run.limiter,
		ProxyURL:   egress.ProxyURL(o.proxyAddr, run.id, run.token),
		HeaderName: run.snap.RequestHeaderName, UserAgent: o.cfg.Recon.UserAgent,
		Timeout:          time.Duration(o.cfg.Scan.RequestTimeoutSeconds) * time.Second,
		MaxResponseBytes: int64(o.cfg.Recon.MaxResponseBytes), Now: o.now,
		OnDecision: func(req policy.ActionRequest, d policy.Decision) {
			if !d.Allowed() {
				_, _ = run.audit.Emit("policy.deny", run.id, req.TaskID, req.Actor, d.AuditPayload(req))
			}
		},
	})
	if err != nil {
		o.withdraw(run)
		return nil, nil, err
	}
	epochCtx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	for i := range min(o.cfg.Scan.MaxWorkers, max(run.queue.len(), 1)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			o.worker(epochCtx, run, client, run.queue, fmt.Sprintf("recon-%d", i+1))
		}()
	}
	go func() { wg.Wait(); close(finished) }()
	var once sync.Once
	return finished, func() {
		once.Do(func() {
			run.limiter.SetPaused(true)
			o.withdraw(run)
			cancel()
			<-finished
			client.Close()
		})
	}, nil
}

// mapSurface runs phase 1, handling pause, resume and stop.
func (o *Orchestrator) mapSurface(ctx context.Context, run *scanRun, seeds []recon.Seed) (outcome, error) {
	run.dmu.Lock()
	run.queue, run.inflight = &seedQueue{seeds: seeds}, map[string]leased{}
	run.dmu.Unlock()
	ticker := time.NewTicker(o.opts.ControlInterval)
	defer ticker.Stop()

	for {
		done, end, err := o.startEpoch(ctx, run)
		if err != nil {
			return 0, err
		}
		pause := db.StateUpdate{}
	epoch:
		for {
			select {
			case <-done:
				end()
				if ctx.Err() != nil {
					return outcomeStopped, nil
				}
				if n := run.queue.len(); n > 0 {
					return 0, fmt.Errorf("workers stopped with %d hosts not processed", n)
				}
				return outcomeDone, nil
			case <-ctx.Done():
				end()
				return outcomeStopped, nil
			case <-ticker.C:
				switch o.pending(run) {
				case enums.StateStopped:
					end()
					return outcomeStopped, nil
				case enums.StatePaused:
					pause = db.StateUpdate{State: enums.StatePaused, PausedBy: "operator", Resumable: true}
				}
				if out, checked := o.recheck(run, false); checked && out.Action == authz.MonitorPause {
					pause = db.StateUpdate{State: enums.StatePaused, PausedBy: "authorization", Resumable: out.Resumable}
				}
				if pause.State != "" {
					end()
					break epoch
				}
			}
		}
		o.setState(run, pause)

		// Paused: wait for resume or stop. Nothing is sent to the target in this loop.
	paused:
		for {
			select {
			case <-ctx.Done():
				return outcomeStopped, nil
			case <-ticker.C:
				switch o.pending(run) {
				case enums.StateStopped:
					return outcomeStopped, nil
				case enums.StateResuming:
					// Authorization is verified again before any egress is granted back.
					out, _ := o.recheck(run, true)
					if out.Action == authz.MonitorPause {
						o.setState(run, db.StateUpdate{State: enums.StatePaused, PausedBy: "authorization", Resumable: out.Resumable})
						continue
					}
					o.setState(run, db.StateUpdate{State: enums.StateResuming})
					o.emit(run, "scan.resumed", map[string]any{"remaining_hosts": run.queue.len()})
					o.setState(run, db.StateUpdate{State: enums.StateMappingAttackSurface})
					break paused
				}
			}
		}
	}
}

// worker probes seeds until the queue is empty or the epoch ends.
func (o *Orchestrator) worker(ctx context.Context, run *scanRun, client *httpclient.Client, queue *seedQueue, name string) {
	for ctx.Err() == nil {
		seed, ok := queue.pop()
		if !ok {
			return
		}
		taskID, err := db.NewID()
		if err != nil {
			queue.push(seed)
			return
		}
		input, _ := json.Marshal(map[string]any{"host": seed.Host, "ports": seed.Ports, "entry": seed.Entry, "guessed": seed.Guessed})
		bg := context.Background()
		if err := db.InsertTask(bg, o.db, taskID, run.id, "recon", seed.Host, run.snap.Hash(), string(input), name, o.now()); err != nil {
			o.log.Error("task insert failed", "scan_id", run.id, "err", err)
			queue.push(seed)
			return
		}
		_, _ = run.audit.Emit("task.started", run.id, taskID, name, map[string]any{"kind": "recon", "host": seed.Host})
		res := recon.Run(ctx, client, seed, o.cfg.Recon, name, taskID)
		if ctx.Err() != nil {
			// Interrupted by pause or stop: the partial result is discarded and the seed is probed
			// again after a resume, so the endpoint map never holds a half-read host.
			queue.push(seed)
			_ = db.FinishTask(bg, o.db, taskID, enums.TaskCancelled)
			_, _ = run.audit.Emit("task.finished", run.id, taskID, name, map[string]any{"status": enums.TaskCancelled})
			return
		}
		status := enums.TaskSucceeded
		if err := db.SaveHostResult(bg, o.db, run.id, taskID, hostResult(res), o.now()); err != nil {
			o.log.Error("saving recon result failed", "scan_id", run.id, "host", seed.Host, "err", err)
			status = enums.TaskFailed
		}
		_ = db.FinishTask(bg, o.db, taskID, status)
		_, _ = run.audit.Emit("task.finished", run.id, taskID, name, map[string]any{
			"status": status, "host": seed.Host, "answering": res.Answering, "requests": res.Requests,
			"endpoints": len(res.Endpoints), "blocked": len(res.Blocked), "signals": len(res.Signals),
		})
	}
}

// hostResult converts a recon result into rows. Blocked URLs, page-limit truncation and
// suspicious-content signals become observations so the report can show what was not covered.
func hostResult(r recon.Result) db.HostResult {
	h := db.HostResult{Hostname: r.Host, Kind: "no_answer"}
	if r.Answering {
		h.Kind = "answering"
	}
	for _, s := range r.Services {
		h.Services = append(h.Services, db.ServiceRow{Host: r.Host, Port: s.Port, Protocol: s.Protocol, Status: s.Status,
			Title: s.Title, SiteHash: s.SiteHash, BannerHash: s.BannerHash})
	}
	for _, e := range r.Endpoints {
		h.Endpoints = append(h.Endpoints, db.EndpointRow{Host: e.Host, Method: e.Method, Path: e.Path, Source: e.Source})
	}
	for _, a := range r.Assets {
		h.Assets = append(h.Assets, db.AssetRow{URL: a.URL, SHA256: a.SHA256, ContentType: a.ContentType})
	}
	for _, b := range r.Blocked {
		h.Observations = append(h.Observations, db.ObservationRow{Type: "blocked", Subject: b.URL, Detail: b.Reason})
	}
	for _, s := range r.Signals {
		h.Observations = append(h.Observations, db.ObservationRow{Type: "signal", Subject: s.URL, Detail: s.Kind})
	}
	for _, x := range r.Responses {
		h.Responses = append(h.Responses, db.ResponseRow{Host: x.Host, Method: x.Method, Path: x.Path, Status: x.Status, ContentType: x.ContentType})
	}
	if r.Truncated {
		h.Observations = append(h.Observations, db.ObservationRow{Type: "page_limit", Subject: r.Host,
			Detail: "the crawl stopped at recon.max_pages_per_host; more pages exist that were not read"})
	}
	return h
}

// Pause, Resume and Stop request a state change of a running scan. The request is picked up by the
// orchestrator that owns the scan, which may be another process.

// Pause requests that the scan stops sending requests and gives up its egress.
func (o *Orchestrator) Pause(ctx context.Context, scanID string) error {
	return db.RequestScanState(ctx, o.db, scanID, enums.StatePaused)
}

// Resume requests that a paused scan continues. It is refused when the pause cannot be resumed
// (expired authorization).
func (o *Orchestrator) Resume(ctx context.Context, scanID string) error {
	row, err := db.GetScan(ctx, o.db, scanID)
	if err != nil {
		return err
	}
	if row.State != enums.StatePaused {
		return errors.New("only a paused scan can be resumed")
	}
	if !row.Resumable {
		return errors.New("this scan cannot be resumed: its authorization has expired; create a new manifest and start a new scan")
	}
	return db.RequestScanState(ctx, o.db, scanID, enums.StateResuming)
}

// Stop requests that the scan ends for good. Collected results are kept.
func (o *Orchestrator) Stop(ctx context.Context, scanID string) error {
	return db.RequestScanState(ctx, o.db, scanID, enums.StateStopped)
}
