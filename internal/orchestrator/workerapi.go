package orchestrator

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/T3pp31/AgentRedTeaming/internal/db"
	"github.com/T3pp31/AgentRedTeaming/internal/enums"
	"github.com/T3pp31/AgentRedTeaming/internal/ratelimit"
	"github.com/T3pp31/AgentRedTeaming/internal/recon"
	"github.com/T3pp31/AgentRedTeaming/internal/workerapi"
)

const (
	// workerFresh is how recently a worker must have asked for work to count as available.
	workerFresh = 20 * time.Second
	// acquireWait bounds one rate-limit request; the worker simply asks again.
	acquireWait = 20 * time.Second
)

type workerInfo struct {
	lastSeen time.Time
	passed   bool
	problems []string
}

// leased is a task handed to a remote worker.
type leased struct {
	seed     recon.Seed
	worker   string
	deadline time.Time
}

// readyWorkers counts workers that passed their self-check and asked for work recently.
func (o *Orchestrator) readyWorkers() int {
	o.mu.Lock()
	defer o.mu.Unlock()
	n := 0
	for _, w := range o.workers {
		if w.passed && o.now().Sub(w.lastSeen) <= workerFresh {
			n++
		}
	}
	return n
}

// WorkerProblems lists self-check failures reported by workers, for the UI.
func (o *Orchestrator) WorkerProblems() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	var out []string
	for name, w := range o.workers {
		if !w.passed && o.now().Sub(w.lastSeen) <= workerFresh {
			out = append(out, name+": "+strings.Join(w.problems, "; "))
		}
	}
	return out
}

func decode(w http.ResponseWriter, r *http.Request, dst any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return false
	}
	return true
}

// WorkerAPI returns the HTTP API for worker processes. It is served on the internal control
// network only and authenticated with a shared secret:
//
//	POST /v1/lease    get a task (204 when there is none)
//	POST /v1/acquire  wait for one rate-limit token (409 when the scan is paused or over)
//	POST /v1/result   return a task result
func (o *Orchestrator) WorkerAPI() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/lease", o.handleLease)
	mux.HandleFunc("POST /v1/acquire", o.handleAcquire)
	mux.HandleFunc("POST /v1/result", o.handleResult)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if o.workerToken == "" || subtle.ConstantTimeCompare([]byte(got), []byte(o.workerToken)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func (o *Orchestrator) handleLease(w http.ResponseWriter, r *http.Request) {
	var req workerapi.LeaseRequest
	if !decode(w, r, &req) {
		return
	}
	if req.Worker == "" || len(req.Worker) > 100 {
		http.Error(w, "worker name required", http.StatusBadRequest)
		return
	}
	o.mu.Lock()
	o.workers[req.Worker] = workerInfo{lastSeen: o.now(), passed: req.SelfCheck.Passed, problems: req.SelfCheck.Problems}
	runs := make([]*scanRun, 0, len(o.runs))
	for _, run := range o.runs {
		runs = append(runs, run)
	}
	o.mu.Unlock()
	// A worker that can reach the network directly gets no work (design §17.3, fail closed).
	if !req.SelfCheck.Passed {
		http.Error(w, "self-check failed: this worker gets no tasks", http.StatusForbidden)
		return
	}
	for _, run := range runs {
		run.dmu.Lock()
		if !run.active || run.queue == nil {
			run.dmu.Unlock()
			continue
		}
		seed, ok := run.queue.pop()
		if !ok {
			run.dmu.Unlock()
			continue
		}
		taskID, err := db.NewID()
		if err == nil {
			input, _ := json.Marshal(map[string]any{"host": seed.Host, "ports": seed.Ports, "entry": seed.Entry, "guessed": seed.Guessed})
			err = db.InsertTask(r.Context(), o.db, taskID, run.id, "recon", seed.Host, run.snap.Hash(), string(input), req.Worker, o.now())
		}
		if err != nil {
			run.queue.push(seed)
			run.dmu.Unlock()
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		run.inflight[taskID] = leased{seed: seed, worker: req.Worker,
			deadline: o.now().Add(time.Duration(o.cfg.Workers.LeaseSeconds) * time.Second)}
		run.dmu.Unlock()
		_, _ = run.audit.Emit("task.started", run.id, taskID, req.Worker, map[string]any{"kind": "recon", "host": seed.Host})
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(workerapi.Task{
			TaskID: taskID, ScanID: run.id, Seed: seed, Snapshot: run.snap, SnapshotHash: run.snap.Hash(),
			ProxyToken: run.token, Recon: o.cfg.Recon, RequestTimeoutSeconds: o.cfg.Scan.RequestTimeoutSeconds,
		})
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// activeTask returns the run when taskID is currently leased in an active epoch of scanID.
func (o *Orchestrator) activeTask(scanID, taskID string) (*scanRun, bool) {
	o.mu.Lock()
	run := o.runs[scanID]
	o.mu.Unlock()
	if run == nil {
		return nil, false
	}
	run.dmu.Lock()
	defer run.dmu.Unlock()
	_, leasedNow := run.inflight[taskID]
	return run, run.active && leasedNow
}

func (o *Orchestrator) handleAcquire(w http.ResponseWriter, r *http.Request) {
	var req workerapi.AcquireRequest
	if !decode(w, r, &req) {
		return
	}
	run, ok := o.activeTask(req.ScanID, req.TaskID)
	if !ok {
		// Paused, stopped, finished, or a lease that is no longer valid: send nothing.
		http.Error(w, "scan is not active", http.StatusConflict)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), acquireWait)
	defer cancel()
	switch err := run.limiter.Wait(ctx, req.Host); {
	case err == nil:
		// The scan may have been paused while this request waited for its token.
		if _, still := o.activeTask(req.ScanID, req.TaskID); !still {
			http.Error(w, "scan is not active", http.StatusConflict)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	case errors.Is(err, ratelimit.ErrPaused):
		http.Error(w, "scan is paused", http.StatusConflict)
	default:
		http.Error(w, "try again", http.StatusServiceUnavailable)
	}
}

func (o *Orchestrator) handleResult(w http.ResponseWriter, r *http.Request) {
	var req workerapi.ResultRequest
	if !decode(w, r, &req) {
		return
	}
	o.mu.Lock()
	run := o.runs[req.ScanID]
	o.mu.Unlock()
	if run == nil {
		http.Error(w, "unknown scan", http.StatusConflict)
		return
	}
	run.dmu.Lock()
	l, ok := run.inflight[req.TaskID]
	active := run.active
	// Only the worker that holds the lease can end it; a request from anyone else changes nothing.
	ok = ok && l.worker == req.Worker
	if ok {
		delete(run.inflight, req.TaskID)
	}
	run.dmu.Unlock()
	if !ok {
		// Late result of a lease that expired or was taken back at a pause: ignored.
		http.Error(w, "task is not leased to this worker", http.StatusConflict)
		return
	}
	// The result is for the host that was leased, whatever the worker claims.
	req.Result.Host, req.Result.Entry, req.Result.Guessed = l.seed.Host, l.seed.Entry, l.seed.Guessed
	bg := context.Background()
	if req.Cancelled || !active {
		run.queue.push(l.seed)
		_ = db.FinishTask(bg, o.db, req.TaskID, enums.TaskCancelled)
		_, _ = run.audit.Emit("task.finished", run.id, req.TaskID, req.Worker, map[string]any{"status": enums.TaskCancelled})
		w.WriteHeader(http.StatusNoContent)
		return
	}
	status := enums.TaskSucceeded
	if err := db.SaveHostResult(bg, o.db, run.id, req.TaskID, hostResult(req.Result), o.now()); err != nil {
		o.log.Error("saving recon result failed", "scan_id", run.id, "host", l.seed.Host, "err", err)
		status = enums.TaskFailed
	}
	_ = db.FinishTask(bg, o.db, req.TaskID, status)
	_, _ = run.audit.Emit("task.finished", run.id, req.TaskID, req.Worker, map[string]any{
		"status": status, "host": l.seed.Host, "answering": req.Result.Answering, "requests": req.Result.Requests,
		"endpoints": len(req.Result.Endpoints), "blocked": len(req.Result.Blocked), "signals": len(req.Result.Signals),
	})
	w.WriteHeader(http.StatusNoContent)
}

// drained reports whether nothing is queued and nothing is leased. Expired leases are taken back.
func (o *Orchestrator) drained(run *scanRun) bool {
	run.dmu.Lock()
	defer run.dmu.Unlock()
	now := o.now()
	for id, l := range run.inflight {
		if now.After(l.deadline) {
			delete(run.inflight, id)
			run.queue.push(l.seed)
			_ = db.FinishTask(context.Background(), o.db, id, enums.TaskCancelled)
			o.log.Warn("task lease expired; host queued again", "scan_id", run.id, "host", l.seed.Host, "worker", l.worker)
		}
	}
	return run.queue.len() == 0 && len(run.inflight) == 0
}

// recall ends remote dispatch: no new lease, and every leased host goes back to the queue. Results
// that arrive afterwards are rejected, so a paused scan stores nothing that was read after the pause.
func (o *Orchestrator) recall(run *scanRun) {
	run.dmu.Lock()
	defer run.dmu.Unlock()
	run.active = false
	for id, l := range run.inflight {
		delete(run.inflight, id)
		run.queue.push(l.seed)
		_ = db.FinishTask(context.Background(), o.db, id, enums.TaskCancelled)
	}
}
