// Package worker implements a worker process (design §17.1): it leases recon tasks from the
// orchestrator and probes targets through the egress proxy.
//
// A worker is deliberately powerless. It holds no scan state, no LLM access and no secret other
// than its API token and the per-scan proxy token. Its network is expected to offer exactly two
// destinations: the orchestrator's worker API and the egress proxy. Before asking for work it
// checks that expectation (SelfCheck) and reports the result; a worker that can reach the network
// directly is given no tasks (design §17.3, fail closed).
package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/T3pp31/AgentRedTeaming/internal/egress"
	"github.com/T3pp31/AgentRedTeaming/internal/httpclient"
	"github.com/T3pp31/AgentRedTeaming/internal/policy"
	"github.com/T3pp31/AgentRedTeaming/internal/recon"
	"github.com/T3pp31/AgentRedTeaming/internal/workerapi"
)

// Options configure New.
type Options struct {
	// Name identifies this worker in tasks and audit events.
	Name string
	// APIURL and Token locate and authenticate the orchestrator's worker API.
	APIURL string
	Token  string
	// ProxyURL is the egress proxy ("http://host:port", without credentials).
	ProxyURL string
	// MustNotReach lists "host:port" addresses that must not be reachable directly.
	MustNotReach []string
	// SelfCheckInterval is how often the self-check is repeated; 0 means one minute.
	SelfCheckInterval time.Duration
	// PollInterval is the pause between lease requests when there is no work; 0 means 1s.
	PollInterval time.Duration
	Logger       *slog.Logger
	// Dial is used by the self-check; nil means a plain TCP dial.
	Dial func(ctx context.Context, addr string) error
	// Now is the time source; nil means time.Now.
	Now func() time.Time
}

// Worker is one worker process.
type Worker struct {
	opts  Options
	api   *http.Client
	proxy *url.URL
}

// New validates the options and returns a worker.
func New(opts Options) (*Worker, error) {
	if opts.Name == "" || opts.APIURL == "" || len(opts.Token) < 16 {
		return nil, errors.New("worker: name, API URL and a token of at least 16 characters are required")
	}
	proxy, err := url.Parse(opts.ProxyURL)
	if err != nil || proxy.Host == "" || proxy.User != nil {
		return nil, errors.New("worker: egress proxy URL is required (http://host:port, without credentials)")
	}
	if opts.SelfCheckInterval <= 0 {
		opts.SelfCheckInterval = time.Minute
	}
	if opts.PollInterval <= 0 {
		opts.PollInterval = time.Second
	}
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.DiscardHandler)
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Dial == nil {
		opts.Dial = func(ctx context.Context, addr string) error {
			conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
			if err == nil {
				conn.Close()
			}
			return err
		}
	}
	opts.APIURL = strings.TrimRight(opts.APIURL, "/")
	return &Worker{opts: opts, proxy: proxy, api: &http.Client{
		Timeout: 40 * time.Second,
		// The worker API is reached directly on the control network, never through a proxy.
		Transport:     &http.Transport{Proxy: nil},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

// SelfCheck verifies the worker's network position (design §17.3): the egress proxy must be
// reachable, and none of the listed addresses may be reachable directly. An address that cannot
// even be resolved counts as unreachable.
func (w *Worker) SelfCheck(ctx context.Context) workerapi.SelfCheck {
	res := workerapi.SelfCheck{Problems: []string{}}
	dial := func(addr string) error {
		c, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		return w.opts.Dial(c, addr)
	}
	if err := dial(w.proxy.Host); err != nil {
		res.Problems = append(res.Problems, "the egress proxy "+w.proxy.Host+" is not reachable")
	}
	for _, addr := range w.opts.MustNotReach {
		if dial(addr) == nil {
			res.Problems = append(res.Problems, "direct connection to "+addr+" succeeded: this worker is not isolated behind the egress proxy")
		}
	}
	res.Passed = len(res.Problems) == 0
	return res
}

// errNotActive means the orchestrator refused because the scan is paused, stopped or finished.
var errNotActive = errors.New("scan is not active")

func (w *Worker) call(ctx context.Context, path string, body, out any) (int, error) {
	raw, err := json.Marshal(body)
	if err != nil {
		return 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.opts.APIURL+path, bytes.NewReader(raw))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+w.opts.Token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := w.api.Do(req)
	if err != nil {
		return 0, fmt.Errorf("worker API: %w", err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if resp.StatusCode == http.StatusOK && out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			return resp.StatusCode, fmt.Errorf("worker API: invalid response: %w", err)
		}
	}
	return resp.StatusCode, nil
}

// remoteLimiter asks the orchestrator for a rate-limit token before each request. Once the
// orchestrator says the scan is not active, every later request of the task fails immediately.
type remoteLimiter struct {
	w       *Worker
	scanID  string
	taskID  string
	aborted atomic.Bool
}

// Wait implements httpclient.Limiter.
func (l *remoteLimiter) Wait(ctx context.Context, host string) error {
	for {
		if l.aborted.Load() {
			return errNotActive
		}
		status, err := l.w.call(ctx, "/v1/acquire", workerapi.AcquireRequest{ScanID: l.scanID, TaskID: l.taskID, Host: host}, nil)
		switch {
		case err != nil:
			// Without the orchestrator there is no permission to send (fail closed).
			l.aborted.Store(true)
			return err
		case status == http.StatusNoContent:
			return nil
		case status == http.StatusServiceUnavailable:
			continue // still waiting for a token
		default:
			l.aborted.Store(true)
			return errNotActive
		}
	}
}

// Run leases and executes tasks until ctx is cancelled.
func (w *Worker) Run(ctx context.Context) error {
	check := w.SelfCheck(ctx)
	lastCheck := w.opts.Now()
	w.logCheck(check)
	for ctx.Err() == nil {
		if w.opts.Now().Sub(lastCheck) >= w.opts.SelfCheckInterval {
			check, lastCheck = w.SelfCheck(ctx), w.opts.Now()
			w.logCheck(check)
		}
		var task workerapi.Task
		status, err := w.call(ctx, "/v1/lease", workerapi.LeaseRequest{Worker: w.opts.Name, SelfCheck: check}, &task)
		switch {
		case err != nil:
			w.opts.Logger.Warn("lease failed", "err", err)
		case status == http.StatusOK:
			w.execute(ctx, task)
			continue
		case status == http.StatusForbidden:
			w.opts.Logger.Error("the orchestrator gives this worker no tasks", "problems", check.Problems)
		}
		select {
		case <-ctx.Done():
		case <-time.After(w.opts.PollInterval):
		}
	}
	return ctx.Err()
}

func (w *Worker) logCheck(c workerapi.SelfCheck) {
	if c.Passed {
		w.opts.Logger.Info("network self-check passed", "proxy", w.proxy.Host)
		return
	}
	w.opts.Logger.Error("network self-check FAILED; this worker will not run tasks", "problems", c.Problems)
}

func (w *Worker) execute(ctx context.Context, task workerapi.Task) {
	res, cancelled := w.probe(ctx, task)
	// The result is reported with a fresh context so that a shutdown still hands the host back.
	rctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	status, err := w.call(rctx, "/v1/result", workerapi.ResultRequest{
		ScanID: task.ScanID, TaskID: task.TaskID, Worker: w.opts.Name, Cancelled: cancelled, Result: res}, nil)
	if err != nil || status != http.StatusNoContent {
		w.opts.Logger.Warn("result not accepted", "task_id", task.TaskID, "status", status, "err", err)
	}
}

// probe runs one recon task under the scan's policy. cancelled is true when the task did not run
// to completion and its result must be discarded.
func (w *Worker) probe(ctx context.Context, task workerapi.Task) (recon.Result, bool) {
	// The snapshot is the policy. Refuse a task whose snapshot does not match its recorded hash.
	if task.Snapshot.Hash() != task.SnapshotHash || task.Snapshot.ScanID != task.ScanID {
		w.opts.Logger.Error("task rejected: policy snapshot does not match its hash", "task_id", task.TaskID)
		return recon.Result{}, true
	}
	engine, err := policy.NewEngine(task.Snapshot, nil)
	if err != nil {
		w.opts.Logger.Error("task rejected: invalid policy snapshot", "task_id", task.TaskID, "err", err)
		return recon.Result{}, true
	}
	limiter := &remoteLimiter{w: w, scanID: task.ScanID, taskID: task.TaskID}
	client, err := httpclient.New(httpclient.Options{
		ScanID: task.ScanID, Engine: engine, Limiter: limiter,
		ProxyURL:   egress.ProxyURL(w.proxy.Host, task.ScanID, task.ProxyToken),
		HeaderName: task.Snapshot.RequestHeaderName, UserAgent: task.Recon.UserAgent,
		Timeout:          time.Duration(task.RequestTimeoutSeconds) * time.Second,
		MaxResponseBytes: int64(task.Recon.MaxResponseBytes), Now: w.opts.Now,
	})
	if err != nil {
		w.opts.Logger.Error("task rejected", "task_id", task.TaskID, "err", err)
		return recon.Result{}, true
	}
	defer client.Close()
	res := recon.Run(ctx, client, task.Seed, task.Recon, w.opts.Name, task.TaskID)
	return res, limiter.aborted.Load() || ctx.Err() != nil
}
