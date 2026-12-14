// Package workerapi defines the messages exchanged between the orchestrator and worker processes
// (design §9.2, §10.4, §17.1).
//
// A worker has no state of its own and no authority: it leases a task, asks the orchestrator for a
// rate-limit token before every request, and returns a result. It never changes scan state.
package workerapi

import (
	"github.com/T3pp31/AgentRedTeaming/internal/config"
	"github.com/T3pp31/AgentRedTeaming/internal/recon"
	"github.com/T3pp31/AgentRedTeaming/internal/snapshot"
)

// SelfCheck is the outcome of a worker's network self-check (design §17.3).
type SelfCheck struct {
	// Passed is true when the egress proxy is reachable and no direct egress is possible.
	Passed bool `json:"passed"`
	// Problems lists what failed, for the operator.
	Problems []string `json:"problems"`
}

// LeaseRequest asks for a task.
type LeaseRequest struct {
	Worker    string    `json:"worker"`
	SelfCheck SelfCheck `json:"self_check"`
}

// Task is a leased recon task with everything the worker needs to enforce the scan's policy.
type Task struct {
	TaskID string     `json:"task_id"`
	ScanID string     `json:"scan_id"`
	Seed   recon.Seed `json:"seed"`
	// Snapshot is the immutable policy snapshot; the worker checks SnapshotHash before using it.
	Snapshot     snapshot.PolicySnapshot `json:"snapshot"`
	SnapshotHash string                  `json:"snapshot_hash"`
	// ProxyToken authenticates this scan's traffic at the egress proxy.
	ProxyToken            string       `json:"proxy_token"`
	Recon                 config.Recon `json:"recon"`
	RequestTimeoutSeconds int          `json:"request_timeout_seconds"`
}

// AcquireRequest asks for one rate-limit token for a request to Host.
type AcquireRequest struct {
	ScanID string `json:"scan_id"`
	TaskID string `json:"task_id"`
	Host   string `json:"host"`
}

// ResultRequest returns the outcome of a task.
type ResultRequest struct {
	ScanID string `json:"scan_id"`
	TaskID string `json:"task_id"`
	Worker string `json:"worker"`
	// Cancelled is true when the task was interrupted (scan paused or stopped); the result is then
	// discarded and the host is probed again later.
	Cancelled bool         `json:"cancelled"`
	Result    recon.Result `json:"result"`
}
