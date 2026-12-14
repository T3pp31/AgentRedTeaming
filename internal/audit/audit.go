// Package audit writes the structured audit log in JSON Lines (design §21).
// Payloads are always redacted before writing.
package audit

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/T3pp31/AgentRedTeaming/internal/redact"
)

// EventTypes is the fixed set of audit event types.
var EventTypes = map[string]bool{
	"scan.created":                 true,
	"scan.state_changed":           true,
	"scan.paused":                  true,
	"scan.resumed":                 true,
	"scan.stopped":                 true,
	"authorization.verified":       true,
	"authorization.failed":         true,
	"authorization.recheck":        true,
	"policy.snapshot_created":      true,
	"policy.snapshot_amended":      true,
	"policy.decision":              true,
	"policy.deny":                  true,
	"scope.violation_attempt":      true,
	"rate_limit.applied":           true,
	"task.started":                 true,
	"task.finished":                true,
	"llm.call":                     true,
	"llm.schema_validation_failed": true,
	"credential.used":              true,
	"finding.state_changed":        true,
	"verifier.verdict":             true,
	"report.exported":              true,
	"ui.operation":                 true,
}

// Event is one audit record.
type Event struct {
	EventID   string `json:"event_id"`
	CreatedAt string `json:"created_at"`
	ScanID    string `json:"scan_id,omitempty"`
	TaskID    string `json:"task_id,omitempty"`
	Actor     string `json:"actor"`
	EventType string `json:"event_type"`
	Payload   any    `json:"payload"`
}

// Logger appends events to a JSONL file with mode 0600.
type Logger struct {
	path     string
	redactor *redact.Redactor
	now      func() time.Time
	mu       sync.Mutex
}

// NewLogger returns a logger that appends to path using the wall clock. A nil redactor applies
// pattern-based redaction only.
func NewLogger(path string, r *redact.Redactor) (*Logger, error) {
	return NewLoggerWithClock(path, r, time.Now)
}

// NewLoggerWithClock is NewLogger with an explicit time source (for tests).
func NewLoggerWithClock(path string, r *redact.Redactor, now func() time.Time) (*Logger, error) {
	if r == nil {
		r = redact.New(nil)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	return &Logger{path: path, redactor: r, now: now}, nil
}

func newID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// NewEvent builds a redacted audit event without writing it. It is the single place where audit
// payloads are normalized (through JSON) and redacted, so that every sink (the JSONL file of a
// scan, the audit_events table used by the control plane and the Web UI) stores the same form.
func NewEvent(eventType, scanID, taskID, actor string, payload any, r *redact.Redactor, now time.Time) (Event, error) {
	if !EventTypes[eventType] {
		return Event{}, fmt.Errorf("unknown audit event type: %s", eventType)
	}
	if r == nil {
		r = redact.New(nil)
	}
	var generic any = map[string]any{}
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			return Event{}, err
		}
		if err := json.Unmarshal(raw, &generic); err != nil {
			return Event{}, err
		}
	}
	return Event{
		EventID:   newID(),
		CreatedAt: now.UTC().Format(time.RFC3339Nano),
		ScanID:    scanID,
		TaskID:    taskID,
		Actor:     actor,
		EventType: eventType,
		Payload:   r.Value(generic),
	}, nil
}

// Emit records an event. The payload is normalized through JSON and redacted.
func (l *Logger) Emit(eventType, scanID, taskID, actor string, payload any) (Event, error) {
	ev, err := NewEvent(eventType, scanID, taskID, actor, payload, l.redactor, l.now())
	if err != nil {
		return Event{}, err
	}
	line, err := json.Marshal(ev)
	if err != nil {
		return Event{}, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	f, err := os.OpenFile(l.path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return Event{}, err
	}
	defer f.Close()
	if _, err := f.Write(append(line, '\n')); err != nil {
		return Event{}, err
	}
	return ev, nil
}
