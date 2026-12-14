// Package logging provides the structured application log (design §21.2): JSON Lines with the
// common fields scan_id, task_id, actor and event_type, and mandatory secret redaction.
//
// It is distinct from the audit log (package audit): the audit log is the durable record of
// security-relevant decisions, while this log is for operating and debugging the system. Target
// response bodies must not be logged here; log an artifact reference and hash instead.
package logging

import (
	"context"
	"io"
	"log/slog"
	"time"

	"github.com/T3pp31/AgentRedTeaming/internal/redact"
)

// Common field keys shared by every log record (design §21.2).
const (
	KeyScanID    = "scan_id"
	KeyTaskID    = "task_id"
	KeyActor     = "actor"
	KeyEventType = "event_type"
)

// Options configure New.
type Options struct {
	// Level is the minimum level; the zero value is Info.
	Level slog.Level
	// Redactor removes secrets from messages and attribute values. Nil applies pattern-based
	// redaction only.
	Redactor *redact.Redactor
}

// New returns a JSON Lines logger writing to w. Timestamps are UTC RFC 3339, and every message and
// string attribute is passed through the redactor before it is written.
func New(w io.Writer, opts Options) *slog.Logger {
	r := opts.Redactor
	if r == nil {
		r = redact.New(nil)
	}
	inner := slog.NewJSONHandler(w, &slog.HandlerOptions{
		Level: opts.Level,
		ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
			if a.Key == slog.TimeKey {
				if t, ok := a.Value.Any().(time.Time); ok {
					a.Value = slog.StringValue(t.UTC().Format(time.RFC3339Nano))
				}
				return a
			}
			return redactAttr(r, a)
		},
	})
	return slog.New(&handler{inner: inner, redactor: r})
}

// With returns a logger carrying the common fields. Empty values are omitted.
func With(l *slog.Logger, scanID, taskID, actor string) *slog.Logger {
	var attrs []any
	if scanID != "" {
		attrs = append(attrs, slog.String(KeyScanID, scanID))
	}
	if taskID != "" {
		attrs = append(attrs, slog.String(KeyTaskID, taskID))
	}
	if actor != "" {
		attrs = append(attrs, slog.String(KeyActor, actor))
	}
	return l.With(attrs...)
}

// Event logs msg at Info level with the given event_type.
func Event(ctx context.Context, l *slog.Logger, eventType, msg string, attrs ...slog.Attr) {
	l.LogAttrs(ctx, slog.LevelInfo, msg, append([]slog.Attr{slog.String(KeyEventType, eventType)}, attrs...)...)
}

// redactAttr redacts one attribute. Values under sensitive keys are replaced entirely; other
// values are converted to a JSON-like form and redacted by pattern and by known secret values.
func redactAttr(r *redact.Redactor, a slog.Attr) slog.Attr {
	v := a.Value.Resolve()
	switch v.Kind() {
	case slog.KindGroup:
		return a // members are visited individually by ReplaceAttr
	case slog.KindString:
		red, _ := r.Value(map[string]any{a.Key: v.String()}).(map[string]any)
		a.Value = slog.AnyValue(red[a.Key])
	case slog.KindAny:
		switch t := v.Any().(type) {
		case error:
			a.Value = slog.StringValue(r.Text(t.Error()))
		case map[string]any, map[string]string, []any, []string:
			red, _ := r.Value(map[string]any{a.Key: t}).(map[string]any)
			a.Value = slog.AnyValue(red[a.Key])
		case interface{ String() string }:
			a.Value = slog.StringValue(r.Text(t.String()))
		}
	}
	return a
}

// handler redacts the log message itself; attributes are handled by ReplaceAttr.
type handler struct {
	inner    slog.Handler
	redactor *redact.Redactor
}

// Enabled implements slog.Handler.
func (h *handler) Enabled(ctx context.Context, l slog.Level) bool { return h.inner.Enabled(ctx, l) }

// Handle implements slog.Handler and redacts the message text.
func (h *handler) Handle(ctx context.Context, rec slog.Record) error {
	rec.Message = h.redactor.Text(rec.Message)
	return h.inner.Handle(ctx, rec)
}

// WithAttrs implements slog.Handler.
func (h *handler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &handler{inner: h.inner.WithAttrs(attrs), redactor: h.redactor}
}

// WithGroup implements slog.Handler.
func (h *handler) WithGroup(name string) slog.Handler {
	return &handler{inner: h.inner.WithGroup(name), redactor: h.redactor}
}
