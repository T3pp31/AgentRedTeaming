package logging_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/T3pp31/AgentRedTeaming/internal/logging"
	"github.com/T3pp31/AgentRedTeaming/internal/redact"
)

func TestStructuredFieldsAndRedaction(t *testing.T) {
	reg := redact.NewRegistry()
	reg.Add("super-secret-password")
	var buf bytes.Buffer
	l := logging.With(logging.New(&buf, logging.Options{Redactor: redact.New(reg)}), "scan-1", "task-9", "hunter-1")

	logging.Event(context.Background(), l, "task.started", "login with super-secret-password",
		slog.String("password", "hunter2hunter2"),
		slog.String("note", "Authorization: Bearer abcdefghijklmnop"),
		slog.Any("err", errors.New("upstream said super-secret-password")),
		slog.Any("headers", map[string]any{"cookie": "sid=deadbeefcafebabe", "accept": "text/html"}),
		slog.Group("req", slog.String("token", "tok-1234567890"), slog.String("method", "GET")),
		slog.String("artifact_ref", "evidence/http/1.txt"),
	)
	out := buf.String()
	if strings.Count(strings.TrimSpace(out), "\n") != 0 {
		t.Fatalf("one record must be one line: %q", out)
	}
	for _, secret := range []string{"super-secret-password", "hunter2hunter2", "abcdefghijklmnop", "deadbeefcafebabe", "tok-1234567890"} {
		if strings.Contains(out, secret) {
			t.Errorf("secret %q leaked: %s", secret, out)
		}
	}
	var rec map[string]any
	if err := json.Unmarshal([]byte(out), &rec); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"scan_id": "scan-1", "task_id": "task-9", "actor": "hunter-1", "event_type": "task.started",
		"artifact_ref": "evidence/http/1.txt"}
	for k, v := range want {
		if rec[k] != v {
			t.Errorf("%s = %v, want %s", k, rec[k], v)
		}
	}
	if ts, _ := rec["time"].(string); !strings.HasSuffix(ts, "Z") {
		t.Errorf("time must be UTC RFC 3339, got %v", rec["time"])
	}
	if rec["req"].(map[string]any)["method"] != "GET" || rec["headers"].(map[string]any)["accept"] != "text/html" {
		t.Errorf("non-sensitive values must be kept: %s", out)
	}
}

func TestLevelAndOptionalFields(t *testing.T) {
	var buf bytes.Buffer
	l := logging.With(logging.New(&buf, logging.Options{Level: slog.LevelWarn}), "", "", "orchestrator")
	l.Info("dropped")
	l.Warn("kept")
	out := buf.String()
	if strings.Contains(out, "dropped") || !strings.Contains(out, "kept") {
		t.Fatalf("level filtering: %s", out)
	}
	if strings.Contains(out, "scan_id") || strings.Contains(out, "task_id") {
		t.Errorf("empty common fields must be omitted: %s", out)
	}
}
