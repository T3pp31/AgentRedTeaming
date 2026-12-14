package audit_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/T3pp31/AgentRedTeaming/internal/audit"
)

func TestInjectedClockAndStructPayload(t *testing.T) {
	at := time.Date(2026, 12, 15, 9, 0, 0, 0, time.FixedZone("JST", 9*3600))
	path := filepath.Join(t.TempDir(), "events.jsonl")
	log, err := audit.NewLoggerWithClock(path, nil, func() time.Time { return at })
	if err != nil {
		t.Fatal(err)
	}
	type payload struct {
		Rule     string `json:"rule"`
		Password string `json:"password"`
	}
	ev, err := log.Emit("policy.deny", "scan-1", "task-1", "policy", payload{Rule: "scope", Password: "hunter2hunter2"})
	if err != nil {
		t.Fatal(err)
	}
	if ev.CreatedAt != "2026-12-15T00:00:00Z" {
		t.Errorf("created_at must be the injected time in UTC, got %s", ev.CreatedAt)
	}
	data, _ := os.ReadFile(path)
	var rec struct {
		ScanID, TaskID string
		Payload        map[string]any
	}
	if err := json.Unmarshal(data, &rec); err != nil {
		t.Fatal(err)
	}
	if rec.Payload["rule"] != "scope" || rec.Payload["password"] == "hunter2hunter2" {
		t.Errorf("struct payloads must be redacted by key: %s", data)
	}
}
