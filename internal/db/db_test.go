package db_test

import (
	"path/filepath"
	"testing"

	"github.com/T3pp31/AgentRedTeaming/internal/db"
)

func TestSchemaAndConstraints(t *testing.T) {
	conn, err := db.Init(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	rows, err := conn.Query("SELECT name FROM sqlite_master WHERE type='table'")
	if err != nil {
		t.Fatal(err)
	}
	tables := map[string]bool{}
	for rows.Next() {
		var n string
		_ = rows.Scan(&n)
		tables[n] = true
	}
	rows.Close()
	for _, want := range []string{"targets", "scope_entries", "scope_exclusions", "authorization_manifests", "scans",
		"policy_snapshots", "credential_refs", "test_objects", "hosts", "services", "endpoints", "web_assets", "tasks",
		"observations", "coverage_cells", "findings", "evidence", "audit_events"} {
		if !tables[want] {
			t.Errorf("missing table %s", want)
		}
	}
	if _, err := conn.Exec(`INSERT INTO targets (id, name, owner, environment, created_at) VALUES ('t1','x','o','lab','now')`); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(`INSERT INTO targets (id, name, owner, environment, created_at) VALUES ('t2','y','o','prod','n')`); err == nil {
		t.Error("enum CHECK must reject 'prod'")
	}
	if _, err := conn.Exec(`INSERT INTO scope_exclusions (target_id, entry_type, value, reason, created_at) VALUES ('t1','hostname','a',' ','n')`); err == nil {
		t.Error("blank exclusion reason must be rejected")
	}
	if _, err := conn.Exec(`INSERT INTO scope_entries (target_id, entry_type, value, role) VALUES ('nope','hostname','a','testable')`); err == nil {
		t.Error("foreign keys must be enforced")
	}
}
