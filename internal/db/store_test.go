package db_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/T3pp31/AgentRedTeaming/internal/db"
	tf "github.com/T3pp31/AgentRedTeaming/internal/testfixture"
)

func TestDatabaseFilesArePrivate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "t.db")
	conn, err := db.Init(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(`INSERT INTO schema_meta (key, value) VALUES ('k', 'v')`); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{path, path + "-wal", path + "-shm"} {
		st, err := os.Stat(p)
		if errors.Is(err, os.ErrNotExist) {
			continue // journal files only exist while WAL is active
		}
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm() != 0o600 {
			t.Errorf("%s has mode %v, want 0600", filepath.Base(p), st.Mode().Perm())
		}
	}
	conn.Close()
	if st, _ := os.Stat(filepath.Dir(path)); st.Mode().Perm() != 0o700 {
		t.Errorf("db directory mode %v, want 0700", st.Mode().Perm())
	}
}

func TestUpsertTargetAndDNSTokenBinding(t *testing.T) {
	ctx := context.Background()
	conn, err := db.Init(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	tg := tf.Target(t, "")

	n := 0
	issue := func() (string, error) { n++; return "token-" + string(rune('0'+n)), nil }

	if _, _, err := db.EnsureDNSToken(ctx, conn, tg.Target.Name, tg.ScopeHash(), issue, tf.Now); !errors.Is(err, db.ErrTargetNotFound) {
		t.Fatalf("unregistered target must be rejected, got %v", err)
	}
	id, err := db.UpsertTarget(ctx, conn, tg, tf.Now)
	if err != nil {
		t.Fatal(err)
	}

	var entries, exclusions, creds int
	var prefix string
	_ = conn.QueryRow(`SELECT count(*) FROM scope_entries WHERE target_id = ?`, id).Scan(&entries)
	_ = conn.QueryRow(`SELECT count(*) FROM scope_exclusions WHERE target_id = ?`, id).Scan(&exclusions)
	_ = conn.QueryRow(`SELECT count(*) FROM credential_refs WHERE target_id = ?`, id).Scan(&creds)
	_ = conn.QueryRow(`SELECT path_prefix FROM scope_exclusions WHERE target_id = ? AND entry_type = 'path_prefix'`, id).Scan(&prefix)
	if entries != 2 || exclusions != 2 || creds != 2 || prefix != "/api/internal/bulk-export" {
		t.Fatalf("stored rows: entries=%d exclusions=%d creds=%d prefix=%q", entries, exclusions, creds, prefix)
	}

	// The nonce is stable for one (target, scope_hash) ...
	tok1, created, err := db.EnsureDNSToken(ctx, conn, tg.Target.Name, tg.ScopeHash(), issue, tf.Now)
	if err != nil || !created || tok1 != "token-1" {
		t.Fatalf("first issue: %q %v %v", tok1, created, err)
	}
	tok2, created, _ := db.EnsureDNSToken(ctx, conn, tg.Target.Name, tg.ScopeHash(), issue, tf.Now)
	if created || tok2 != tok1 {
		t.Fatalf("token must be reused, got %q created=%v", tok2, created)
	}

	// ... and a scope edit invalidates it: the old token is not valid for the new scope.
	edited := tf.Target(t, `
target: {name: example-staging, owner: security-team, environment: staging}
scope:
  - {value: "*.staging.example.test", type: wildcard, role: testable}
  - {value: "*.other.example.test", type: wildcard, role: testable}
`)
	id2, err := db.UpsertTarget(ctx, conn, edited, tf.Now)
	if err != nil || id2 != id {
		t.Fatalf("re-adding must keep the target id: %v %s %s", err, id, id2)
	}
	_ = conn.QueryRow(`SELECT count(*) FROM scope_exclusions WHERE target_id = ?`, id).Scan(&exclusions)
	if exclusions != 0 {
		t.Errorf("old exclusions must be replaced, got %d", exclusions)
	}
	if _, ok, _ := db.LookupDNSToken(ctx, conn, edited.Target.Name, edited.ScopeHash()); ok {
		t.Fatal("no token may exist for the edited scope yet")
	}
	tok3, created, _ := db.EnsureDNSToken(ctx, conn, edited.Target.Name, edited.ScopeHash(), issue, tf.Now)
	if !created || tok3 == tok1 {
		t.Fatalf("edited scope needs a fresh token, got %q", tok3)
	}
}
