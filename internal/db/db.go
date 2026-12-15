// Package db defines the SQLite schema (design §11). Only the orchestrator process opens the
// database; workers go through the Control Plane API. Artifact bodies live on disk; the DB stores
// path, hash and redaction state only.
package db

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	_ "modernc.org/sqlite" // pure-Go SQLite driver (no cgo)

	"github.com/T3pp31/AgentRedTeaming/internal/enums"
)

// SchemaVersion is the version of the database schema recorded in schema_meta.
const SchemaVersion = 4

func check[T ~string](column string, all []T) string {
	vals := make([]string, len(all))
	for i, v := range all {
		vals[i] = "'" + string(v) + "'"
	}
	return fmt.Sprintf("CHECK (%s IN (%s))", column, strings.Join(vals, ", "))
}

// DDL returns the schema with enum CHECK constraints generated from the Go enums.
func DDL() string {
	return `
CREATE TABLE IF NOT EXISTS schema_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS targets (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    owner TEXT NOT NULL,
    environment TEXT NOT NULL ` + check("environment", enums.AllEnvironments) + `,
    verification_status TEXT NOT NULL DEFAULT 'pending'
        CHECK (verification_status IN ('pending', 'verified', 'failed')),
    created_at TEXT NOT NULL
);

-- DNS TXT verification nonce bound to (target, scope_hash) (design §14.8). A scope edit changes the
-- hash and therefore requires a new token and a new TXT record.
CREATE TABLE IF NOT EXISTS dns_verification_tokens (
    target_id TEXT NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    scope_hash TEXT NOT NULL,
    token TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (target_id, scope_hash)
);

CREATE TABLE IF NOT EXISTS scope_entries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_id TEXT NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    entry_type TEXT NOT NULL ` + check("entry_type", enums.AllScopeEntryTypes) + `,
    value TEXT NOT NULL,
    role TEXT NOT NULL ` + check("role", enums.AllScopeRoles) + `,
    ports TEXT,
    verification_status TEXT NOT NULL DEFAULT 'pending'
        CHECK (verification_status IN ('pending', 'verified', 'failed', 'not_required')),
    UNIQUE (target_id, entry_type, value)
);

CREATE TABLE IF NOT EXISTS scope_exclusions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_id TEXT NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    entry_type TEXT NOT NULL ` + check("entry_type", enums.AllExclusionTypes) + `,
    value TEXT NOT NULL,
    host TEXT,
    path_prefix TEXT,
    reason TEXT NOT NULL CHECK (length(trim(reason)) > 0),
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS authorization_manifests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_id TEXT NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    approver TEXT NOT NULL,
    requested_by TEXT NOT NULL,
    self_attested INTEGER NOT NULL CHECK (self_attested IN (0, 1)),
    valid_from TEXT NOT NULL,
    valid_until TEXT NOT NULL,
    allowed_modes TEXT NOT NULL,
    scope_hash TEXT NOT NULL,
    max_rate_limit_rps REAL NOT NULL,
    prohibited_actions TEXT NOT NULL,
    manifest_hash TEXT NOT NULL,
    signature TEXT,
    manifest_yaml TEXT NOT NULL,
    recorded_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scans (
    id TEXT PRIMARY KEY,
    target_id TEXT NOT NULL REFERENCES targets(id),
    mode TEXT NOT NULL ` + check("mode", enums.AllScanModes) + `,
    state TEXT NOT NULL ` + check("state", enums.AllScanStates) + `,
    paused_by TEXT,
    resumable INTEGER CHECK (resumable IN (0, 1)),
    policy_snapshot_id INTEGER REFERENCES policy_snapshots(id),
    started_at TEXT,
    ended_at TEXT,
    requested_state TEXT CHECK (requested_state IS NULL OR requested_state IN ('paused', 'resuming', 'stopped')),
    error TEXT,
    artifact_dir TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS policy_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id TEXT NOT NULL,
    version INTEGER NOT NULL,
    snapshot_hash TEXT NOT NULL UNIQUE,
    parent_hash TEXT,
    snapshot_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE (scan_id, version)
);

CREATE TABLE IF NOT EXISTS credential_refs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_id TEXT NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    role TEXT,
    tenant TEXT,
    username_ref TEXT,
    secret_ref TEXT NOT NULL,
    totp_secret_ref TEXT,
    login_url TEXT,
    note TEXT,
    created_at TEXT NOT NULL,
    UNIQUE (target_id, name)
);

CREATE TABLE IF NOT EXISTS test_objects (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_id TEXT NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    scan_id TEXT,
    credential_ref_id INTEGER REFERENCES credential_refs(id),
    tenant TEXT,
    host TEXT NOT NULL,
    object_type TEXT NOT NULL,
    object_ref TEXT NOT NULL,
    source TEXT NOT NULL ` + check("source", enums.AllTestObjectSources) + `,
    created_at TEXT NOT NULL,
    UNIQUE (target_id, host, object_type, object_ref)
);

CREATE TABLE IF NOT EXISTS hosts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    hostname TEXT NOT NULL,
    ip TEXT,
    kind TEXT,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS services (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    host_id INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    port INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
    protocol TEXT NOT NULL,
    service_name TEXT,
    banner_hash TEXT,
    status INTEGER,
    title TEXT,
    site_hash TEXT
);

CREATE TABLE IF NOT EXISTS endpoints (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    host_id INTEGER REFERENCES hosts(id),
    url_host TEXT NOT NULL,
    method TEXT NOT NULL,
    normalized_path TEXT NOT NULL,
    source TEXT NOT NULL,
    expected_auth TEXT,
    first_seen TEXT NOT NULL,
    UNIQUE (scan_id, url_host, method, normalized_path)
);

CREATE TABLE IF NOT EXISTS endpoint_responses (
    endpoint_id INTEGER NOT NULL REFERENCES endpoints(id) ON DELETE CASCADE,
    auth_context TEXT NOT NULL,
    status INTEGER NOT NULL,
    content_type TEXT,
    PRIMARY KEY (endpoint_id, auth_context)
);

CREATE TABLE IF NOT EXISTS web_assets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    host_id INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    url TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    content_type TEXT,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS tasks (
    id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    partition_key TEXT NOT NULL,
    status TEXT NOT NULL ` + check("status", enums.AllTaskStatuses) + `,
    priority REAL NOT NULL DEFAULT 0,
    lease_owner TEXT,
    lease_expires_at TEXT,
    policy_snapshot_hash TEXT NOT NULL,
    input_json TEXT NOT NULL,
    output_ref TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS observations (
    id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    task_id TEXT REFERENCES tasks(id),
    type TEXT NOT NULL,
    subject TEXT NOT NULL,
    content_ref TEXT,
    hash TEXT,
    untrusted INTEGER NOT NULL DEFAULT 1 CHECK (untrusted IN (0, 1)),
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS coverage_cells (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    endpoint_id INTEGER NOT NULL REFERENCES endpoints(id) ON DELETE CASCADE,
    auth_context TEXT NOT NULL,
    vuln_class TEXT NOT NULL,
    status TEXT NOT NULL ` + check("status", enums.AllCoverageStatuses) + `,
    blocker TEXT,
    UNIQUE (scan_id, endpoint_id, auth_context, vuln_class),
    CHECK (status != 'blocked' OR blocker IS NOT NULL)
);

CREATE TABLE IF NOT EXISTS coverage_cell_tasks (
    cell_id INTEGER NOT NULL REFERENCES coverage_cells(id) ON DELETE CASCADE,
    task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    PRIMARY KEY (cell_id, task_id)
);

CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL REFERENCES scans(id),
    root_cause_key TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL ` + check("severity", enums.AllSeverities) + `,
    confidence TEXT NOT NULL ` + check("confidence", enums.AllFindingConfidences) + `,
    status TEXT NOT NULL ` + check("status", enums.AllFindingStatuses) + `,
    summary TEXT,
    impact TEXT,
    remediation TEXT,
    linked_finding_id TEXT REFERENCES findings(id),
    vuln_class TEXT,
    validator TEXT,
    auth_context TEXT,
    endpoint_id INTEGER REFERENCES endpoints(id),
    affected_host TEXT,
    affected_method TEXT,
    affected_path TEXT,
    reproduction_json TEXT,
    verifier_verdict TEXT ` + check("verifier_verdict", enums.AllVerifierVerdicts) + `,
    verifier_note TEXT,
    source_refs_json TEXT,
    updated_at TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS evidence (
    id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    finding_id TEXT REFERENCES findings(id) ON DELETE CASCADE,
    observation_id TEXT REFERENCES observations(id),
    kind TEXT NOT NULL,
    artifact_path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    redacted INTEGER NOT NULL CHECK (redacted IN (0, 1)),
    summary TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_events (
    id TEXT PRIMARY KEY,
    scan_id TEXT,
    task_id TEXT,
    actor TEXT NOT NULL,
    event_type TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_tasks_scan_status ON tasks (scan_id, status, priority);
CREATE INDEX IF NOT EXISTS idx_cells_scan_status ON coverage_cells (scan_id, status);
CREATE INDEX IF NOT EXISTS idx_audit_scan ON audit_events (scan_id, created_at);
`
}

// Open opens (creating if necessary) the database with foreign keys, WAL and a busy timeout.
func Open(path string) (*sql.DB, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	// Create the file ourselves so that it is never world/group readable (0600); SQLite would
	// otherwise create it with the process umask.
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600) //nolint:gosec // operator-configured path
	if err != nil {
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return nil, err
	}
	dsn := "file:" + path + "?_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)"
	conn, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	conn.SetMaxOpenConns(1) // single writer: only the orchestrator uses the DB
	return conn, nil
}

// migrations upgrades an existing database one schema version at a time: migrations[v] holds the
// statements that turn version v-1 into version v. New tables and indexes need no entry, because
// DDL creates them with IF NOT EXISTS; only changes to existing tables (new columns) are listed.
// A fresh database is created directly at SchemaVersion and runs no migration.
var migrations = map[int][]string{
	4: {
		`ALTER TABLE findings ADD COLUMN vuln_class TEXT`,
		`ALTER TABLE findings ADD COLUMN validator TEXT`,
		`ALTER TABLE findings ADD COLUMN auth_context TEXT`,
		`ALTER TABLE findings ADD COLUMN endpoint_id INTEGER REFERENCES endpoints(id)`,
		`ALTER TABLE findings ADD COLUMN affected_host TEXT`,
		`ALTER TABLE findings ADD COLUMN affected_method TEXT`,
		`ALTER TABLE findings ADD COLUMN affected_path TEXT`,
		`ALTER TABLE findings ADD COLUMN reproduction_json TEXT`,
		`ALTER TABLE findings ADD COLUMN verifier_verdict TEXT ` + check("verifier_verdict", enums.AllVerifierVerdicts),
		`ALTER TABLE findings ADD COLUMN verifier_note TEXT`,
		`ALTER TABLE findings ADD COLUMN source_refs_json TEXT`,
		`ALTER TABLE findings ADD COLUMN updated_at TEXT`,
		`ALTER TABLE evidence ADD COLUMN summary TEXT`,
	},
}

// oldestMigratable is the oldest schema version that migrations can upgrade.
const oldestMigratable = 3

// Init opens the database and applies the schema. A database created by an older supported
// version is upgraded in one transaction; a newer or unsupported one is refused instead of being
// operated on with missing or unknown columns.
func Init(path string) (*sql.DB, error) {
	conn, err := Open(path)
	if err != nil {
		return nil, err
	}
	if err := upgrade(conn, path); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

func upgrade(conn *sql.DB, path string) error {
	var existing string
	err := conn.QueryRow(`SELECT value FROM schema_meta WHERE key = 'schema_version'`).Scan(&existing)
	fresh := err != nil // no schema_meta table or no row: a new database
	tx, err := conn.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if !fresh {
		v, err := strconv.Atoi(existing)
		if err != nil || v > SchemaVersion || v < oldestMigratable {
			return fmt.Errorf("database %s has schema version %s, but this build supports %d..%d: move the file away and re-register targets",
				path, existing, oldestMigratable, SchemaVersion)
		}
		for next := v + 1; next <= SchemaVersion; next++ {
			for _, stmt := range migrations[next] {
				if _, err := tx.Exec(stmt); err != nil {
					return fmt.Errorf("migrate schema to version %d: %w", next, err)
				}
			}
		}
	}
	if _, err := tx.Exec(DDL()); err != nil {
		return fmt.Errorf("apply schema: %w", err)
	}
	if _, err := tx.Exec(
		`INSERT INTO schema_meta (key, value) VALUES ('schema_version', ?)
		 ON CONFLICT(key) DO UPDATE SET value = excluded.value`, fmt.Sprint(SchemaVersion)); err != nil {
		return err
	}
	return tx.Commit()
}
