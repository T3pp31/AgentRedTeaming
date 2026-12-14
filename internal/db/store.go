package db

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/T3pp31/AgentRedTeaming/internal/enums"
	"github.com/T3pp31/AgentRedTeaming/internal/target"
)

// ErrTargetNotFound is returned when a target has not been registered with "target add".
var ErrTargetNotFound = errors.New("target is not registered")

func newID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func ts(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

// UpsertTarget registers t (or replaces the scope, exclusions and credential refs of an existing
// target with the same name) and returns the target ID. Secret values are never stored; only the
// references from the target file are (design §11 credential_refs).
func UpsertTarget(ctx context.Context, conn *sql.DB, t *target.Target, now time.Time) (string, error) {
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer func() { _ = tx.Rollback() }()

	var id string
	err = tx.QueryRowContext(ctx, `SELECT id FROM targets WHERE name = ?`, t.Target.Name).Scan(&id)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		if id, err = newID(); err != nil {
			return "", err
		}
		if _, err = tx.ExecContext(ctx,
			`INSERT INTO targets (id, name, owner, environment, created_at) VALUES (?, ?, ?, ?, ?)`,
			id, t.Target.Name, t.Target.Owner, string(t.Target.Environment), ts(now)); err != nil {
			return "", fmt.Errorf("insert target: %w", err)
		}
	case err != nil:
		return "", err
	default:
		// The scope may have changed, so any earlier verification no longer applies.
		if _, err = tx.ExecContext(ctx,
			`UPDATE targets SET owner = ?, environment = ?, verification_status = 'pending' WHERE id = ?`,
			t.Target.Owner, string(t.Target.Environment), id); err != nil {
			return "", fmt.Errorf("update target: %w", err)
		}
		for _, table := range []string{"scope_entries", "scope_exclusions", "credential_refs"} {
			if _, err = tx.ExecContext(ctx, `DELETE FROM `+table+` WHERE target_id = ?`, id); err != nil { //nolint:gosec // fixed table names
				return "", fmt.Errorf("clear %s: %w", table, err)
			}
		}
	}

	for _, e := range t.Scope {
		var ports any
		if e.Ports != nil {
			b, _ := json.Marshal(e.Ports)
			ports = string(b)
		}
		if _, err = tx.ExecContext(ctx,
			`INSERT INTO scope_entries (target_id, entry_type, value, role, ports) VALUES (?, ?, ?, ?, ?)`,
			id, string(e.Type), e.Value, string(e.Role), ports); err != nil {
			return "", fmt.Errorf("insert scope entry %s: %w", e.Label(), err)
		}
	}
	for _, x := range t.Exclusions {
		var host, prefix any
		if x.Host != "" {
			host = x.Host
		}
		if x.Type == enums.ExclPathPrefix {
			prefix = x.Value
		}
		if _, err = tx.ExecContext(ctx,
			`INSERT INTO scope_exclusions (target_id, entry_type, value, host, path_prefix, reason, created_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?)`,
			id, string(x.Type), x.Value, host, prefix, x.Reason, ts(now)); err != nil {
			return "", fmt.Errorf("insert exclusion %q: %w", x.Value, err)
		}
	}
	for _, c := range t.Credentials {
		if _, err = tx.ExecContext(ctx,
			`INSERT INTO credential_refs (target_id, name, role, tenant, username_ref, secret_ref, totp_secret_ref, login_url, note, created_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			id, c.Name, c.Role, c.Tenant, c.UsernameRef, c.SecretRef, c.TOTPSecretRef, c.LoginURL, c.Note, ts(now)); err != nil {
			return "", fmt.Errorf("insert credential ref %q: %w", c.Name, err)
		}
	}
	if err = tx.Commit(); err != nil {
		return "", err
	}
	return id, nil
}

// TargetID returns the ID of the registered target called name.
func TargetID(ctx context.Context, conn *sql.DB, name string) (string, error) {
	var id string
	err := conn.QueryRowContext(ctx, `SELECT id FROM targets WHERE name = ?`, name).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", fmt.Errorf("%w: %s", ErrTargetNotFound, name)
	}
	return id, err
}

// LookupDNSToken returns the verification token bound to (target, scopeHash). ok is false when no
// token has been issued for that exact scope.
func LookupDNSToken(ctx context.Context, conn *sql.DB, targetName, scopeHash string) (token string, ok bool, err error) {
	id, err := TargetID(ctx, conn, targetName)
	if err != nil {
		return "", false, err
	}
	err = conn.QueryRowContext(ctx,
		`SELECT token FROM dns_verification_tokens WHERE target_id = ? AND scope_hash = ?`, id, scopeHash).Scan(&token)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	return token, err == nil, err
}

// EnsureDNSToken returns the token bound to (target, scopeHash), issuing and storing a new random
// nonce with issue when none exists yet (design §14.8). Re-running it is idempotent, so a published
// TXT record stays valid until the scope changes.
func EnsureDNSToken(ctx context.Context, conn *sql.DB, targetName, scopeHash string,
	issue func() (string, error), now time.Time) (token string, created bool, err error) {
	token, ok, err := LookupDNSToken(ctx, conn, targetName, scopeHash)
	if err != nil || ok {
		return token, false, err
	}
	id, err := TargetID(ctx, conn, targetName)
	if err != nil {
		return "", false, err
	}
	if token, err = issue(); err != nil {
		return "", false, err
	}
	if _, err = conn.ExecContext(ctx,
		`INSERT INTO dns_verification_tokens (target_id, scope_hash, token, created_at) VALUES (?, ?, ?, ?)`,
		id, scopeHash, token, ts(now)); err != nil {
		return "", false, fmt.Errorf("store dns token: %w", err)
	}
	return token, true, nil
}

// TargetSummary is one row of the target list.
type TargetSummary struct {
	ID                 string
	Name               string
	Owner              string
	Environment        string
	VerificationStatus string
	ScopeEntries       int
	CreatedAt          string
}

// ListTargets returns all registered targets ordered by name.
func ListTargets(ctx context.Context, conn *sql.DB) ([]TargetSummary, error) {
	rows, err := conn.QueryContext(ctx, `
		SELECT t.id, t.name, t.owner, t.environment, t.verification_status, t.created_at,
		       (SELECT count(*) FROM scope_entries s WHERE s.target_id = t.id)
		FROM targets t ORDER BY t.name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TargetSummary
	for rows.Next() {
		var s TargetSummary
		if err := rows.Scan(&s.ID, &s.Name, &s.Owner, &s.Environment, &s.VerificationStatus, &s.CreatedAt, &s.ScopeEntries); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// LoadTarget rebuilds the registered target called name from the database and re-validates it, so a
// row edited outside the application cannot smuggle in an entry that the parser would reject.
func LoadTarget(ctx context.Context, conn *sql.DB, name string) (*target.Target, TargetSummary, error) {
	var sum TargetSummary
	err := conn.QueryRowContext(ctx,
		`SELECT id, name, owner, environment, verification_status, created_at FROM targets WHERE name = ?`, name).
		Scan(&sum.ID, &sum.Name, &sum.Owner, &sum.Environment, &sum.VerificationStatus, &sum.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, sum, fmt.Errorf("%w: %s", ErrTargetNotFound, name)
	}
	if err != nil {
		return nil, sum, err
	}
	t := &target.Target{Target: target.Meta{Name: sum.Name, Owner: sum.Owner, Environment: enums.Environment(sum.Environment)}}

	rows, err := conn.QueryContext(ctx,
		`SELECT entry_type, value, role, ports FROM scope_entries WHERE target_id = ? ORDER BY id`, sum.ID)
	if err != nil {
		return nil, sum, err
	}
	for rows.Next() {
		var e target.ScopeEntry
		var typ, role string
		var ports sql.NullString
		if err := rows.Scan(&typ, &e.Value, &role, &ports); err != nil {
			rows.Close()
			return nil, sum, err
		}
		e.Type, e.Role = enums.ScopeEntryType(typ), enums.ScopeRole(role)
		if ports.Valid {
			if err := json.Unmarshal([]byte(ports.String), &e.Ports); err != nil {
				rows.Close()
				return nil, sum, fmt.Errorf("scope entry %s: ports: %w", e.Value, err)
			}
		}
		t.Scope = append(t.Scope, e)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, sum, err
	}
	sum.ScopeEntries = len(t.Scope)

	rows, err = conn.QueryContext(ctx,
		`SELECT entry_type, value, host, reason FROM scope_exclusions WHERE target_id = ? ORDER BY id`, sum.ID)
	if err != nil {
		return nil, sum, err
	}
	for rows.Next() {
		var x target.ScopeExclusion
		var typ string
		var host sql.NullString
		if err := rows.Scan(&typ, &x.Value, &host, &x.Reason); err != nil {
			rows.Close()
			return nil, sum, err
		}
		x.Type, x.Host = enums.ExclusionType(typ), host.String
		t.Exclusions = append(t.Exclusions, x)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, sum, err
	}

	rows, err = conn.QueryContext(ctx, `
		SELECT name, coalesce(role,''), coalesce(tenant,''), coalesce(username_ref,''), secret_ref,
		       coalesce(totp_secret_ref,''), coalesce(login_url,''), coalesce(note,'')
		FROM credential_refs WHERE target_id = ? ORDER BY id`, sum.ID)
	if err != nil {
		return nil, sum, err
	}
	for rows.Next() {
		var c target.CredentialRef
		if err := rows.Scan(&c.Name, &c.Role, &c.Tenant, &c.UsernameRef, &c.SecretRef, &c.TOTPSecretRef, &c.LoginURL, &c.Note); err != nil {
			rows.Close()
			return nil, sum, err
		}
		t.Credentials = append(t.Credentials, c)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, sum, err
	}
	if err := t.Normalize(); err != nil {
		return nil, sum, fmt.Errorf("stored target %s is invalid: %w", name, err)
	}
	return t, sum, nil
}

// SetVerificationStatus records the outcome of the last authorization check of a target
// ("pending", "verified" or "failed").
func SetVerificationStatus(ctx context.Context, conn *sql.DB, targetID, status string) error {
	_, err := conn.ExecContext(ctx, `UPDATE targets SET verification_status = ? WHERE id = ?`, status, targetID)
	return err
}

// SaveManifest stores an authorization manifest for the target. rawYAML is the exact text whose
// hash is manifestHash; it is kept verbatim so the manifest can be re-verified and audited later
// (design §11 authorization_manifests).
func SaveManifest(ctx context.Context, conn *sql.DB, targetID string, m *target.Manifest, rawYAML, manifestHash string, now time.Time) error {
	modes, _ := json.Marshal(m.AllowedModes)
	prohibited, _ := json.Marshal(m.ProhibitedActions)
	selfAttested := 0
	if m.SelfAttested() {
		selfAttested = 1
	}
	_, err := conn.ExecContext(ctx, `
		INSERT INTO authorization_manifests (target_id, approver, requested_by, self_attested, valid_from, valid_until,
			allowed_modes, scope_hash, max_rate_limit_rps, prohibited_actions, manifest_hash, signature, manifest_yaml, recorded_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		targetID, m.Approver, m.RequestedBy, selfAttested, ts(m.ValidFrom.Time), ts(m.ValidUntil.Time),
		string(modes), m.ScopeHash, m.MaxRateLimitRPS, string(prohibited), manifestHash, m.Signature, rawYAML, ts(now))
	if err != nil {
		return fmt.Errorf("store manifest: %w", err)
	}
	return nil
}

// LatestManifest returns the most recently stored manifest of a target, re-parsed from its stored
// text. ok is false when the target has no manifest. The hash is recomputed from the stored text,
// so a manifest altered in the database no longer matches the hash recorded with earlier scans.
func LatestManifest(ctx context.Context, conn *sql.DB, targetID string) (m *target.Manifest, hash string, ok bool, err error) {
	var raw string
	err = conn.QueryRowContext(ctx,
		`SELECT manifest_yaml FROM authorization_manifests WHERE target_id = ? ORDER BY id DESC LIMIT 1`, targetID).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, "", false, nil
	}
	if err != nil {
		return nil, "", false, err
	}
	m, hash, err = target.ParseManifest([]byte(raw))
	if err != nil {
		return nil, "", false, fmt.Errorf("stored manifest is invalid: %w", err)
	}
	return m, hash, true, nil
}

// AuditRow is one stored audit event.
type AuditRow struct {
	ID        string
	ScanID    string
	Actor     string
	EventType string
	Payload   string
	CreatedAt string
}

// InsertAuditEvent stores an already-redacted audit event (build it with audit.NewEvent).
func InsertAuditEvent(ctx context.Context, conn *sql.DB, id, scanID, taskID, actor, eventType string, payload any, createdAt string) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	var scan, task any
	if scanID != "" {
		scan = scanID
	}
	if taskID != "" {
		task = taskID
	}
	_, err = conn.ExecContext(ctx,
		`INSERT INTO audit_events (id, scan_id, task_id, actor, event_type, payload_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		id, scan, task, actor, eventType, string(raw), createdAt)
	return err
}

// ListAuditEvents returns the newest audit events, newest first.
func ListAuditEvents(ctx context.Context, conn *sql.DB, limit int) ([]AuditRow, error) {
	rows, err := conn.QueryContext(ctx,
		`SELECT id, coalesce(scan_id,''), actor, event_type, payload_json, created_at
		 FROM audit_events ORDER BY created_at DESC, rowid DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuditRow
	for rows.Next() {
		var r AuditRow
		if err := rows.Scan(&r.ID, &r.ScanID, &r.Actor, &r.EventType, &r.Payload, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
