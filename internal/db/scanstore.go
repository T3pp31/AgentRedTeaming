package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/T3pp31/AgentRedTeaming/internal/enums"
)

// ErrScanNotFound is returned when a scan ID is unknown.
var ErrScanNotFound = errors.New("scan not found")

// ScanRow is one scan.
type ScanRow struct {
	ID             string
	TargetID       string
	TargetName     string
	Mode           enums.ScanMode
	State          enums.ScanState
	PausedBy       string
	Resumable      bool
	RequestedState string
	Error          string
	ArtifactDir    string
	StartedAt      string
	EndedAt        string
	CreatedAt      string
}

// Terminal reports whether the scan can no longer change state.
func (s ScanRow) Terminal() bool {
	return s.State == enums.StateCompleted || s.State == enums.StateStopped || s.State == enums.StateFailed
}

// CreateScan inserts a scan in state "queued".
func CreateScan(ctx context.Context, conn *sql.DB, id, targetID string, mode enums.ScanMode, artifactDir string, now time.Time) error {
	_, err := conn.ExecContext(ctx,
		`INSERT INTO scans (id, target_id, mode, state, artifact_dir, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
		id, targetID, string(mode), string(enums.StateQueued), artifactDir, ts(now))
	return err
}

// SavePolicySnapshot stores a snapshot version and links it to the scan.
func SavePolicySnapshot(ctx context.Context, conn *sql.DB, scanID string, version int, hash, parentHash, snapshotJSON string, now time.Time) error {
	var parent any
	if parentHash != "" {
		parent = parentHash
	}
	res, err := conn.ExecContext(ctx,
		`INSERT INTO policy_snapshots (scan_id, version, snapshot_hash, parent_hash, snapshot_json, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
		scanID, version, hash, parent, snapshotJSON, ts(now))
	if err != nil {
		return fmt.Errorf("store policy snapshot: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return err
	}
	_, err = conn.ExecContext(ctx, `UPDATE scans SET policy_snapshot_id = ? WHERE id = ?`, id, scanID)
	return err
}

// StateUpdate describes a scan state change.
type StateUpdate struct {
	State     enums.ScanState
	PausedBy  string // "operator" or "authorization" when State is paused
	Resumable bool
	Error     string
}

// SetScanState records a state change. It sets started_at on the first move out of "queued",
// ended_at on a terminal state, and clears any pending pause / resume / stop request.
func SetScanState(ctx context.Context, conn *sql.DB, scanID string, u StateUpdate, now time.Time) error {
	terminal := u.State == enums.StateCompleted || u.State == enums.StateStopped || u.State == enums.StateFailed
	var pausedBy, resumable, ended, errText any
	if u.State == enums.StatePaused {
		pausedBy = u.PausedBy
		resumable = 0
		if u.Resumable {
			resumable = 1
		}
	}
	if terminal {
		ended = ts(now)
	}
	if u.Error != "" {
		errText = u.Error
	}
	_, err := conn.ExecContext(ctx, `
		UPDATE scans SET state = ?, paused_by = ?, resumable = ?, requested_state = NULL,
		       error = coalesce(?, error), ended_at = coalesce(?, ended_at),
		       started_at = coalesce(started_at, ?)
		WHERE id = ?`, string(u.State), pausedBy, resumable, errText, ended, ts(now), scanID)
	return err
}

// RequestScanState asks the orchestrator that owns the scan to pause, resume or stop it. The
// request is stored in the database so that the CLI can control a scan run by another process.
func RequestScanState(ctx context.Context, conn *sql.DB, scanID string, requested enums.ScanState) error {
	if requested != enums.StatePaused && requested != enums.StateResuming && requested != enums.StateStopped {
		return fmt.Errorf("cannot request state %q", requested)
	}
	res, err := conn.ExecContext(ctx,
		`UPDATE scans SET requested_state = ? WHERE id = ? AND state NOT IN ('completed', 'stopped', 'failed')`, string(requested), scanID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("%w or already finished: %s", ErrScanNotFound, scanID)
	}
	return nil
}

const scanColumns = `s.id, s.target_id, t.name, s.mode, s.state, coalesce(s.paused_by,''), coalesce(s.resumable,0),
	coalesce(s.requested_state,''), coalesce(s.error,''), coalesce(s.artifact_dir,''), coalesce(s.started_at,''),
	coalesce(s.ended_at,''), s.created_at`

func scanRow(scan func(...any) error) (ScanRow, error) {
	var r ScanRow
	var mode, state string
	var resumable int
	err := scan(&r.ID, &r.TargetID, &r.TargetName, &mode, &state, &r.PausedBy, &resumable, &r.RequestedState, &r.Error,
		&r.ArtifactDir, &r.StartedAt, &r.EndedAt, &r.CreatedAt)
	r.Mode, r.State, r.Resumable = enums.ScanMode(mode), enums.ScanState(state), resumable == 1
	return r, err
}

// GetScan returns one scan.
func GetScan(ctx context.Context, conn *sql.DB, scanID string) (ScanRow, error) {
	r, err := scanRow(conn.QueryRowContext(ctx,
		`SELECT `+scanColumns+` FROM scans s JOIN targets t ON t.id = s.target_id WHERE s.id = ?`, scanID).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return r, fmt.Errorf("%w: %s", ErrScanNotFound, scanID)
	}
	return r, err
}

// ListScans returns scans, newest first. targetID "" lists scans of all targets.
func ListScans(ctx context.Context, conn *sql.DB, targetID string, limit int) ([]ScanRow, error) {
	rows, err := conn.QueryContext(ctx,
		`SELECT `+scanColumns+` FROM scans s JOIN targets t ON t.id = s.target_id
		 WHERE (? = '' OR s.target_id = ?) ORDER BY s.created_at DESC, s.rowid DESC LIMIT ?`, targetID, targetID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ScanRow
	for rows.Next() {
		r, err := scanRow(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// FailInterruptedScans marks scans that were still active when the process stopped as failed. A
// scan is owned by one orchestrator process and its workers do not survive it.
func FailInterruptedScans(ctx context.Context, conn *sql.DB, now time.Time) (int64, error) {
	res, err := conn.ExecContext(ctx, `
		UPDATE scans SET state = 'failed', error = 'interrupted: the application stopped while the scan was active',
		       ended_at = ?, requested_state = NULL
		WHERE state NOT IN ('completed', 'stopped', 'failed')`, ts(now))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// ---------------------------------------------------------------- recon results

// ServiceRow is an answering service with its fingerprint.
type ServiceRow struct {
	Host       string
	Port       int
	Protocol   string
	Status     int
	Title      string
	SiteHash   string
	BannerHash string
}

// EndpointRow is one endpoint of the per-scan endpoint map.
type EndpointRow struct {
	ID        int64
	Host      string
	Method    string
	Path      string
	Source    string
	FirstSeen string
	// Status is the HTTP status the unauthenticated crawl received (0: not fetched, only seen in a
	// link, form, script or robots.txt).
	Status int
	// Coverage is the most important status among the endpoint's coverage cells (finding, then
	// blocked, open, tested, not_applicable); empty before coverage exists.
	Coverage enums.CoverageStatus
}

// AssetRow is one fetched web asset.
type AssetRow struct {
	URL         string
	SHA256      string
	ContentType string
}

// ObservationRow is a recorded observation such as a blocked URL or a suspicious-content signal.
type ObservationRow struct {
	Type    string
	Subject string
	Detail  string
}

// HostResult is what recon found for one host, ready to be stored.
type HostResult struct {
	Hostname     string
	Kind         string // "answering" or "no_answer"
	Services     []ServiceRow
	Endpoints    []EndpointRow
	Assets       []AssetRow
	Observations []ObservationRow
	// Responses are the HTTP statuses received for fetched endpoints, recorded under AuthContext
	// ("unauthenticated" when empty).
	Responses   []ResponseRow
	AuthContext string
}

// ResponseRow is the response one fetched endpoint returned.
type ResponseRow struct {
	Host        string
	Method      string
	Path        string
	Status      int
	ContentType string
}

// SaveHostResult stores one host's recon result in a single transaction. Text that came from the
// target (titles, paths) is stored as data and only ever rendered through html/template.
func SaveHostResult(ctx context.Context, conn *sql.DB, scanID, taskID string, h HostResult, now time.Time) error {
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	stamp := ts(now)
	res, err := tx.ExecContext(ctx,
		`INSERT INTO hosts (scan_id, hostname, kind, first_seen, last_seen) VALUES (?, ?, ?, ?, ?)`,
		scanID, h.Hostname, h.Kind, stamp, stamp)
	if err != nil {
		return fmt.Errorf("insert host: %w", err)
	}
	hostID, err := res.LastInsertId()
	if err != nil {
		return err
	}
	for _, s := range h.Services {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO services (host_id, port, protocol, service_name, banner_hash, status, title, site_hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			hostID, s.Port, "tcp", s.Protocol, s.BannerHash, s.Status, s.Title, s.SiteHash); err != nil {
			return fmt.Errorf("insert service: %w", err)
		}
	}
	for _, e := range h.Endpoints {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO endpoints (scan_id, host_id, url_host, method, normalized_path, source, first_seen) VALUES (?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (scan_id, url_host, method, normalized_path) DO NOTHING`,
			scanID, hostID, e.Host, e.Method, e.Path, e.Source, stamp); err != nil {
			return fmt.Errorf("insert endpoint: %w", err)
		}
	}
	authCtx := h.AuthContext
	if authCtx == "" {
		authCtx = UnauthenticatedContext
	}
	for _, r := range h.Responses {
		// The worst status wins when several URLs normalize to one endpoint (/items/1, /items/12).
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO endpoint_responses (endpoint_id, auth_context, status, content_type)
			SELECT id, ?, ?, ? FROM endpoints WHERE scan_id = ? AND url_host = ? AND method = ? AND normalized_path = ?
			ON CONFLICT (endpoint_id, auth_context) DO UPDATE SET status = max(status, excluded.status)`,
			authCtx, r.Status, r.ContentType, scanID, r.Host, r.Method, r.Path); err != nil {
			return fmt.Errorf("insert endpoint response: %w", err)
		}
	}
	for _, a := range h.Assets {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO web_assets (host_id, url, sha256, content_type, first_seen, last_seen) VALUES (?, ?, ?, ?, ?, ?)`,
			hostID, a.URL, a.SHA256, a.ContentType, stamp, stamp); err != nil {
			return fmt.Errorf("insert asset: %w", err)
		}
	}
	for _, o := range h.Observations {
		id, err := newID()
		if err != nil {
			return err
		}
		var task any
		if taskID != "" {
			task = taskID
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO observations (id, scan_id, task_id, type, subject, content_ref, untrusted, created_at) VALUES (?, ?, ?, ?, ?, ?, 1, ?)`,
			id, scanID, task, o.Type, o.Subject, o.Detail, stamp); err != nil {
			return fmt.Errorf("insert observation: %w", err)
		}
	}
	return tx.Commit()
}

// AddObservation stores one scan-level observation (for example "host list truncated").
func AddObservation(ctx context.Context, conn *sql.DB, scanID string, o ObservationRow, now time.Time) error {
	id, err := newID()
	if err != nil {
		return err
	}
	_, err = conn.ExecContext(ctx,
		`INSERT INTO observations (id, scan_id, type, subject, content_ref, untrusted, created_at) VALUES (?, ?, ?, ?, ?, 0, ?)`,
		id, scanID, o.Type, o.Subject, o.Detail, ts(now))
	return err
}

// HostRow is one probed host.
type HostRow struct {
	Hostname string
	Kind     string
}

// ListHosts returns the hosts probed by a scan.
func ListHosts(ctx context.Context, conn *sql.DB, scanID string) ([]HostRow, error) {
	return queryRows(ctx, conn, `SELECT hostname, coalesce(kind,'') FROM hosts WHERE scan_id = ? ORDER BY hostname`,
		func(r *sql.Rows, h *HostRow) error { return r.Scan(&h.Hostname, &h.Kind) }, scanID)
}

// ListServices returns the answering services found by a scan.
func ListServices(ctx context.Context, conn *sql.DB, scanID string) ([]ServiceRow, error) {
	return queryRows(ctx, conn, `
		SELECT h.hostname, s.port, coalesce(s.service_name,''), coalesce(s.status,0), coalesce(s.title,''),
		       coalesce(s.site_hash,''), coalesce(s.banner_hash,'')
		FROM services s JOIN hosts h ON h.id = s.host_id WHERE h.scan_id = ? ORDER BY h.hostname, s.port`,
		func(r *sql.Rows, s *ServiceRow) error {
			return r.Scan(&s.Host, &s.Port, &s.Protocol, &s.Status, &s.Title, &s.SiteHash, &s.BannerHash)
		}, scanID)
}

// UnauthenticatedContext is the auth context of requests sent without a test account.
const UnauthenticatedContext = "unauthenticated"

// EndpointFilter narrows ListEndpoints. Empty fields do not filter.
type EndpointFilter struct {
	Host   string
	Source string
	Method string
	// PathContains matches a substring of the normalized path.
	PathContains string
	// Coverage keeps endpoints whose aggregated coverage status equals it.
	Coverage enums.CoverageStatus
	// Sort is one of EndpointSorts; anything else uses the default order (host, path, method).
	Sort string
}

// EndpointSorts are the accepted sort keys and their ORDER BY clauses. Only these fixed strings
// ever reach the query: the key from the request selects a clause, it is never interpolated.
var EndpointSorts = map[string]string{
	"host":     "url_host, normalized_path, method",
	"path":     "normalized_path, url_host, method",
	"method":   "method, url_host, normalized_path",
	"source":   "source, url_host, normalized_path, method",
	"status":   "http_status DESC, url_host, normalized_path, method",
	"coverage": covRank + ", url_host, normalized_path, method",
}

// coverageAggregate ranks an endpoint's cells: the most important status is shown for the endpoint.
const coverageAggregate = `(SELECT CASE
	  WHEN sum(c.status = 'finding') > 0 THEN 'finding'
	  WHEN sum(c.status = 'blocked') > 0 THEN 'blocked'
	  WHEN sum(c.status = 'open') > 0 THEN 'open'
	  WHEN sum(c.status = 'tested') > 0 THEN 'tested'
	  WHEN count(*) > 0 THEN 'not_applicable'
	  ELSE '' END FROM coverage_cells c WHERE c.endpoint_id = e.id)`

// covRank orders aggregated coverage statuses for sorting (most important first).
const covRank = `CASE cov WHEN 'finding' THEN 0 WHEN 'blocked' THEN 1 WHEN 'open' THEN 2 WHEN 'tested' THEN 3 WHEN 'not_applicable' THEN 4 ELSE 5 END`

// ListEndpoints returns the endpoint map of a scan with each endpoint's unauthenticated response
// status and aggregated coverage status.
func ListEndpoints(ctx context.Context, conn *sql.DB, scanID string, f EndpointFilter, limit int) ([]EndpointRow, error) {
	order, ok := EndpointSorts[f.Sort]
	if !ok {
		order = EndpointSorts["host"]
	}
	return queryRows(ctx, conn, `
		SELECT id, url_host, method, normalized_path, source, first_seen, http_status, cov FROM (
		  SELECT e.id, e.url_host, e.method, e.normalized_path, e.source, e.first_seen, coalesce(r.status, 0) AS http_status,
		         `+coverageAggregate+` AS cov
		  FROM endpoints e LEFT JOIN endpoint_responses r ON r.endpoint_id = e.id AND r.auth_context = 'unauthenticated'
		  WHERE e.scan_id = ?)
		WHERE (? = '' OR url_host = ?) AND (? = '' OR source = ?) AND (? = '' OR method = ?)
		  AND (? = '' OR instr(normalized_path, ?) > 0) AND (? = '' OR cov = ?)
		ORDER BY `+order+` LIMIT ?`,
		func(r *sql.Rows, e *EndpointRow) error {
			var cov string
			err := r.Scan(&e.ID, &e.Host, &e.Method, &e.Path, &e.Source, &e.FirstSeen, &e.Status, &cov)
			e.Coverage = enums.CoverageStatus(cov)
			return err
		}, scanID, f.Host, f.Host, f.Source, f.Source, f.Method, f.Method, f.PathContains, f.PathContains,
		string(f.Coverage), string(f.Coverage), limit)
}

// EndpointResponses returns, per endpoint id, the HTTP status received in each auth context.
func EndpointResponses(ctx context.Context, conn *sql.DB, scanID string) (map[int64]map[string]int, error) {
	type row struct {
		id     int64
		ctx    string
		status int
	}
	rows, err := queryRows(ctx, conn, `
		SELECT r.endpoint_id, r.auth_context, r.status FROM endpoint_responses r JOIN endpoints e ON e.id = r.endpoint_id
		WHERE e.scan_id = ?`,
		func(r *sql.Rows, v *row) error { return r.Scan(&v.id, &v.ctx, &v.status) }, scanID)
	if err != nil {
		return nil, err
	}
	out := map[int64]map[string]int{}
	for _, v := range rows {
		if out[v.id] == nil {
			out[v.id] = map[string]int{}
		}
		out[v.id][v.ctx] = v.status
	}
	return out, nil
}

// ListAssets returns the web assets fetched by a scan.
func ListAssets(ctx context.Context, conn *sql.DB, scanID string) ([]AssetRow, error) {
	return queryRows(ctx, conn, `
		SELECT a.url, a.sha256, coalesce(a.content_type,'') FROM web_assets a JOIN hosts h ON h.id = a.host_id
		WHERE h.scan_id = ? ORDER BY a.url`,
		func(r *sql.Rows, a *AssetRow) error { return r.Scan(&a.URL, &a.SHA256, &a.ContentType) }, scanID)
}

// ListObservations returns the observations of a scan.
func ListObservations(ctx context.Context, conn *sql.DB, scanID string) ([]ObservationRow, error) {
	return queryRows(ctx, conn, `
		SELECT type, subject, coalesce(content_ref,'') FROM observations WHERE scan_id = ? ORDER BY type, subject`,
		func(r *sql.Rows, o *ObservationRow) error { return r.Scan(&o.Type, &o.Subject, &o.Detail) }, scanID)
}

func queryRows[T any](ctx context.Context, conn *sql.DB, query string, scan func(*sql.Rows, *T) error, args ...any) ([]T, error) {
	rows, err := conn.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []T{}
	for rows.Next() {
		var v T
		if err := scan(rows, &v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// ---------------------------------------------------------------- coverage

// CoverageRow is one coverage cell joined with its endpoint.
type CoverageRow struct {
	Host        string
	Method      string
	Path        string
	AuthContext string
	VulnClass   string
	Status      enums.CoverageStatus
	Blocker     string
}

// InitCoverage creates one cell per endpoint and vulnerability class for the given auth context.
// status must come with a blocker when it is "blocked" (enforced by the schema).
func InitCoverage(ctx context.Context, conn *sql.DB, scanID, authContext string, classes []string, status enums.CoverageStatus, blocker string) error {
	var b any
	if blocker != "" {
		b = blocker
	}
	for _, class := range classes {
		if _, err := conn.ExecContext(ctx, `
			INSERT INTO coverage_cells (scan_id, endpoint_id, auth_context, vuln_class, status, blocker)
			SELECT scan_id, id, ?, ?, ?, ? FROM endpoints WHERE scan_id = ?
			ON CONFLICT (scan_id, endpoint_id, auth_context, vuln_class) DO NOTHING`,
			authContext, class, string(status), b, scanID); err != nil {
			return fmt.Errorf("init coverage: %w", err)
		}
	}
	return nil
}

// ListCoverage returns every coverage cell of a scan.
func ListCoverage(ctx context.Context, conn *sql.DB, scanID string) ([]CoverageRow, error) {
	return queryRows(ctx, conn, `
		SELECT e.url_host, e.method, e.normalized_path, c.auth_context, c.vuln_class, c.status, coalesce(c.blocker,'')
		FROM coverage_cells c JOIN endpoints e ON e.id = c.endpoint_id WHERE c.scan_id = ?
		ORDER BY e.url_host, e.normalized_path, e.method, c.vuln_class`,
		func(r *sql.Rows, c *CoverageRow) error {
			var status string
			err := r.Scan(&c.Host, &c.Method, &c.Path, &c.AuthContext, &c.VulnClass, &status, &c.Blocker)
			c.Status = enums.CoverageStatus(status)
			return err
		}, scanID)
}

// CoverageCount is the number of cells per vulnerability class and status.
type CoverageCount struct {
	VulnClass string
	Status    enums.CoverageStatus
	Count     int
}

// CoverageSummary returns cell counts per vulnerability class and status.
func CoverageSummary(ctx context.Context, conn *sql.DB, scanID string) ([]CoverageCount, error) {
	return queryRows(ctx, conn, `
		SELECT vuln_class, status, count(*) FROM coverage_cells WHERE scan_id = ? GROUP BY vuln_class, status ORDER BY vuln_class, status`,
		func(r *sql.Rows, c *CoverageCount) error {
			var status string
			err := r.Scan(&c.VulnClass, &status, &c.Count)
			c.Status = enums.CoverageStatus(status)
			return err
		}, scanID)
}

// ContextCount is the number of cells per vulnerability class, auth context and status.
type ContextCount struct {
	VulnClass   string
	AuthContext string
	Status      enums.CoverageStatus
	Count       int
}

// CoverageByContext returns cell counts per vulnerability class, auth context and status: the
// coverage matrix of design §13.1 ("vulnerability class × auth context").
func CoverageByContext(ctx context.Context, conn *sql.DB, scanID string) ([]ContextCount, error) {
	return queryRows(ctx, conn, `
		SELECT vuln_class, auth_context, status, count(*) FROM coverage_cells WHERE scan_id = ?
		GROUP BY vuln_class, auth_context, status ORDER BY vuln_class, auth_context, status`,
		func(r *sql.Rows, c *ContextCount) error {
			var status string
			err := r.Scan(&c.VulnClass, &c.AuthContext, &status, &c.Count)
			c.Status = enums.CoverageStatus(status)
			return err
		}, scanID)
}

// ---------------------------------------------------------------- tasks

// InsertTask records a task as leased by owner.
func InsertTask(ctx context.Context, conn *sql.DB, id, scanID, kind, partitionKey, snapshotHash, inputJSON, owner string, now time.Time) error {
	_, err := conn.ExecContext(ctx, `
		INSERT INTO tasks (id, scan_id, kind, partition_key, status, lease_owner, policy_snapshot_hash, input_json, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		id, scanID, kind, partitionKey, string(enums.TaskLeased), owner, snapshotHash, inputJSON, ts(now))
	return err
}

// FinishTask sets the final status of a task.
func FinishTask(ctx context.Context, conn *sql.DB, id string, status enums.TaskStatus) error {
	_, err := conn.ExecContext(ctx, `UPDATE tasks SET status = ?, lease_owner = NULL WHERE id = ?`, string(status), id)
	return err
}

// TaskCounts returns the number of tasks per status for a scan.
func TaskCounts(ctx context.Context, conn *sql.DB, scanID string) (map[enums.TaskStatus]int, error) {
	rows, err := conn.QueryContext(ctx, `SELECT status, count(*) FROM tasks WHERE scan_id = ? GROUP BY status`, scanID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[enums.TaskStatus]int{}
	for rows.Next() {
		var s string
		var n int
		if err := rows.Scan(&s, &n); err != nil {
			return nil, err
		}
		out[enums.TaskStatus(s)] = n
	}
	return out, rows.Err()
}

// NewID returns a random identifier for scans and tasks.
func NewID() (string, error) { return newID() }

// LatestPolicySnapshot returns the newest stored snapshot of a scan as JSON with its hash.
func LatestPolicySnapshot(ctx context.Context, conn *sql.DB, scanID string) (snapshotJSON, hash string, err error) {
	err = conn.QueryRowContext(ctx,
		`SELECT snapshot_json, snapshot_hash FROM policy_snapshots WHERE scan_id = ? ORDER BY version DESC LIMIT 1`, scanID).
		Scan(&snapshotJSON, &hash)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", fmt.Errorf("%w: no policy snapshot for %s", ErrScanNotFound, scanID)
	}
	return snapshotJSON, hash, err
}

// BlockCoverage marks every coverage cell of one endpoint as blocked, with the reason.
func BlockCoverage(ctx context.Context, conn *sql.DB, scanID string, endpointID int64, blocker string) error {
	_, err := conn.ExecContext(ctx,
		`UPDATE coverage_cells SET status = 'blocked', blocker = ? WHERE scan_id = ? AND endpoint_id = ?`, blocker, scanID, endpointID)
	return err
}
