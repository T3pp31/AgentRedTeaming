package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"strings"
	"time"

	"github.com/T3pp31/AgentRedTeaming/internal/enums"
)

// ErrFindingNotFound is returned when a finding id does not exist.
var ErrFindingNotFound = errors.New("finding not found")

// Reproduction is how a reviewer reproduces a finding (design §15.2).
type Reproduction struct {
	Preconditions []string `json:"preconditions"`
	Steps         []string `json:"steps"`
}

// SourceRef points a finding at the code that implements the affected route (design §15.3
// "Source reference", Phase 7). It is only set for white-box scans.
type SourceRef struct {
	Repository string `json:"repository"`
	File       string `json:"file"`
	Line       int    `json:"line"`
	Commit     string `json:"commit"`
	Handler    string `json:"handler,omitempty"`
	Pattern    string `json:"pattern,omitempty"`
}

// FindingRow is one confirmed finding with the endpoint it affects.
type FindingRow struct {
	ID              string
	ScanID          string
	RootCauseKey    string
	Title           string
	Severity        enums.Severity
	Confidence      enums.FindingConfidence
	Status          enums.FindingStatus
	Summary         string
	Impact          string
	Remediation     string
	VulnClass       string
	Validator       string
	AuthContext     string
	EndpointID      int64
	Host            string
	Method          string
	Path            string
	Reproduction    Reproduction
	VerifierVerdict enums.VerifierVerdict
	VerifierNote    string
	SourceRefs      []SourceRef
	LinkedFindingID string
	CreatedAt       string
	UpdatedAt       string
}

// EvidenceRow is one evidence artifact of a finding. Path is relative to the scan's artifact
// directory and always below "evidence/" (design §12.7).
type EvidenceRow struct {
	ID        string
	FindingID string
	Kind      string
	Path      string
	SHA256    string
	Redacted  bool
	Summary   string
	CreatedAt string
}

// ValidEvidencePath reports whether p is a clean relative path below evidence/. Paths are built by
// the scanner, never taken from the target, but they are checked again wherever they are used to
// open a file.
func ValidEvidencePath(p string) bool {
	if p == "" || strings.Contains(p, `\`) || strings.HasPrefix(p, "/") || path.Clean(p) != p {
		return false
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." || seg == "." || seg == "" {
			return false
		}
	}
	return strings.HasPrefix(p, "evidence/")
}

func nullable(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// InsertFinding stores a confirmed finding with its evidence in one transaction. A finding
// without evidence is refused (AGENTS.md invariant 9, design §15.1).
func InsertFinding(ctx context.Context, conn *sql.DB, f FindingRow, evidence []EvidenceRow, now time.Time) error {
	if len(evidence) == 0 {
		return errors.New("a finding needs at least one evidence artifact")
	}
	if f.ID == "" || f.ScanID == "" || f.Title == "" || f.RootCauseKey == "" {
		return errors.New("finding id, scan, title and root cause key are required")
	}
	for _, e := range evidence {
		if !ValidEvidencePath(e.Path) || e.SHA256 == "" || e.Kind == "" || e.ID == "" {
			return fmt.Errorf("invalid evidence record %q", e.ID)
		}
	}
	repro, err := json.Marshal(f.Reproduction)
	if err != nil {
		return err
	}
	refs := []byte("[]")
	if len(f.SourceRefs) > 0 {
		if refs, err = json.Marshal(f.SourceRefs); err != nil {
			return err
		}
	}
	var endpoint any
	if f.EndpointID != 0 {
		endpoint = f.EndpointID
	}
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	stamp := ts(now)
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO findings (id, scan_id, root_cause_key, title, severity, confidence, status, summary, impact, remediation,
		  linked_finding_id, vuln_class, validator, auth_context, endpoint_id, affected_host, affected_method, affected_path,
		  reproduction_json, verifier_verdict, verifier_note, source_refs_json, updated_at, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		f.ID, f.ScanID, f.RootCauseKey, f.Title, string(f.Severity), string(f.Confidence), string(f.Status), f.Summary, f.Impact,
		f.Remediation, nullable(f.LinkedFindingID), f.VulnClass, f.Validator, f.AuthContext, endpoint, f.Host, f.Method, f.Path,
		string(repro), nullable(string(f.VerifierVerdict)), f.VerifierNote, string(refs), stamp, stamp); err != nil {
		return fmt.Errorf("insert finding: %w", err)
	}
	for _, e := range evidence {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO evidence (id, scan_id, finding_id, kind, artifact_path, sha256, redacted, summary, created_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			e.ID, f.ScanID, f.ID, e.Kind, e.Path, e.SHA256, boolInt(e.Redacted), e.Summary, stamp); err != nil {
			return fmt.Errorf("insert evidence: %w", err)
		}
	}
	return tx.Commit()
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

const findingColumns = `id, scan_id, root_cause_key, title, severity, confidence, status, coalesce(summary,''), coalesce(impact,''),
	coalesce(remediation,''), coalesce(vuln_class,''), coalesce(validator,''), coalesce(auth_context,''), coalesce(endpoint_id,0),
	coalesce(affected_host,''), coalesce(affected_method,''), coalesce(affected_path,''), coalesce(reproduction_json,'{}'),
	coalesce(verifier_verdict,''), coalesce(verifier_note,''), coalesce(source_refs_json,'[]'), coalesce(linked_finding_id,''),
	created_at, coalesce(updated_at, created_at)`

func scanFinding(scan func(...any) error) (FindingRow, error) {
	var f FindingRow
	var sev, conf, status, verdict, repro, refs string
	err := scan(&f.ID, &f.ScanID, &f.RootCauseKey, &f.Title, &sev, &conf, &status, &f.Summary, &f.Impact, &f.Remediation,
		&f.VulnClass, &f.Validator, &f.AuthContext, &f.EndpointID, &f.Host, &f.Method, &f.Path, &repro, &verdict,
		&f.VerifierNote, &refs, &f.LinkedFindingID, &f.CreatedAt, &f.UpdatedAt)
	if err != nil {
		return f, err
	}
	f.Severity, f.Confidence, f.Status = enums.Severity(sev), enums.FindingConfidence(conf), enums.FindingStatus(status)
	f.VerifierVerdict = enums.VerifierVerdict(verdict)
	if err := json.Unmarshal([]byte(repro), &f.Reproduction); err != nil {
		return f, fmt.Errorf("finding %s reproduction: %w", f.ID, err)
	}
	if err := json.Unmarshal([]byte(refs), &f.SourceRefs); err != nil {
		return f, fmt.Errorf("finding %s source refs: %w", f.ID, err)
	}
	return f, nil
}

// severityOrder sorts findings most severe first.
const severityOrder = `CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END`

// ListFindings returns the findings of a scan, most severe first.
func ListFindings(ctx context.Context, conn *sql.DB, scanID string) ([]FindingRow, error) {
	return queryRows(ctx, conn, `SELECT `+findingColumns+` FROM findings WHERE scan_id = ? ORDER BY `+severityOrder+`, title, id`,
		func(r *sql.Rows, f *FindingRow) error {
			v, err := scanFinding(r.Scan)
			*f = v
			return err
		}, scanID)
}

// GetFinding returns one finding of a scan with its evidence. The scan id is part of the lookup,
// so a finding can only be reached through the scan it belongs to.
func GetFinding(ctx context.Context, conn *sql.DB, scanID, id string) (FindingRow, []EvidenceRow, error) {
	f, err := scanFinding(conn.QueryRowContext(ctx, `SELECT `+findingColumns+` FROM findings WHERE scan_id = ? AND id = ?`, scanID, id).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return f, nil, ErrFindingNotFound
	}
	if err != nil {
		return f, nil, err
	}
	ev, err := queryRows(ctx, conn, `
		SELECT id, coalesce(finding_id,''), kind, artifact_path, sha256, redacted, coalesce(summary,''), created_at
		FROM evidence WHERE finding_id = ? ORDER BY created_at, id`,
		func(r *sql.Rows, e *EvidenceRow) error {
			var red int
			err := r.Scan(&e.ID, &e.FindingID, &e.Kind, &e.Path, &e.SHA256, &red, &e.Summary, &e.CreatedAt)
			e.Redacted = red == 1
			return err
		}, id)
	return f, ev, err
}

// SetFindingStatus changes the review status of a finding (open / triaged / fixed / dismissed).
func SetFindingStatus(ctx context.Context, conn *sql.DB, scanID, id string, status enums.FindingStatus, now time.Time) error {
	if _, err := enums.ParseFindingStatus(string(status)); err != nil {
		return err
	}
	res, err := conn.ExecContext(ctx, `UPDATE findings SET status = ?, updated_at = ? WHERE scan_id = ? AND id = ?`,
		string(status), ts(now), scanID, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrFindingNotFound
	}
	return nil
}

// CountFindings returns the number of findings of a scan.
func CountFindings(ctx context.Context, conn *sql.DB, scanID string) (int, error) {
	var n int
	err := conn.QueryRowContext(ctx, `SELECT count(*) FROM findings WHERE scan_id = ?`, scanID).Scan(&n)
	return n, err
}
