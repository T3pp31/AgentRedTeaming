// Package artifacts implements the machine-readable artifact contract (design §12.1, §12.7, §12.8).
package artifacts

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/T3pp31/AgentRedTeaming/internal/enums"
)

// SchemaVersion is written to every machine-readable artifact (design §12.1).
const SchemaVersion = "1.0"

var (
	scanIDRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_\-]{0,63}$`)
	hashRE   = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// Validatable artifacts check their own contract before being written.
type Validatable interface{ Validate() error }

func checkSchema(v string) error {
	if v != SchemaVersion {
		return fmt.Errorf("schema_version must be %q", SchemaVersion)
	}
	return nil
}

func checkUTC(name string, t time.Time) error {
	if t.IsZero() {
		return fmt.Errorf("%s is required", name)
	}
	if t.Location() != time.UTC {
		return fmt.Errorf("%s must be UTC", name)
	}
	return nil
}

// Scan is scan.json: the metadata of one scan, including the hashes that tie it to its
// authorization manifest and policy snapshot and the model profiles used (design §12.8).
type Scan struct {
	SchemaVersion             string            `json:"schema_version"`
	ScanID                    string            `json:"scan_id"`
	Target                    string            `json:"target"`
	Mode                      enums.ScanMode    `json:"mode"`
	State                     enums.ScanState   `json:"state"`
	StartedAt                 time.Time         `json:"started_at"`
	EndedAt                   *time.Time        `json:"ended_at,omitempty"`
	PolicySnapshotHash        string            `json:"policy_snapshot_hash"`
	AuthorizationManifestHash string            `json:"authorization_manifest_hash"`
	SelfAttested              bool              `json:"self_attested"`
	ModelProfiles             map[string]string `json:"model_profiles"`
	LLMEndpoint               string            `json:"llm_endpoint,omitempty"`
}

// Validate enforces the scan.json contract.
func (s Scan) Validate() error {
	return errors.Join(
		checkSchema(s.SchemaVersion),
		boolErr(scanIDRE.MatchString(s.ScanID), "invalid scan_id"),
		boolErr(s.Target != "", "target is required"),
		boolErr(slices.Contains(enums.AllScanModes, s.Mode), "invalid mode"),
		boolErr(slices.Contains(enums.AllScanStates, s.State), "invalid state"),
		checkUTC("started_at", s.StartedAt),
		func() error {
			if s.EndedAt == nil {
				return nil
			}
			return checkUTC("ended_at", *s.EndedAt)
		}(),
		boolErr(hashRE.MatchString(s.PolicySnapshotHash), "invalid policy_snapshot_hash"),
		boolErr(hashRE.MatchString(s.AuthorizationManifestHash), "invalid authorization_manifest_hash"),
	)
}

// Endpoint is one endpoints.jsonl record of the per-scan endpoint map (design §12.8).
type Endpoint struct {
	SchemaVersion string    `json:"schema_version"`
	Host          string    `json:"host"`
	Method        string    `json:"method"`
	Path          string    `json:"path"`
	Source        string    `json:"source"`
	ExpectedAuth  string    `json:"expected_auth,omitempty"`
	FirstSeen     time.Time `json:"first_seen"`
}

// Validate enforces the endpoints.jsonl contract.
func (e Endpoint) Validate() error {
	return errors.Join(
		checkSchema(e.SchemaVersion),
		boolErr(e.Host != "" && e.Method != "" && strings.HasPrefix(e.Path, "/"), "host, method and path are required"),
		boolErr(e.Source != "", "source is required"),
		checkUTC("first_seen", e.FirstSeen),
	)
}

// Affected identifies where a finding applies; SourcePaths is set for white-box scans only.
type Affected struct {
	Host        string   `json:"host"`
	Method      string   `json:"method"`
	Path        string   `json:"path"`
	SourcePaths []string `json:"source_paths,omitempty"`
}

// Reproduction lets a third party replay the finding (design §15.2, G-04).
type Reproduction struct {
	Preconditions []string `json:"preconditions"`
	Steps         []string `json:"steps"`
}

// Remediation is the fix guidance of a finding (design §15.2).
type Remediation struct {
	Recommendation string   `json:"recommendation"`
	References     []string `json:"references"`
}

// Finding is one confirmed finding (design §12.8 findings.jsonl, §15.2). Per G-04 every finding
// carries its root cause, reproduction steps, evidence, impact and remediation.
type Finding struct {
	SchemaVersion string                  `json:"schema_version"`
	FindingID     string                  `json:"finding_id"`
	ScanID        string                  `json:"scan_id"`
	Title         string                  `json:"title"`
	Severity      enums.Severity          `json:"severity"`
	Confidence    enums.FindingConfidence `json:"confidence"`
	Status        enums.FindingStatus     `json:"status"`
	RootCauseKey  string                  `json:"root_cause_key"`
	EvidenceRefs  []string                `json:"evidence_refs"`
	Affected      Affected                `json:"affected"`
	Summary       string                  `json:"summary"`
	Impact        string                  `json:"impact"`
	Reproduction  Reproduction            `json:"reproduction"`
	Remediation   Remediation             `json:"remediation"`
	CreatedAt     time.Time               `json:"created_at"`
}

// Validate rejects findings without evidence (design §15.1: no finding from LLM inference alone).
func (f Finding) Validate() error {
	return errors.Join(
		checkSchema(f.SchemaVersion),
		boolErr(f.FindingID != "" && f.ScanID != "" && f.Title != "" && f.RootCauseKey != "", "ids, title and root_cause_key are required"),
		boolErr(slices.Contains(enums.AllSeverities, f.Severity), "invalid severity"),
		boolErr(slices.Contains(enums.AllFindingConfidences, f.Confidence), "invalid confidence"),
		boolErr(slices.Contains(enums.AllFindingStatuses, f.Status), "invalid status"),
		boolErr(len(f.EvidenceRefs) > 0, "a finding without evidence is not allowed"),
		boolErr(f.Affected.Host != "" && f.Affected.Method != "" && f.Affected.Path != "", "affected host/method/path required"),
		boolErr(f.Summary != "" && f.Impact != "", "summary and impact are required"),
		boolErr(len(f.Reproduction.Steps) > 0, "reproduction steps are required"),
		boolErr(f.Remediation.Recommendation != "", "remediation recommendation is required"),
		checkUTC("created_at", f.CreatedAt),
	)
}

// Retest is the result of replaying one finding after a fix (design §9.1 phase 6, §12.6).
type Retest struct {
	SchemaVersion string             `json:"schema_version"`
	FindingID     string             `json:"finding_id"`
	ScanID        string             `json:"scan_id"`
	Result        enums.RetestResult `json:"result"`
	EvidenceRefs  []string           `json:"evidence_refs"`
	Note          string             `json:"note,omitempty"`
	TestedAt      time.Time          `json:"tested_at"`
}

// Validate enforces the contract. A "fixed" or "still_open"/"regressed" verdict must be backed by
// evidence of the replay; "blocked" and "needs_manual_review" must explain why in Note.
func (r Retest) Validate() error {
	decided := r.Result == enums.RetestFixed || r.Result == enums.RetestStillOpen || r.Result == enums.RetestRegressed
	return errors.Join(
		checkSchema(r.SchemaVersion),
		boolErr(r.FindingID != "" && r.ScanID != "", "finding_id and scan_id are required"),
		boolErr(slices.Contains(enums.AllRetestResults, r.Result), "invalid retest result"),
		boolErr(!decided || len(r.EvidenceRefs) > 0, "a decided retest result needs evidence"),
		boolErr(decided || r.Note != "", "blocked / needs_manual_review results need a note"),
		checkUTC("tested_at", r.TestedAt),
	)
}

// CoverageCell is the test status of one endpoint x auth context x vulnerability class (§11.1).
type CoverageCell struct {
	Host               string               `json:"host"`
	Method             string               `json:"method"`
	Path               string               `json:"path"`
	AuthContext        string               `json:"auth_context"`
	VulnerabilityClass string               `json:"vulnerability_class"`
	Status             enums.CoverageStatus `json:"status"`
	Blocker            string               `json:"blocker,omitempty"`
	TaskIDs            []string             `json:"task_ids"`
}

// CoverageMatrix is coverage_matrix.json (design §12.8).
type CoverageMatrix struct {
	SchemaVersion string         `json:"schema_version"`
	Cells         []CoverageCell `json:"cells"`
}

// Validate enforces the coverage contract; a blocked cell must say what blocked it, so that zero
// findings is never mistaken for full coverage (design §4.4).
func (c CoverageMatrix) Validate() error {
	errs := []error{checkSchema(c.SchemaVersion)}
	for i, cell := range c.Cells {
		if !slices.Contains(enums.AllCoverageStatuses, cell.Status) {
			errs = append(errs, fmt.Errorf("cells[%d]: invalid status", i))
		}
		if cell.Status == enums.CoverageBlocked && cell.Blocker == "" {
			errs = append(errs, fmt.Errorf("cells[%d]: blocked cells need a blocker", i))
		}
	}
	return errors.Join(errs...)
}

func boolErr(ok bool, msg string) error {
	if ok {
		return nil
	}
	return errors.New(msg)
}

// ---------------------------------------------------------------- files

// SHA256 returns "sha256:<hex>" of data.
func SHA256(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// SHA256File hashes a file.
func SHA256File(path string) (string, error) {
	f, err := os.Open(path) //nolint:gosec // path inside the artifact directory
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

// Dir is a per-scan artifact directory with restrictive permissions (design §12.7, §17.1).
type Dir struct{ Root string }

// NewDir validates scanID and returns the directory below root.
func NewDir(root, scanID string) (*Dir, error) {
	if !scanIDRE.MatchString(scanID) {
		return nil, errors.New("invalid scan_id for an artifact path")
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	d := filepath.Join(abs, scanID)
	if filepath.Dir(d) != abs {
		return nil, errors.New("scan artifact directory escapes the artifact root")
	}
	return &Dir{Root: d}, nil
}

// Create makes the layout with 0700 directories.
func (d *Dir) Create() error {
	for _, sub := range []string{"", "audit", "evidence/http", "evidence/browser", "evidence/source", "fingerprints"} {
		p := filepath.Join(d.Root, sub)
		if err := os.MkdirAll(p, 0o700); err != nil {
			return err
		}
		if err := os.Chmod(p, 0o700); err != nil {
			return err
		}
	}
	return nil
}

// ScanJSON returns the path of scan.json. The paths follow the layout in design §12.7.
func (d *Dir) ScanJSON() string { return filepath.Join(d.Root, "scan.json") }

// EndpointsJSONL returns the path of endpoints.jsonl.
func (d *Dir) EndpointsJSONL() string { return filepath.Join(d.Root, "endpoints.jsonl") }

// FindingsJSONL returns the path of findings.jsonl.
func (d *Dir) FindingsJSONL() string { return filepath.Join(d.Root, "findings.jsonl") }

// CoverageJSON returns the path of coverage_matrix.json.
func (d *Dir) CoverageJSON() string { return filepath.Join(d.Root, "coverage_matrix.json") }

// AuditJSONL returns the path of audit/events.jsonl.
func (d *Dir) AuditJSONL() string { return filepath.Join(d.Root, "audit", "events.jsonl") }

// WriteJSON validates v and writes it atomically with mode 0600. It returns the content hash.
func WriteJSON(path string, v Validatable) (string, error) {
	if err := v.Validate(); err != nil {
		return "", err
	}
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return "", err
	}
	data = append(data, '\n')
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, path); err != nil {
		return "", err
	}
	return SHA256(data), nil
}

// AppendJSONL validates v and appends it as one UTF-8 line.
func AppendJSONL(path string, v Validatable) error {
	if err := v.Validate(); err != nil {
		return err
	}
	line, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if bytes.ContainsRune(line, '\n') {
		return errors.New("JSONL record must be a single line")
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600) //nolint:gosec // artifact path
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(append(line, '\n'))
	return err
}

// ReadJSONL decodes every non-empty line into a new T, rejecting unknown fields.
func ReadJSONL[T Validatable](path string) ([]T, error) {
	f, err := os.Open(path) //nolint:gosec // artifact path
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []T
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var v T
		dec := json.NewDecoder(bytes.NewReader(line))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&v); err != nil {
			return nil, err
		}
		if err := v.Validate(); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, sc.Err()
}

// Fingerprint is the envelope of the files under fingerprints/ (design §12.7, §16.1): the baseline
// that a later diff scan compares against.
type Fingerprint struct {
	SchemaVersion string `json:"schema_version"`
	ScanID        string `json:"scan_id"`
	Kind          string `json:"kind"` // hosts, services or web_assets
	Items         any    `json:"items"`
}

// Validate enforces the fingerprint contract.
func (f Fingerprint) Validate() error {
	return errors.Join(
		checkSchema(f.SchemaVersion),
		boolErr(scanIDRE.MatchString(f.ScanID), "invalid scan_id"),
		boolErr(f.Kind == "hosts" || f.Kind == "services" || f.Kind == "web_assets", "invalid fingerprint kind"),
		boolErr(f.Items != nil, "items is required"),
	)
}

// FingerprintPath returns the path of fingerprints/<kind>.json.
func (d *Dir) FingerprintPath(kind string) string {
	return filepath.Join(d.Root, "fingerprints", kind+".json")
}

// ReportPath returns the path of report.html or report.md.
func (d *Dir) ReportPath(format string) string { return filepath.Join(d.Root, "report."+format) }

// WriteFile writes data atomically with mode 0600.
func WriteFile(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
