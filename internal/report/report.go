// Package report generates the artifacts of a scan (design §12.7, §15.4): the machine-readable
// files and the human-readable HTML and Markdown reports.
//
// Reports are built from fixed templates. The HTML report is rendered with html/template, so text
// that came from the target (titles, paths, URLs) is always escaped; the Markdown report escapes
// the same text with a dedicated function. Reports load no external resources.
package report

import (
	"bytes"
	"context"
	"database/sql"
	"embed"
	"encoding/json"
	"fmt"
	htmltemplate "html/template"
	"sort"
	"strings"
	texttemplate "text/template"
	"time"

	"github.com/T3pp31/AgentRedTeaming/internal/artifacts"
	"github.com/T3pp31/AgentRedTeaming/internal/db"
	"github.com/T3pp31/AgentRedTeaming/internal/enums"
	"github.com/T3pp31/AgentRedTeaming/internal/snapshot"
)

//go:embed templates/*
var templates embed.FS

// Version identifies the tool in report appendices.
const Version = "0.1.0"

// ClassCoverage is the coverage of one vulnerability class.
type ClassCoverage struct {
	Class  string
	Counts map[enums.CoverageStatus]int
	Total  int
}

// Data is everything a report shows.
type Data struct {
	Scan         db.ScanRow
	Snapshot     snapshot.PolicySnapshot
	SnapshotHash string
	Hosts        []db.HostRow
	Services     []db.ServiceRow
	Endpoints    []db.EndpointRow
	Assets       []db.AssetRow
	Blocked      []db.ObservationRow
	Signals      []db.ObservationRow
	Gaps         []db.ObservationRow
	Coverage     []ClassCoverage
	Cells        []db.CoverageRow
	Answering    int
	GeneratedAt  time.Time
	Statuses     []enums.CoverageStatus
	Version      string
	// ModelProfiles records the configured models (design §12.8 scan.json).
	ModelProfiles map[string]string
	LLMEndpoint   string
}

// Load gathers the report data of a scan from the database.
func Load(ctx context.Context, conn *sql.DB, scanID string, now time.Time) (*Data, error) {
	d := &Data{GeneratedAt: now.UTC(), Statuses: enums.AllCoverageStatuses, Version: Version}
	var err error
	if d.Scan, err = db.GetScan(ctx, conn, scanID); err != nil {
		return nil, err
	}
	raw, hash, err := db.LatestPolicySnapshot(ctx, conn, scanID)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(raw), &d.Snapshot); err != nil {
		return nil, fmt.Errorf("stored policy snapshot: %w", err)
	}
	d.SnapshotHash = hash
	if d.Hosts, err = db.ListHosts(ctx, conn, scanID); err != nil {
		return nil, err
	}
	for _, h := range d.Hosts {
		if h.Kind == "answering" {
			d.Answering++
		}
	}
	if d.Services, err = db.ListServices(ctx, conn, scanID); err != nil {
		return nil, err
	}
	if d.Endpoints, err = db.ListEndpoints(ctx, conn, scanID, db.EndpointFilter{}, 100000); err != nil {
		return nil, err
	}
	if d.Assets, err = db.ListAssets(ctx, conn, scanID); err != nil {
		return nil, err
	}
	obs, err := db.ListObservations(ctx, conn, scanID)
	if err != nil {
		return nil, err
	}
	for _, o := range obs {
		switch o.Type {
		case "blocked":
			d.Blocked = append(d.Blocked, o)
		case "signal":
			d.Signals = append(d.Signals, o)
		default:
			d.Gaps = append(d.Gaps, o)
		}
	}
	if d.Cells, err = db.ListCoverage(ctx, conn, scanID); err != nil {
		return nil, err
	}
	counts, err := db.CoverageSummary(ctx, conn, scanID)
	if err != nil {
		return nil, err
	}
	byClass := map[string]*ClassCoverage{}
	for _, c := range counts {
		cc, ok := byClass[c.VulnClass]
		if !ok {
			cc = &ClassCoverage{Class: c.VulnClass, Counts: map[enums.CoverageStatus]int{}}
			byClass[c.VulnClass] = cc
		}
		cc.Counts[c.Status] += c.Count
		cc.Total += c.Count
	}
	for _, cc := range byClass {
		d.Coverage = append(d.Coverage, *cc)
	}
	sort.Slice(d.Coverage, func(i, j int) bool { return d.Coverage[i].Class < d.Coverage[j].Class })
	return d, nil
}

// mdEscape makes target-derived text safe inside Markdown: it cannot start markup, links, HTML or
// a new line / table cell.
func mdEscape(s string) string {
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == '\t' {
			return ' '
		}
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	var b strings.Builder
	for _, r := range s {
		switch r {
		case '<':
			b.WriteString("&lt;")
		case '>':
			b.WriteString("&gt;")
		case '&':
			b.WriteString("&amp;")
		case '\\', '`', '*', '_', '[', ']', '(', ')', '#', '|', '!', '~':
			b.WriteByte('\\')
			b.WriteRune(r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func stamp(t time.Time) string { return t.UTC().Format(time.RFC3339) }

var (
	htmlTmpl = htmltemplate.Must(htmltemplate.New("report.html.tmpl").Funcs(htmltemplate.FuncMap{"stamp": stamp}).
			ParseFS(templates, "templates/report.html.tmpl"))
	mdTmpl = texttemplate.Must(texttemplate.New("report.md.tmpl").Funcs(texttemplate.FuncMap{"md": mdEscape, "stamp": stamp}).
		ParseFS(templates, "templates/report.md.tmpl"))
)

// HTML renders the HTML report.
func HTML(d *Data) ([]byte, error) {
	var buf bytes.Buffer
	if err := htmlTmpl.Execute(&buf, d); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// Markdown renders the Markdown report.
func Markdown(d *Data) ([]byte, error) {
	var buf bytes.Buffer
	if err := mdTmpl.Execute(&buf, d); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func parseTime(s string) time.Time {
	t, _ := time.Parse(time.RFC3339Nano, s)
	return t.UTC()
}

// Write produces every artifact of the scan in dir (design §12.7): scan.json, endpoints.jsonl,
// coverage_matrix.json, findings.jsonl, the fingerprints and both reports.
func Write(dir *artifacts.Dir, d *Data) error {
	scan := artifacts.Scan{
		SchemaVersion: artifacts.SchemaVersion, ScanID: d.Scan.ID, Target: d.Scan.TargetName, Mode: d.Scan.Mode,
		State: d.Scan.State, StartedAt: parseTime(d.Scan.StartedAt), PolicySnapshotHash: d.SnapshotHash,
		AuthorizationManifestHash: d.Snapshot.ManifestHash, SelfAttested: d.Snapshot.SelfAttested,
		ModelProfiles: d.ModelProfiles, LLMEndpoint: d.LLMEndpoint,
	}
	if scan.ModelProfiles == nil {
		scan.ModelProfiles = map[string]string{}
	}
	if d.Scan.EndedAt != "" {
		end := parseTime(d.Scan.EndedAt)
		scan.EndedAt = &end
	}
	if _, err := artifacts.WriteJSON(dir.ScanJSON(), scan); err != nil {
		return fmt.Errorf("scan.json: %w", err)
	}

	// JSONL files are rebuilt from scratch so that re-running Write cannot duplicate records.
	var endpoints bytes.Buffer
	for _, e := range d.Endpoints {
		rec := artifacts.Endpoint{SchemaVersion: artifacts.SchemaVersion, Host: e.Host, Method: e.Method, Path: e.Path,
			Source: e.Source, FirstSeen: parseTime(e.FirstSeen)}
		if err := rec.Validate(); err != nil {
			return fmt.Errorf("endpoint %s %s: %w", e.Method, e.Path, err)
		}
		line, err := json.Marshal(rec)
		if err != nil {
			return err
		}
		endpoints.Write(line)
		endpoints.WriteByte('\n')
	}
	if err := artifacts.WriteFile(dir.EndpointsJSONL(), endpoints.Bytes()); err != nil {
		return err
	}
	// No findings: enumeration performs no validation, so nothing can be confirmed (design §15.1).
	if err := artifacts.WriteFile(dir.FindingsJSONL(), nil); err != nil {
		return err
	}

	matrix := artifacts.CoverageMatrix{SchemaVersion: artifacts.SchemaVersion, Cells: []artifacts.CoverageCell{}}
	for _, c := range d.Cells {
		matrix.Cells = append(matrix.Cells, artifacts.CoverageCell{Host: c.Host, Method: c.Method, Path: c.Path,
			AuthContext: c.AuthContext, VulnerabilityClass: c.VulnClass, Status: c.Status, Blocker: c.Blocker, TaskIDs: []string{}})
	}
	if _, err := artifacts.WriteJSON(dir.CoverageJSON(), matrix); err != nil {
		return fmt.Errorf("coverage_matrix.json: %w", err)
	}
	for kind, items := range map[string]any{"hosts": d.Hosts, "services": d.Services, "web_assets": d.Assets} {
		fp := artifacts.Fingerprint{SchemaVersion: artifacts.SchemaVersion, ScanID: d.Scan.ID, Kind: kind, Items: items}
		if _, err := artifacts.WriteJSON(dir.FingerprintPath(kind), fp); err != nil {
			return fmt.Errorf("fingerprints/%s.json: %w", kind, err)
		}
	}

	page, err := HTML(d)
	if err != nil {
		return fmt.Errorf("report.html: %w", err)
	}
	if err := artifacts.WriteFile(dir.ReportPath("html"), page); err != nil {
		return err
	}
	md, err := Markdown(d)
	if err != nil {
		return fmt.Errorf("report.md: %w", err)
	}
	return artifacts.WriteFile(dir.ReportPath("md"), md)
}
