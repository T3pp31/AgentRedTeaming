package web

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"regexp"

	"github.com/T3pp31/AgentRedTeaming/internal/artifacts"
	"github.com/T3pp31/AgentRedTeaming/internal/db"
	"github.com/T3pp31/AgentRedTeaming/internal/enums"
	"github.com/T3pp31/AgentRedTeaming/internal/orchestrator"
	"github.com/T3pp31/AgentRedTeaming/internal/report"
)

// ScanController is the part of the Scan Orchestrator the UI uses. The UI never changes scan state
// itself; it only asks the orchestrator (design §9.2).
type ScanController interface {
	Start(ctx context.Context, targetName string, mode enums.ScanMode) (string, error)
	Pause(ctx context.Context, scanID string) error
	Resume(ctx context.Context, scanID string) error
	Stop(ctx context.Context, scanID string) error
	EgressReady() (bool, string)
}

const endpointPageLimit = 2000

var scanIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_\-]{0,63}$`)

// downloadable lists the artifact files that can be downloaded, by name. Nothing else is served, so
// the name in the URL can never select another path.
var downloadable = map[string]string{
	"report.html":          "report.html",
	"report.md":            "report.md",
	"scan.json":            "scan.json",
	"endpoints.jsonl":      "endpoints.jsonl",
	"coverage_matrix.json": "coverage_matrix.json",
	"findings.jsonl":       "findings.jsonl",
	"audit-events.jsonl":   filepath.Join("audit", "events.jsonl"),
}

// scanActions describes the state-changing scan operations and their confirmation text.
var scanActions = map[string]struct{ Title, Text, Button string }{
	"pause":  {"scan を一時停止", "新しいリクエストの送信を止め、対象への通信経路を閉じます。収集済みの結果は保持され、あとで再開できます。", "一時停止する"},
	"resume": {"scan を再開", "認可を再確認したうえで、残りの対象の調査を続けます。", "再開する"},
	"stop":   {"scan を終了", "scan を終了します。収集済みの結果とレポートは残りますが、この scan は再開できません。", "終了する"},
}

type scanView struct {
	Scan      db.ScanRow
	Active    bool
	Tasks     map[enums.TaskStatus]int
	Hosts     []db.HostRow
	Services  []db.ServiceRow
	Endpoints []db.EndpointRow
	Filter    db.EndpointFilter
	Truncated bool
	Coverage  []report.ClassCoverage
	Statuses  []enums.CoverageStatus
	Blocked   []db.ObservationRow
	Signals   []db.ObservationRow
	Gaps      []db.ObservationRow
	HasReport bool
	Downloads []string
	Answering int
	TotalEPs  int
}

type attackMapView struct {
	Scan  db.ScanRow
	Graph attackMapGraph
}

func (s *Server) handleScans(w http.ResponseWriter, r *http.Request) {
	scans, err := db.ListScans(r.Context(), s.db, "", 100)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	s.render(w, r, http.StatusOK, "scans.html", "Scans", map[string]any{"Scans": scans})
}

func (s *Server) handleScanStart(w http.ResponseWriter, r *http.Request) {
	t, _, ok := s.loadTarget(w, r)
	if !ok {
		return
	}
	mode, err := enums.ParseScanMode(r.PostForm.Get("mode"))
	if err != nil {
		s.fail(w, r, http.StatusBadRequest, "scan mode が不正です。")
		return
	}
	if s.scans == nil {
		s.fail(w, r, http.StatusServiceUnavailable, "この構成では scan を開始できません。")
		return
	}
	id, err := s.scans.Start(r.Context(), t.Target.Name, mode)
	payload := map[string]any{"operation": "scan.start", "target": t.Target.Name, "mode": mode}
	if err != nil {
		payload["error"] = err.Error()
		s.record(r.Context(), "ui.operation", payload)
		var ae *orchestrator.AuthorizationError
		if errors.As(err, &ae) {
			s.render(w, r, http.StatusForbidden, "error.html", "scan を開始できません", map[string]any{
				"Status": http.StatusForbidden, "Message": "認可の検証に失敗したため、scan を開始しませんでした。対象へは何も送信していません。",
				"Details": ae.Result.Errors, "Back": "/targets/" + t.Target.Name})
			return
		}
		// Not an internal fault: the orchestrator explains why it refused (mode, egress, ...).
		s.render(w, r, http.StatusConflict, "error.html", "scan を開始できません", map[string]any{
			"Status": http.StatusConflict, "Message": "scan を開始できませんでした。", "Details": []string{err.Error()},
			"Back": "/targets/" + t.Target.Name})
		return
	}
	payload["scan_id"] = id
	s.record(r.Context(), "ui.operation", payload)
	http.Redirect(w, r, "/scans/"+id, http.StatusSeeOther)
}

// loadScan loads the scan named in the path, or writes the error response.
func (s *Server) loadScan(w http.ResponseWriter, r *http.Request) (db.ScanRow, bool) {
	id := r.PathValue("id")
	if !scanIDPattern.MatchString(id) {
		s.fail(w, r, http.StatusNotFound, "scan が見つかりません。")
		return db.ScanRow{}, false
	}
	row, err := db.GetScan(r.Context(), s.db, id)
	if errors.Is(err, db.ErrScanNotFound) {
		s.fail(w, r, http.StatusNotFound, "scan が見つかりません。")
		return row, false
	}
	if err != nil {
		s.internalError(w, r, err)
		return row, false
	}
	return row, true
}

func (s *Server) handleScan(w http.ResponseWriter, r *http.Request) {
	row, ok := s.loadScan(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	q := r.URL.Query()
	v := &scanView{Scan: row, Active: !row.Terminal(), Statuses: enums.AllCoverageStatuses,
		Filter: db.EndpointFilter{Host: q.Get("host"), Source: q.Get("source"), Method: q.Get("method"), PathContains: q.Get("path")}}
	data, err := report.Load(ctx, s.db, row.ID, s.now())
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	v.Hosts, v.Services, v.Coverage, v.Blocked, v.Signals, v.Gaps = data.Hosts, data.Services, data.Coverage, data.Blocked, data.Signals, data.Gaps
	v.Answering, v.TotalEPs = data.Answering, len(data.Endpoints)
	if v.Endpoints, err = db.ListEndpoints(ctx, s.db, row.ID, v.Filter, endpointPageLimit+1); err != nil {
		s.internalError(w, r, err)
		return
	}
	if len(v.Endpoints) > endpointPageLimit {
		v.Endpoints, v.Truncated = v.Endpoints[:endpointPageLimit], true
	}
	if v.Tasks, err = db.TaskCounts(ctx, s.db, row.ID); err != nil {
		s.internalError(w, r, err)
		return
	}
	if dir, err := artifacts.NewDir(s.cfg.Scan.ArtifactDir, row.ID); err == nil {
		for _, name := range []string{"report.html", "report.md", "scan.json", "endpoints.jsonl", "coverage_matrix.json", "findings.jsonl", "audit-events.jsonl"} {
			if _, err := os.Stat(filepath.Join(dir.Root, downloadable[name])); err == nil {
				v.Downloads = append(v.Downloads, name)
				v.HasReport = v.HasReport || name == "report.html"
			}
		}
	}
	vw := s.viewFor(r, "scan "+row.ID, v)
	if v.Active && row.State != enums.StatePaused {
		vw.Refresh = 3
	}
	s.renderView(w, http.StatusOK, "scan.html", vw)
}

// handleScanMap renders the ER-style attack surface map. The graph is SVG text and attributes
// generated on the server, so no inline script or target-derived markup is needed (§14.6).
func (s *Server) handleScanMap(w http.ResponseWriter, r *http.Request) {
	row, ok := s.loadScan(w, r)
	if !ok {
		return
	}
	data, err := report.Load(r.Context(), s.db, row.ID, s.now())
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	graph := buildAttackMap(data.Hosts, data.Services, data.Endpoints, s.cfg.UI.AttackMapMaxEndpoints)
	s.render(w, r, http.StatusOK, "attack_map.html", "attack surface map", attackMapView{Scan: row, Graph: graph})
}

func (s *Server) handleScanConfirm(w http.ResponseWriter, r *http.Request) {
	row, ok := s.loadScan(w, r)
	if !ok {
		return
	}
	action := r.PathValue("action")
	a, known := scanActions[action]
	if !known {
		s.fail(w, r, http.StatusNotFound, "不明な操作です。")
		return
	}
	s.render(w, r, http.StatusOK, "scan_confirm.html", a.Title, map[string]any{"Scan": row, "Action": action, "Info": a})
}

func (s *Server) handleScanAction(w http.ResponseWriter, r *http.Request) {
	row, ok := s.loadScan(w, r)
	if !ok {
		return
	}
	action := r.PathValue("action")
	if _, known := scanActions[action]; !known {
		s.fail(w, r, http.StatusNotFound, "不明な操作です。")
		return
	}
	// The confirmation page posts confirm=yes; a request without it did not come from that page.
	if r.PostForm.Get("confirm") != "yes" {
		http.Redirect(w, r, "/scans/"+row.ID+"/confirm/"+action, http.StatusSeeOther)
		return
	}
	if s.scans == nil {
		s.fail(w, r, http.StatusServiceUnavailable, "この構成では scan を操作できません。")
		return
	}
	var err error
	switch action {
	case "pause":
		err = s.scans.Pause(r.Context(), row.ID)
	case "resume":
		err = s.scans.Resume(r.Context(), row.ID)
	case "stop":
		err = s.scans.Stop(r.Context(), row.ID)
	}
	payload := map[string]any{"operation": "scan." + action, "scan_id": row.ID, "target": row.TargetName}
	if err != nil {
		payload["error"] = err.Error()
		s.record(r.Context(), "ui.operation", payload)
		s.render(w, r, http.StatusConflict, "error.html", "操作できません", map[string]any{
			"Status": http.StatusConflict, "Message": "この操作は実行できませんでした。", "Details": []string{err.Error()}, "Back": "/scans/" + row.ID})
		return
	}
	s.record(r.Context(), "ui.operation", payload)
	http.Redirect(w, r, "/scans/"+row.ID+"?msg=scan_"+action, http.StatusSeeOther)
}

// handleScanDownload serves an artifact as a download. Artifacts contain target-derived content,
// so they are never rendered in the UI's origin: always an attachment, never sniffed (§14.6).
func (s *Server) handleScanDownload(w http.ResponseWriter, r *http.Request) {
	row, ok := s.loadScan(w, r)
	if !ok {
		return
	}
	name := r.PathValue("file")
	rel, known := downloadable[name]
	dir, err := artifacts.NewDir(s.cfg.Scan.ArtifactDir, row.ID)
	if !known || err != nil {
		s.fail(w, r, http.StatusNotFound, "ファイルが見つかりません。")
		return
	}
	data, err := os.ReadFile(filepath.Join(dir.Root, rel)) //nolint:gosec // fixed file name below a validated scan directory
	if err != nil {
		s.fail(w, r, http.StatusNotFound, "ファイルはまだ作成されていません。")
		return
	}
	s.record(r.Context(), "report.exported", map[string]any{"scan_id": row.ID, "file": name, "via": "ui"})
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+row.ID+"-"+name+`"`)
	w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
	_, _ = w.Write(data)
}
