package web

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/T3pp31/AgentRedTeaming/internal/artifacts"
	"github.com/T3pp31/AgentRedTeaming/internal/db"
	"github.com/T3pp31/AgentRedTeaming/internal/enums"
)

// coveragePriority orders coverage statuses by how much attention they need; it decides the color
// of a tree node and of a coverage matrix cell (design §7.1 "status別色分け").
var coveragePriority = map[enums.CoverageStatus]int{
	enums.CoverageFinding: 0, enums.CoverageBlocked: 1, enums.CoverageOpen: 2, enums.CoverageTested: 3, enums.CoverageNotApplicable: 4,
}

func worse(a, b enums.CoverageStatus) enums.CoverageStatus {
	pa, oka := coveragePriority[a]
	pb, okb := coveragePriority[b]
	switch {
	case !oka:
		return b
	case !okb:
		return a
	case pb < pa:
		return b
	}
	return a
}

// httpClass turns a status code into a CSS class suffix ("2xx" ... "5xx"); 0 means not fetched.
func httpClass(status int) string {
	if status < 100 || status > 599 {
		return "none"
	}
	return string(rune('0'+status/100)) + "xx"
}

// treeEndpoint is one method of an endpoint at a tree node.
type treeEndpoint struct {
	Method    string
	Source    string
	Status    int
	HTTPClass string
	Coverage  enums.CoverageStatus
	Contexts  []contextStatus
}

type contextStatus struct {
	Context   string
	Status    int
	HTTPClass string
}

// treeNode is one path segment of the endpoint tree (design §7.1 "table / tree").
type treeNode struct {
	Segment   string
	Path      string
	Endpoints []treeEndpoint
	Children  []*treeNode
	// Coverage is the most important coverage status in this subtree.
	Coverage enums.CoverageStatus
	Count    int
	index    map[string]*treeNode
}

type hostTree struct {
	Host string
	Root *treeNode
}

func (n *treeNode) child(seg, path string) *treeNode {
	if n.index == nil {
		n.index = map[string]*treeNode{}
	}
	c, ok := n.index[seg]
	if !ok {
		c = &treeNode{Segment: seg, Path: path}
		n.index[seg] = c
		n.Children = append(n.Children, c)
	}
	return c
}

func (n *treeNode) finish() {
	sort.Slice(n.Children, func(i, j int) bool { return n.Children[i].Segment < n.Children[j].Segment })
	sort.Slice(n.Endpoints, func(i, j int) bool { return n.Endpoints[i].Method < n.Endpoints[j].Method })
	n.Count = len(n.Endpoints)
	for _, e := range n.Endpoints {
		n.Coverage = worse(n.Coverage, e.Coverage)
	}
	for _, c := range n.Children {
		c.finish()
		n.Count += c.Count
		n.Coverage = worse(n.Coverage, c.Coverage)
	}
}

// buildTrees groups endpoints by host and path segment. responses holds the per-context statuses.
func buildTrees(eps []db.EndpointRow, responses map[int64]map[string]int) []hostTree {
	byHost := map[string]*treeNode{}
	var hosts []string
	for _, e := range eps {
		root, ok := byHost[e.Host]
		if !ok {
			root = &treeNode{Segment: "/", Path: "/"}
			byHost[e.Host] = root
			hosts = append(hosts, e.Host)
		}
		node := root
		segs := strings.Split(strings.Trim(e.Path, "/"), "/")
		prefix := ""
		for _, s := range segs {
			if s == "" {
				continue
			}
			prefix += "/" + s
			node = node.child(s, prefix)
		}
		te := treeEndpoint{Method: e.Method, Source: e.Source, Status: e.Status, HTTPClass: httpClass(e.Status), Coverage: e.Coverage}
		var ctxs []string
		for c := range responses[e.ID] {
			ctxs = append(ctxs, c)
		}
		sort.Strings(ctxs)
		for _, c := range ctxs {
			st := responses[e.ID][c]
			te.Contexts = append(te.Contexts, contextStatus{Context: c, Status: st, HTTPClass: httpClass(st)})
		}
		node.Endpoints = append(node.Endpoints, te)
	}
	sort.Strings(hosts)
	out := make([]hostTree, 0, len(hosts))
	for _, h := range hosts {
		byHost[h].finish()
		out = append(out, hostTree{Host: h, Root: byHost[h]})
	}
	return out
}

// matrixCell is one vulnerability class × auth context cell of the coverage matrix.
type matrixCell struct {
	Counts   map[enums.CoverageStatus]int
	Total    int
	Dominant enums.CoverageStatus
}

type matrixRow struct {
	Class string
	Cells []matrixCell
}

type coverageMatrix struct {
	Contexts []string
	Rows     []matrixRow
}

// buildMatrix arranges the coverage counts as vulnerability class × auth context (design §13.1).
// The unauthenticated context comes first; test accounts follow in name order.
func buildMatrix(counts []db.ContextCount) coverageMatrix {
	ctxSet, classSet := map[string]bool{}, map[string]bool{}
	cells := map[[2]string]*matrixCell{}
	for _, c := range counts {
		ctxSet[c.AuthContext], classSet[c.VulnClass] = true, true
		k := [2]string{c.VulnClass, c.AuthContext}
		cell, ok := cells[k]
		if !ok {
			cell = &matrixCell{Counts: map[enums.CoverageStatus]int{}}
			cells[k] = cell
		}
		cell.Counts[c.Status] += c.Count
		cell.Total += c.Count
		cell.Dominant = worse(cell.Dominant, c.Status)
	}
	var m coverageMatrix
	for c := range ctxSet {
		m.Contexts = append(m.Contexts, c)
	}
	sort.Slice(m.Contexts, func(i, j int) bool {
		a, b := m.Contexts[i], m.Contexts[j]
		if (a == db.UnauthenticatedContext) != (b == db.UnauthenticatedContext) {
			return a == db.UnauthenticatedContext
		}
		return a < b
	})
	var classes []string
	for c := range classSet {
		classes = append(classes, c)
	}
	sort.Strings(classes)
	for _, class := range classes {
		row := matrixRow{Class: class}
		for _, ctx := range m.Contexts {
			if cell, ok := cells[[2]string{class, ctx}]; ok {
				row.Cells = append(row.Cells, *cell)
			} else {
				row.Cells = append(row.Cells, matrixCell{Counts: map[enums.CoverageStatus]int{}})
			}
		}
		m.Rows = append(m.Rows, row)
	}
	return m
}

// endpointFilter reads the endpoint filter and sort order from the query string. Unknown sort keys
// and coverage values are ignored rather than passed on.
func endpointFilter(r *http.Request) db.EndpointFilter {
	q := r.URL.Query()
	f := db.EndpointFilter{Host: q.Get("host"), Source: q.Get("source"), Method: q.Get("method"), PathContains: q.Get("path")}
	if _, ok := db.EndpointSorts[q.Get("sort")]; ok {
		f.Sort = q.Get("sort")
	}
	if c, err := enums.ParseCoverageStatus(q.Get("coverage")); err == nil {
		f.Coverage = c
	}
	return f
}

type endpointsView struct {
	Scan      db.ScanRow
	Trees     []hostTree
	Filter    db.EndpointFilter
	Statuses  []enums.CoverageStatus
	Truncated bool
	Total     int
}

func (s *Server) handleScanEndpoints(w http.ResponseWriter, r *http.Request) {
	row, ok := s.loadScan(w, r)
	if !ok {
		return
	}
	v := &endpointsView{Scan: row, Filter: endpointFilter(r), Statuses: enums.AllCoverageStatuses}
	eps, err := db.ListEndpoints(r.Context(), s.db, row.ID, v.Filter, endpointPageLimit+1)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	if len(eps) > endpointPageLimit {
		eps, v.Truncated = eps[:endpointPageLimit], true
	}
	responses, err := db.EndpointResponses(r.Context(), s.db, row.ID)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	v.Total = len(eps)
	v.Trees = buildTrees(eps, responses)
	s.render(w, r, http.StatusOK, "endpoints.html", "endpoint map "+row.ID, v)
}

var (
	findingIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_\-]{0,63}$`)
	unsafeFileChars  = regexp.MustCompile(`[^A-Za-z0-9._-]`)
)

type findingView struct {
	Scan     db.ScanRow
	Finding  db.FindingRow
	Evidence []db.EvidenceRow
}

// loadFinding loads the finding named in the path, scoped to the scan in the path.
func (s *Server) loadFinding(w http.ResponseWriter, r *http.Request) (db.ScanRow, db.FindingRow, []db.EvidenceRow, bool) {
	row, ok := s.loadScan(w, r)
	if !ok {
		return row, db.FindingRow{}, nil, false
	}
	id := r.PathValue("fid")
	if !findingIDPattern.MatchString(id) {
		s.fail(w, r, http.StatusNotFound, "finding が見つかりません。")
		return row, db.FindingRow{}, nil, false
	}
	f, ev, err := db.GetFinding(r.Context(), s.db, row.ID, id)
	if errors.Is(err, db.ErrFindingNotFound) {
		s.fail(w, r, http.StatusNotFound, "finding が見つかりません。")
		return row, f, nil, false
	}
	if err != nil {
		s.internalError(w, r, err)
		return row, f, nil, false
	}
	return row, f, ev, true
}

func (s *Server) handleFinding(w http.ResponseWriter, r *http.Request) {
	row, f, ev, ok := s.loadFinding(w, r)
	if !ok {
		return
	}
	s.render(w, r, http.StatusOK, "finding.html", f.Title, &findingView{Scan: row, Finding: f, Evidence: ev})
}

// handleEvidenceDownload serves one evidence file as an attachment. Evidence holds (redacted)
// target responses, so it is never rendered in the UI origin (design §14.6).
func (s *Server) handleEvidenceDownload(w http.ResponseWriter, r *http.Request) {
	row, f, ev, ok := s.loadFinding(w, r)
	if !ok {
		return
	}
	var item *db.EvidenceRow
	for i := range ev {
		if ev[i].ID == r.PathValue("eid") {
			item = &ev[i]
		}
	}
	dir, err := artifacts.NewDir(s.cfg.Scan.ArtifactDir, row.ID)
	if item == nil || err != nil || !db.ValidEvidencePath(item.Path) {
		s.fail(w, r, http.StatusNotFound, "証拠ファイルが見つかりません。")
		return
	}
	data, err := os.ReadFile(filepath.Join(dir.Root, filepath.FromSlash(item.Path))) //nolint:gosec // validated relative path below the scan directory
	if err != nil {
		s.fail(w, r, http.StatusNotFound, "証拠ファイルが見つかりません。")
		return
	}
	s.record(r.Context(), "report.exported", map[string]any{"scan_id": row.ID, "file": "evidence", "finding_id": f.ID, "evidence_id": item.ID, "via": "ui"})
	w.Header().Set("Content-Type", "application/octet-stream")
	name := unsafeFileChars.ReplaceAllString(item.ID+"-"+filepath.Base(item.Path), "_")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
	_, _ = w.Write(data)
}
