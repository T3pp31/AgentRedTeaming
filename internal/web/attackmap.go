package web

import (
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/T3pp31/AgentRedTeaming/internal/db"
	"github.com/T3pp31/AgentRedTeaming/internal/netutil"
)

const (
	attackMapWidth      = 1060
	attackMapHostX      = 20
	attackMapServiceX   = 290
	attackMapEndpointX  = 650
	attackMapHostW      = 210
	attackMapServiceW   = 280
	attackMapEndpointW  = 390
	attackMapTop        = 24
	attackMapNodeGap    = 12
	attackMapServiceGap = 18
	attackMapGroupGap   = 34

	attackMapTextX           = 12
	attackMapTitleY          = 20
	attackMapDividerY        = 28
	attackMapRowStartY       = 47
	attackMapRowStepY        = 17
	attackMapTooltipMaxRunes = 500
)

// attackMapRow is one attribute line in an ER-style node. Y is precomputed because CSP forbids
// inline styles; the SVG uses attributes rather than CSS positioning.
type attackMapRow struct {
	Y    int
	Text string
}

type attackMapNode struct {
	Kind     string
	Title    string
	FullText string
	X, Y     int
	W, H     int
	TextX    int
	TitleY   int
	DividerY int
	Rows     []attackMapRow
}

type attackMapEdge struct {
	D string
}

type attackMapGraph struct {
	Width, Height int
	Nodes         []attackMapNode
	Edges         []attackMapEdge
	HostCount     int
	ServiceCount  int
	EndpointTotal int
	EndpointShown int
	Truncated     bool
}

type attackMapServiceGroup struct {
	service       db.ServiceRow
	hasService    bool
	synthetic     string
	port          string
	endpoints     []db.EndpointRow
	endpointTotal int
}

type attackMapHostGroup struct {
	name          string
	kind          string
	known         bool
	endpointTotal int
	services      map[string]*attackMapServiceGroup
}

func attackMapNodeHeight(rows int) int { return attackMapDividerY + 15 + rows*attackMapRowStepY }

func cleanMapText(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, strings.TrimSpace(s))
}

func clipMapText(s string, maxRunes int) string {
	s = cleanMapText(s)
	if utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	r := []rune(s)
	return string(r[:maxRunes-1]) + "…"
}

func newAttackMapNode(kind, title string, x, y, w int, rows []string, titleChars, rowChars int) attackMapNode {
	n := attackMapNode{Kind: kind, Title: clipMapText(title, titleChars), X: x, Y: y, W: w,
		H: attackMapNodeHeight(len(rows)), TextX: attackMapTextX, TitleY: attackMapTitleY, DividerY: attackMapDividerY}
	full := []string{cleanMapText(title)}
	for i, row := range rows {
		n.Rows = append(n.Rows, attackMapRow{Y: attackMapRowStartY + i*attackMapRowStepY, Text: clipMapText(row, rowChars)})
		full = append(full, cleanMapText(row))
	}
	n.FullText = clipMapText(strings.Join(full, "\n"), attackMapTooltipMaxRunes)
	return n
}

func attackMapEdgePath(x1, y1, x2, y2 int) attackMapEdge {
	dx := max(48, (x2-x1)/2)
	return attackMapEdge{D: fmt.Sprintf("M %d %d C %d %d, %d %d, %d %d", x1, y1, x1+dx, y1, x2-dx, y2, x2, y2)}
}

func cleanMapHost(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	}
	if normalized, err := netutil.NormalizeHost(host); err == nil {
		return normalized
	}
	return host
}

func splitEndpointHost(raw string) (host, port string) {
	raw = strings.ToLower(strings.TrimSpace(raw))
	if raw == "" {
		return "", ""
	}
	if h, p, err := net.SplitHostPort(raw); err == nil {
		return cleanMapHost(h), p
	}
	if strings.HasPrefix(raw, "[") {
		if end := strings.Index(raw, "]"); end > 0 {
			return cleanMapHost(raw[:end+1]), ""
		}
	}
	return cleanMapHost(raw), ""
}

func realServiceKey(port int) string { return "real:" + strconv.Itoa(port) }

func ensureAttackMapHost(groups map[string]*attackMapHostGroup, host, kind string, known bool) *attackMapHostGroup {
	host = cleanMapHost(host)
	if g, ok := groups[host]; ok {
		if known {
			g.known = true
		}
		if g.kind == "" {
			g.kind = kind
		}
		return g
	}
	g := &attackMapHostGroup{name: host, kind: kind, known: known, services: map[string]*attackMapServiceGroup{}}
	groups[host] = g
	return g
}

func chooseAttackMapService(g *attackMapHostGroup, port string) *attackMapServiceGroup {
	if port != "" {
		if n, err := strconv.Atoi(port); err == nil {
			if sg, ok := g.services[realServiceKey(n)]; ok {
				return sg
			}
		}
		key := "noanswer:" + port
		if sg, ok := g.services[key]; ok {
			return sg
		}
		sg := &attackMapServiceGroup{synthetic: "応答なし", port: port}
		g.services[key] = sg
		return sg
	}
	// Endpoint inventory stores host[:port] as it appeared in the URL. An omitted port means the
	// scheme's default, but the scheme is not stored; never guess a service from incomplete data.
	key := "default-port-unknown"
	if sg, ok := g.services[key]; ok {
		return sg
	}
	sg := &attackMapServiceGroup{synthetic: "既定port（scheme不明）"}
	g.services[key] = sg
	return sg
}

func groupAttackMapData(hosts []db.HostRow, services []db.ServiceRow, endpoints []db.EndpointRow) []*attackMapHostGroup {
	groups := map[string]*attackMapHostGroup{}
	for _, h := range hosts {
		ensureAttackMapHost(groups, h.Hostname, h.Kind, true)
	}
	for _, svc := range services {
		g := ensureAttackMapHost(groups, svc.Host, "", false)
		key := realServiceKey(svc.Port)
		if _, exists := g.services[key]; !exists {
			g.services[key] = &attackMapServiceGroup{service: svc, hasService: true}
		}
	}
	for _, ep := range endpoints {
		host, port := splitEndpointHost(ep.Host)
		if host == "" {
			host = "unknown"
		}
		g := ensureAttackMapHost(groups, host, "", false)
		sg := chooseAttackMapService(g, port)
		sg.endpoints = append(sg.endpoints, ep)
		g.endpointTotal++
	}
	out := make([]*attackMapHostGroup, 0, len(groups))
	for _, g := range groups {
		for _, sg := range g.services {
			sg.endpointTotal = len(sg.endpoints)
			sort.SliceStable(sg.endpoints, func(i, j int) bool {
				a, b := sg.endpoints[i], sg.endpoints[j]
				if a.Path != b.Path {
					return a.Path < b.Path
				}
				if a.Method != b.Method {
					return a.Method < b.Method
				}
				return a.Source < b.Source
			})
		}
		out = append(out, g)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].known != out[j].known {
			return out[i].known
		}
		return out[i].name < out[j].name
	})
	return out
}

func sortedAttackMapServices(g *attackMapHostGroup) []*attackMapServiceGroup {
	out := make([]*attackMapServiceGroup, 0, len(g.services))
	for _, sg := range g.services {
		out = append(out, sg)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].hasService != out[j].hasService {
			return out[i].hasService
		}
		if out[i].hasService && out[j].hasService && out[i].service.Port != out[j].service.Port {
			return out[i].service.Port < out[j].service.Port
		}
		if out[i].synthetic != out[j].synthetic {
			return out[i].synthetic < out[j].synthetic
		}
		if len(out[i].endpoints) != len(out[j].endpoints) {
			return len(out[i].endpoints) > len(out[j].endpoints)
		}
		return out[i].port < out[j].port
	})
	return out
}

func attackMapEndpointCountText(shown, total int) string {
	if shown != total {
		return fmt.Sprintf("endpoint: %d/%d", shown, total)
	}
	return fmt.Sprintf("endpoint: %d", total)
}

// truncateAttackMapEndpoints bounds rendered endpoint nodes while keeping full endpoint counts.
// Inventory services stay visible even without endpoints; referenced services and hosts that have
// no rendered endpoint left are pruned so the cap still bounds attacker-influenced graph growth.
func truncateAttackMapEndpoints(groups []*attackMapHostGroup, maxEndpoints int) (out []*attackMapHostGroup, shown int, truncated bool) {
	total := 0
	for _, hg := range groups {
		for _, sg := range hg.services {
			total += len(sg.endpoints)
		}
	}
	if maxEndpoints <= 0 || total <= maxEndpoints {
		return groups, total, false
	}
	remaining := maxEndpoints
	for _, hg := range groups {
		for _, sg := range sortedAttackMapServices(hg) {
			if remaining == 0 {
				sg.endpoints = nil
				continue
			}
			if len(sg.endpoints) > remaining {
				sg.endpoints = sg.endpoints[:remaining]
			}
			shown += len(sg.endpoints)
			remaining -= len(sg.endpoints)
		}
		for key, sg := range hg.services {
			if !sg.hasService && len(sg.endpoints) == 0 {
				delete(hg.services, key)
			}
		}
	}
	kept := make([]*attackMapHostGroup, 0, len(groups))
	for _, hg := range groups {
		if hg.known || len(hg.services) > 0 {
			kept = append(kept, hg)
		}
	}
	return kept, shown, true
}

func attackMapServiceTitle(g *attackMapHostGroup, sg *attackMapServiceGroup) string {
	if sg.hasService {
		return net.JoinHostPort(g.name, strconv.Itoa(sg.service.Port))
	}
	if sg.port != "" {
		return fmt.Sprintf("%s (%s)", net.JoinHostPort(g.name, sg.port), sg.synthetic)
	}
	return fmt.Sprintf("%s (%s)", g.name, sg.synthetic)
}

func attackMapLayout(groups []*attackMapHostGroup, endpointTotal, endpointShown int, truncated bool) attackMapGraph {
	graph := attackMapGraph{Width: attackMapWidth, HostCount: len(groups), EndpointTotal: endpointTotal,
		EndpointShown: endpointShown, Truncated: truncated}
	y := attackMapTop
	for _, hg := range groups {
		groupTop := y
		serviceCursor := y
		serviceCenters := []int{}
		services := sortedAttackMapServices(hg)
		endpointCount := hg.endpointTotal
		endpointShownCount := 0
		for _, sg := range services {
			endpointShownCount += len(sg.endpoints)
			var serviceRows []string
			if sg.hasService {
				serviceRows = append(serviceRows,
					fmt.Sprintf("%s / status %d", sg.service.Protocol, sg.service.Status),
					"title: "+sg.service.Title)
			} else {
				serviceRows = append(serviceRows, sg.synthetic)
			}
			serviceRows = append(serviceRows, attackMapEndpointCountText(len(sg.endpoints), sg.endpointTotal))
			serviceH := attackMapNodeHeight(len(serviceRows))
			endpointCenters := []int{}
			for _, ep := range sg.endpoints {
				title := ep.Method + " " + ep.Path
				rows := []string{"source: " + ep.Source}
				epH := attackMapNodeHeight(len(rows))
				epY := y
				graph.Nodes = append(graph.Nodes, newAttackMapNode("endpoint", title, attackMapEndpointX, epY,
					attackMapEndpointW, rows, 52, 48))
				endpointCenters = append(endpointCenters, epY+epH/2)
				y += epH + attackMapNodeGap
			}
			var serviceY int
			if len(endpointCenters) > 0 {
				// Keep the parent entity near the top of its endpoint fan-out. Centering it beside a
				// long endpoint list leaves the host and service columns blank in the first viewport.
				desired := endpointCenters[0] - serviceH/2
				serviceY = max(desired, serviceCursor)
			} else {
				serviceY = max(y, serviceCursor)
				y = serviceY + serviceH + attackMapNodeGap
			}
			serviceTitle := attackMapServiceTitle(hg, sg)
			graph.Nodes = append(graph.Nodes, newAttackMapNode("service", serviceTitle, attackMapServiceX, serviceY,
				attackMapServiceW, serviceRows, 36, 35))
			serviceCenter := serviceY + serviceH/2
			serviceCenters = append(serviceCenters, serviceCenter)
			for _, endpointCenter := range endpointCenters {
				graph.Edges = append(graph.Edges, attackMapEdgePath(attackMapServiceX+attackMapServiceW, serviceCenter,
					attackMapEndpointX, endpointCenter))
			}
			y = max(y, serviceY+serviceH+attackMapNodeGap)
			serviceCursor = max(serviceCursor, serviceY+serviceH+attackMapServiceGap)
		}
		graph.ServiceCount += len(services)
		kind := hg.kind
		if kind == "" {
			if hg.known {
				kind = "probed"
			} else {
				kind = "referenced"
			}
		}
		hostRows := []string{"kind: " + kind, fmt.Sprintf("service: %d", len(services)), attackMapEndpointCountText(endpointShownCount, endpointCount)}
		hostH := attackMapNodeHeight(len(hostRows))
		// Keep every parent entity visible in the first viewport; edges fan downward to their children.
		hostY := groupTop
		graph.Nodes = append(graph.Nodes, newAttackMapNode("host", hg.name, attackMapHostX, hostY,
			attackMapHostW, hostRows, 28, 26))
		hostCenter := hostY + hostH/2
		for _, serviceCenter := range serviceCenters {
			graph.Edges = append(graph.Edges, attackMapEdgePath(attackMapHostX+attackMapHostW, hostCenter,
				attackMapServiceX, serviceCenter))
		}
		y = max(y, hostY+hostH+attackMapNodeGap) + attackMapGroupGap
	}
	graph.Height = max(180, y)
	return graph
}

// buildAttackMap lays out hosts, services, and endpoints as an ER-style graph. It only rearranges
// data already stored by recon; no target-derived value is interpreted as markup or executable code.
func buildAttackMap(hosts []db.HostRow, services []db.ServiceRow, endpoints []db.EndpointRow, maxEndpoints int) attackMapGraph {
	groups := groupAttackMapData(hosts, services, endpoints)
	groups, shown, truncated := truncateAttackMapEndpoints(groups, maxEndpoints)
	return attackMapLayout(groups, len(endpoints), shown, truncated)
}
