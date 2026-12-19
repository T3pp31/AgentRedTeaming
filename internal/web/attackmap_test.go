package web

import (
	"bytes"
	"html/template"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/T3pp31/AgentRedTeaming/internal/db"
)

func TestSplitEndpointHost(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		raw      string
		wantHost string
		wantPort string
	}{
		"host and port":      {"APP.example.test:8443", "app.example.test", "8443"},
		"host without port":  {"app.example.test", "app.example.test", ""},
		"ipv6 with port":     {"[2001:db8::1]:443", "2001:db8::1", "443"},
		"ipv6 without port":  {"[2001:db8::2]", "2001:db8::2", ""},
		"loopback and port":  {"127.0.0.1:8081", "127.0.0.1", "8081"},
		"trailing dot":       {"app.example.test.:8443", "app.example.test", "8443"},
		"idn is punycode":    {"bücher.example.test:443", "xn--bcher-kva.example.test", "443"},
		"empty host is kept": {"unknown", "unknown", ""},
	} {
		t.Run(name, func(t *testing.T) {
			host, port := splitEndpointHost(tc.raw)
			if host != tc.wantHost || port != tc.wantPort {
				t.Errorf("splitEndpointHost(%q) = %q, %q", tc.raw, host, port)
			}
		})
	}
}

func TestBuildAttackMapGroupsAndTruncatesEndpoints(t *testing.T) {
	t.Parallel()
	hosts := []db.HostRow{{Hostname: "app.example.test", Kind: "answering"}}
	services := []db.ServiceRow{{Host: "app.example.test", Port: 443, Protocol: "https", Status: 200, Title: "Example"}}
	endpoints := []db.EndpointRow{
		{Host: "app.example.test:443", Method: "GET", Path: "/a", Source: "html_link"},
		{Host: "app.example.test:443", Method: "POST", Path: "/b", Source: "js"},
		{Host: "out.example.test", Method: "GET", Path: "/c", Source: "sitemap"},
	}
	graph := buildAttackMap(hosts, services, endpoints, 2)
	if !graph.Truncated || graph.EndpointTotal != 3 || graph.EndpointShown != 2 {
		t.Errorf("truncation: %+v", graph)
	}
	if graph.HostCount != 1 || graph.ServiceCount != 1 {
		t.Errorf("counts: %+v", graph)
	}
	var hostsSeen, servicesSeen, endpointsSeen int
	var joined strings.Builder
	for _, n := range graph.Nodes {
		joined.WriteString(n.FullText + "\n")
		switch n.Kind {
		case "host":
			hostsSeen++
		case "service":
			servicesSeen++
		case "endpoint":
			endpointsSeen++
		}
	}
	if hostsSeen != 1 || servicesSeen != 1 || endpointsSeen != 2 {
		t.Errorf("nodes: host=%d service=%d endpoint=%d", hostsSeen, servicesSeen, endpointsSeen)
	}
	if len(graph.Edges) != 3 {
		t.Errorf("edges: %d", len(graph.Edges))
	}
	text := joined.String()
	if !strings.Contains(text, "GET /a") || !strings.Contains(text, "POST /b") || strings.Contains(text, "/c") {
		t.Errorf("unexpected endpoint selection:\n%s", text)
	}
	if graph.Height <= 0 || graph.Width != attackMapWidth {
		t.Errorf("dimensions: %+v", graph)
	}
}

func TestBuildAttackMapKeepsUnmatchedEndpointsAsReferences(t *testing.T) {
	t.Parallel()
	graph := buildAttackMap(nil, nil, []db.EndpointRow{
		{Host: "out.example.test", Method: "GET", Path: "/secret", Source: "html_link"},
	}, 10)
	var hostText, serviceText string
	for _, n := range graph.Nodes {
		switch n.Kind {
		case "host":
			hostText = n.FullText
		case "service":
			serviceText = n.FullText
		}
	}
	if !strings.Contains(hostText, "kind: referenced") || !strings.Contains(serviceText, "既定port（scheme不明）") {
		t.Errorf("unmatched endpoint grouping: host=%q service=%q", hostText, serviceText)
	}
}

func TestBuildAttackMapPreservesEndpointTotalsWhenTruncated(t *testing.T) {
	t.Parallel()
	hosts := []db.HostRow{{Hostname: "app.example.test", Kind: "answering"}}
	services := []db.ServiceRow{{Host: "app.example.test", Port: 443, Protocol: "https", Status: 200}}
	endpoints := []db.EndpointRow{
		{Host: "app.example.test:443", Method: "GET", Path: "/a", Source: "html_link"},
		{Host: "app.example.test:443", Method: "GET", Path: "/b", Source: "html_link"},
		{Host: "app.example.test", Method: "GET", Path: "/c", Source: "html_link"},
	}
	graph := buildAttackMap(hosts, services, endpoints, 2)
	if graph.EndpointTotal != 3 || graph.EndpointShown != 2 || !graph.Truncated {
		t.Fatalf("truncated graph counts: %+v", graph)
	}
	var joined strings.Builder
	endpointNodes := 0
	hostText := ""
	for _, n := range graph.Nodes {
		joined.WriteString(n.FullText + "\n")
		switch n.Kind {
		case "endpoint":
			endpointNodes++
		case "host":
			hostText = n.FullText
		}
	}
	text := joined.String()
	if endpointNodes != 2 || !strings.Contains(hostText, "endpoint: 2/3") {
		t.Errorf("truncation counts are not explicit on the host: endpoints=%d host=%q\n%s", endpointNodes, hostText, text)
	}
	if len(graph.Edges) != 3 {
		t.Errorf("one host/service edge and two service/endpoint edges expected, got %d", len(graph.Edges))
	}
}

func TestSortedAttackMapServicesUsesStableSyntheticPortOrder(t *testing.T) {
	t.Parallel()
	newGroup := func() *attackMapHostGroup {
		return &attackMapHostGroup{services: map[string]*attackMapServiceGroup{
			"noanswer:8443": {synthetic: "応答なし", port: "8443", endpoints: []db.EndpointRow{{Path: "/b"}}},
			"noanswer:8080": {synthetic: "応答なし", port: "8080", endpoints: []db.EndpointRow{{Path: "/a"}}},
		}}
	}
	for range 20 {
		got := sortedAttackMapServices(newGroup())
		if len(got) != 2 || got[0].port != "8080" || got[1].port != "8443" {
			t.Fatalf("synthetic service order is not stable: %+v", got)
		}
	}
}

func TestBuildAttackMapDoesNotGuessDefaultPortService(t *testing.T) {
	t.Parallel()
	hosts := []db.HostRow{{Hostname: "app.example.test", Kind: "answering"}}
	services := []db.ServiceRow{{Host: "app.example.test", Port: 80, Protocol: "http", Status: 200}}
	endpoints := []db.EndpointRow{{Host: "app.example.test", Method: "GET", Path: "/", Source: "html_link"}}
	groups := groupAttackMapData(hosts, services, endpoints)
	if len(groups) != 1 || len(groups[0].services) != 2 {
		t.Fatalf("groups: %+v", groups)
	}
	if got := len(groups[0].services[realServiceKey(80)].endpoints); got != 0 {
		t.Errorf("a portless endpoint must not be assigned to port 80: %d", got)
	}
	if got := len(groups[0].services["default-port-unknown"].endpoints); got != 1 {
		t.Errorf("default-port endpoint count: %d", got)
	}
}

func TestBuildAttackMapShowsUnansweredReferencePorts(t *testing.T) {
	t.Parallel()
	graph := buildAttackMap(nil, nil, []db.EndpointRow{
		{Host: "out.example.test:8080", Method: "GET", Path: "/a", Source: "html_link"},
		{Host: "out.example.test:8443", Method: "GET", Path: "/b", Source: "html_link"},
	}, 10)
	var joined strings.Builder
	for _, n := range graph.Nodes {
		joined.WriteString(n.FullText + "\n")
	}
	text := joined.String()
	if !strings.Contains(text, "out.example.test:8080 (応答なし)") || !strings.Contains(text, "out.example.test:8443 (応答なし)") {
		t.Errorf("reference ports missing from service titles:\n%s", text)
	}
}

func TestBuildAttackMapCanonicalizesEndpointHosts(t *testing.T) {
	t.Parallel()
	canonical := "xn--bcher-kva.example.test"
	hosts := []db.HostRow{{Hostname: canonical, Kind: "answering"}}
	services := []db.ServiceRow{{Host: "bücher.example.test.", Port: 443, Protocol: "https", Status: 200}}
	endpoints := []db.EndpointRow{{Host: "bücher.example.test.:443", Method: "GET", Path: "/", Source: "landing"}}
	graph := buildAttackMap(hosts, services, endpoints, 10)
	if graph.HostCount != 1 || graph.ServiceCount != 1 {
		t.Fatalf("canonical host grouping: %+v", graph)
	}
	var endpointCount int
	var serviceFullText string
	for _, n := range graph.Nodes {
		if n.Kind == "endpoint" {
			endpointCount++
		}
		if n.Kind == "service" {
			serviceFullText = n.FullText
		}
	}
	if endpointCount != 1 || !strings.Contains(serviceFullText, "endpoint: 1") {
		t.Errorf("canonical endpoint was not attached to its service: endpoint=%d service=%q", endpointCount, serviceFullText)
	}
	if !strings.Contains(serviceFullText, canonical+":443") || strings.Contains(serviceFullText, "bücher") {
		t.Errorf("service title does not use the canonical host: %q", serviceFullText)
	}
}

func TestAttackMapTemplateShowsEmptyState(t *testing.T) {
	t.Parallel()
	tmpl := template.Must(template.New("layout.html").ParseFS(assets, "templates/layout.html", "templates/attack_map.html"))
	var out bytes.Buffer
	graph := buildAttackMap(nil, nil, nil, 10)
	err := tmpl.ExecuteTemplate(&out, "content", view{Data: attackMapView{
		Scan:  db.ScanRow{ID: "scan-empty", TargetName: "lab", State: "completed"},
		Graph: graph,
	}})
	if err != nil {
		t.Fatal(err)
	}
	html := out.String()
	if !strings.Contains(html, "表示できる host / service / endpoint はまだありません") || strings.Contains(html, `<svg class="attack-map"`) {
		t.Errorf("empty state was not rendered correctly:\n%s", html)
	}
}

func TestAttackMapTextIsClippedAndControlCharactersAreRemoved(t *testing.T) {
	t.Parallel()
	n := newAttackMapNode("endpoint", "GET /"+strings.Repeat("x", 100), 0, 0, 100,
		[]string{"source: js\n<script>"}, 20, 20)
	if strings.Contains(n.FullText, "\n<script>") || strings.Contains(n.FullText, "\r") {
		t.Errorf("control characters were not removed: %q", n.FullText)
	}
	if !strings.HasSuffix(n.Title, "…") || len([]rune(n.Title)) != 20 {
		t.Errorf("title was not clipped: %q", n.Title)
	}
	if len(n.Rows) != 1 || len([]rune(n.Rows[0].Text)) > 20 {
		t.Errorf("row was not clipped: %+v", n.Rows)
	}
	multibyte := clipMapText("GET /検索🔍"+strings.Repeat("x", 30), 20)
	if !utf8.ValidString(multibyte) || len([]rune(multibyte)) != 20 || !strings.HasSuffix(multibyte, "…") {
		t.Errorf("multibyte text was not clipped on rune boundaries: %q", multibyte)
	}
}
