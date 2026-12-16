package web

import (
	"strings"
	"testing"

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
	if !strings.Contains(hostText, "kind: referenced") || !strings.Contains(serviceText, "port 不明") {
		t.Errorf("unmatched endpoint grouping: host=%q service=%q", hostText, serviceText)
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
}
