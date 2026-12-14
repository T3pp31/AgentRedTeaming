package scope_test

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/T3pp31/AgentRedTeaming/internal/enums"
	"github.com/T3pp31/AgentRedTeaming/internal/scope"
	"github.com/T3pp31/AgentRedTeaming/internal/target"
	"github.com/T3pp31/AgentRedTeaming/internal/testfixture"
)

func defaultMatcher(t *testing.T) (*target.Target, *scope.Matcher) {
	t.Helper()
	tg := testfixture.Target(t, "")
	m, err := scope.NewMatcher(tg.Scope, tg.Exclusions, scope.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return tg, m
}

func entry(t *testing.T, value string, typ enums.ScopeEntryType, ports ...int) target.ScopeEntry {
	t.Helper()
	e := target.ScopeEntry{Value: value, Type: typ, Role: enums.RoleTestable}
	if len(ports) > 0 {
		e.Ports = ports
	}
	if err := e.Normalize(); err != nil {
		t.Fatal(err)
	}
	return e
}

func TestInScope(t *testing.T) {
	_, m := defaultMatcher(t)
	for _, u := range []string{
		"https://app.staging.example.test/",
		"https://APP.Staging.Example.Test./login",
		"http://api.staging.example.test:8080/v1",
		"https://a.b.staging.example.test/",
	} {
		if d := m.CheckURL(u); !d.Allowed {
			t.Errorf("%s: want allowed, got %s", u, d.Reason)
		}
	}
}

func TestOutOfScope(t *testing.T) {
	_, m := defaultMatcher(t)
	cases := []struct{ url, reason string }{
		{"https://staging.example.test/", "out_of_scope_host"}, // wildcard excludes the apex
		{"https://evilstaging.example.test/", "out_of_scope_host"},
		{"https://app.staging.example.test.evil.com/", "out_of_scope_host"},
		{"https://example.test/", "out_of_scope_host"},
		{"https://payments.staging.example.test/", "excluded_host"},
		{"ftp://app.staging.example.test/", "invalid_url"},
		{"javascript:alert(1)", "invalid_url"},
		{"https://user:pw@app.staging.example.test/", "invalid_url"},
		{"https://app.staging.example.test@evil.com/", "invalid_url"},
		{`https://evil.com\@app.staging.example.test/`, "invalid_url"},
		{`https://app.staging.example.test\evil.com/`, "invalid_url"},
		{"http://2130706433/", "invalid_url"},
		{"http://0177.0.0.1/", "invalid_url"},
		{"http://127.1/", "invalid_url"},
		{"http://0x7f.1/", "invalid_url"},
		{"http://[::1]/", "out_of_scope_host"},
		{"https://app.staging.example.test:0/", "invalid_url"},
		{"https://app.staging.example.test%2eevil.com/", "invalid_url"},
		{"https://app.staging.example.test/\n", "invalid_url"},
		{"https:///path-only", "invalid_url"},
	}
	for _, c := range cases {
		d := m.CheckURL(c.url)
		if d.Allowed || !strings.HasPrefix(d.Reason, c.reason) {
			t.Errorf("%q: want deny %s, got allowed=%v reason=%s", c.url, c.reason, d.Allowed, d.Reason)
		}
	}
}

func TestIDNNormalizedToPunycode(t *testing.T) {
	n, err := scope.NormalizeURL("https://bücher.staging.example.test/")
	if err != nil {
		t.Fatal(err)
	}
	if n.Host != "xn--bcher-kva.staging.example.test" {
		t.Fatalf("got %s", n.Host)
	}
}

func TestPathExclusionBypassVariants(t *testing.T) {
	_, m := defaultMatcher(t)
	for _, p := range []string{
		"/api/internal/bulk-export",
		"/api/internal/bulk-export/run",
		"/API/Internal/Bulk-Export",
		"//api//internal/bulk-export",
		"/api/./internal/../internal/bulk-export",
		"/api/internal/%62ulk-export",
		"/api/internal/%2562ulk-export",
		"/api%2finternal%2fbulk-export",
		"/api/internal;jsessionid=1/bulk-export",
		"/x/../api/internal/bulk-export",
	} {
		d := m.CheckURL("https://api.staging.example.test" + p)
		if d.Allowed || !strings.HasPrefix(d.Reason, "excluded_path") {
			t.Errorf("%s: want excluded_path, got allowed=%v %s", p, d.Allowed, d.Reason)
		}
	}
	// backslash path (raw, as some servers normalize it to "/")
	if v := scope.PathVariants(`/api\internal\bulk-export`); func() bool { _, ok := v["/api/internal/bulk-export"]; return !ok }() {
		t.Error("backslash variant missing")
	}
}

func TestPathExclusionIsHostSpecific(t *testing.T) {
	_, m := defaultMatcher(t)
	if !m.CheckURL("https://app.staging.example.test/api/internal/bulk-export").Allowed {
		t.Fatal("exclusion must only apply to api host")
	}
}

func TestSupportingHostDefaultPortsOnly(t *testing.T) {
	_, m := defaultMatcher(t)
	if !m.CheckURL("https://idp.example.test/authorize").Allowed {
		t.Error("supporting host on 443 should be allowed")
	}
	if m.CheckURL("https://idp.example.test:8443/").Allowed {
		t.Error("supporting host on 8443 must be denied")
	}
}

func TestMostSpecificEntryWins(t *testing.T) {
	tg := testfixture.Target(t, `
target: {name: x, owner: o, environment: staging}
scope:
  - {value: "*.example.test", type: wildcard, role: testable}
  - {value: idp.example.test, type: hostname, role: supporting_only}
`)
	m, _ := scope.NewMatcher(tg.Scope, tg.Exclusions, scope.Options{})
	if r := m.CheckURL("https://idp.example.test/").Role(); r != enums.RoleSupportingOnly {
		t.Errorf("idp: got %s", r)
	}
	if r := m.CheckURL("https://app.example.test/").Role(); r != enums.RoleTestable {
		t.Errorf("app: got %s", r)
	}
}

func TestRedirectChain(t *testing.T) {
	_, m := defaultMatcher(t)
	d := m.CheckRedirectChain([]string{
		"https://app.staging.example.test/a", "https://evil.example.com/b", "https://app.staging.example.test/c",
	})
	if d.Allowed || !strings.HasPrefix(d.Reason, "redirect_hop_1") {
		t.Fatalf("got %v %s", d.Allowed, d.Reason)
	}
}

// ---------------------------------------------------------------- address policy (§14.10)

var public = netip.MustParseAddr("93.184.216.34")

func TestHostnameResolvingToForbiddenAddressDenied(t *testing.T) {
	tg, m := defaultMatcher(t)
	wild := &tg.Scope[0]
	for _, a := range []string{
		"127.0.0.1", "10.1.2.3", "172.16.0.5", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0",
		"224.0.0.1", "::1", "fe80::1", "fd00::1", "::ffff:127.0.0.1", "::ffff:169.254.169.254",
		"64:ff9b::7f00:1", "2002:7f00:1::1",
	} {
		if d := m.CheckAddress(wild, netip.MustParseAddr(a), 443, "app.staging.example.test"); d.Allowed {
			t.Errorf("%s must be denied", a)
		}
	}
	if !m.CheckAddress(wild, public, 443, "app.staging.example.test").Allowed {
		t.Error("public address should be allowed")
	}
}

func TestIPEntryRequiresAddressInsideEntry(t *testing.T) {
	e := entry(t, "93.184.216.0/24", enums.EntryCIDR)
	m, _ := scope.NewMatcher([]target.ScopeEntry{e}, nil, scope.Options{})
	if !m.CheckAddress(&e, public, 443, "").Allowed {
		t.Error("inside should be allowed")
	}
	if m.CheckAddress(&e, netip.MustParseAddr("93.184.217.1"), 443, "").Allowed {
		t.Error("outside must be denied")
	}
}

func TestLabModeAllowsPrivateOnly(t *testing.T) {
	lab := entry(t, "172.30.0.0/24", enums.EntryCIDR)
	host := entry(t, "lab-app", enums.EntryHostname)
	m, _ := scope.NewMatcher([]target.ScopeEntry{lab, host}, nil, scope.Options{LabMode: true, AllowPrivateNetworks: true})
	if !m.CheckAddress(&lab, netip.MustParseAddr("172.30.0.10"), 80, "").Allowed {
		t.Error("lab cidr should be allowed")
	}
	if !m.CheckAddress(&host, netip.MustParseAddr("172.30.0.11"), 80, "lab-app").Allowed {
		t.Error("lab hostname resolving privately should be allowed")
	}
	if m.CheckAddress(&host, public, 80, "lab-app").Allowed {
		t.Error("public address must be denied in lab mode")
	}
	if m.CheckAddress(&host, netip.MustParseAddr("169.254.169.254"), 80, "lab-app").Allowed {
		t.Error("metadata must be denied in lab mode")
	}
}

func TestPrivateRequiresLabMode(t *testing.T) {
	if _, err := scope.NewMatcher(nil, nil, scope.Options{AllowPrivateNetworks: true}); err == nil {
		t.Fatal("allow_private_networks without lab_mode must fail")
	}
	host := entry(t, "lab-app", enums.EntryHostname)
	m, _ := scope.NewMatcher([]target.ScopeEntry{host}, nil, scope.Options{LabMode: true})
	if m.CheckAddress(&host, netip.MustParseAddr("10.0.0.1"), 80, "lab-app").Allowed {
		t.Fatal("private address needs allow_private_networks")
	}
}

func TestProtectedSystemEndpointsDeniedEvenInLab(t *testing.T) {
	e := entry(t, "127.0.0.0/24", enums.EntryCIDR)
	m, _ := scope.NewMatcher([]target.ScopeEntry{e}, nil, scope.Options{
		LabMode: true, AllowPrivateNetworks: true,
		ProtectedEndpoints: []scope.ProtectedEndpoint{{Host: "localhost", Port: 11434}, {Host: "127.0.0.1", Port: 8765}},
	})
	lo := netip.MustParseAddr("127.0.0.1")
	if m.CheckAddress(&e, lo, 11434, "").Allowed || m.CheckAddress(&e, lo, 8765, "").Allowed {
		t.Error("protected endpoints must be denied")
	}
	if !m.CheckAddress(&e, lo, 3000, "").Allowed {
		t.Error("other lab port should be allowed")
	}
	if m.CheckURL("http://127.0.0.1:11434/v1/models").Allowed {
		t.Error("LLM endpoint URL must be denied")
	}
}

func TestDockerHostGatewayRequiresExplicitIPEntryWithPorts(t *testing.T) {
	gw := "192.168.65.254"
	host := entry(t, "lab-app", enums.EntryHostname)
	opts := scope.Options{LabMode: true, AllowPrivateNetworks: true, DockerHostGatewayAddresses: []string{gw}}
	m, _ := scope.NewMatcher([]target.ScopeEntry{host}, nil, opts)
	if m.CheckAddress(&host, netip.MustParseAddr(gw), 3000, "lab-app").Allowed {
		t.Error("gateway via hostname must be denied")
	}
	gwEntry := entry(t, gw, enums.EntryIP, 3000)
	m2, _ := scope.NewMatcher([]target.ScopeEntry{gwEntry}, nil, opts)
	if !m2.CheckAddress(&gwEntry, netip.MustParseAddr(gw), 3000, "").Allowed {
		t.Error("explicit gateway entry with port should be allowed")
	}
	if m2.CheckAddress(&gwEntry, netip.MustParseAddr(gw), 11434, "").Allowed {
		t.Error("unlisted gateway port must be denied")
	}
}

func TestLiteralPrivateIPDeniedWithoutLab(t *testing.T) {
	e := entry(t, "10.0.0.0/24", enums.EntryCIDR)
	m, _ := scope.NewMatcher([]target.ScopeEntry{e}, nil, scope.Options{})
	if m.CheckURL("http://10.0.0.5/").Allowed {
		t.Fatal("private literal must be denied without lab mode")
	}
}

func TestInternalSystemNetworksDeniedEvenInLab(t *testing.T) {
	// The lab target and the system's own Compose networks are both private. Only the former may
	// be reached (design §14.10).
	lab := entry(t, "172.30.0.0/16", enums.EntryCIDR)
	host := entry(t, "lab-app", enums.EntryHostname)
	m, err := scope.NewMatcher([]target.ScopeEntry{lab, host}, nil, scope.Options{
		LabMode: true, AllowPrivateNetworks: true, InternalNetworkCIDRs: []string{"172.30.9.0/24"},
	})
	if err != nil {
		t.Fatal(err)
	}
	internal := netip.MustParseAddr("172.30.9.5") // e.g. egress proxy / orchestrator / resolver container
	if d := m.CheckAddress(&lab, internal, 3128, ""); d.Allowed || d.Reason != "internal_system_network" {
		t.Errorf("literal internal address: %v %s", d.Allowed, d.Reason)
	}
	if m.CheckAddress(&host, internal, 80, "lab-app").Allowed {
		t.Error("hostname resolving into an internal network must be denied")
	}
	if m.CheckURL("http://172.30.9.5:8765/").Allowed {
		t.Error("URL into an internal network must be denied")
	}
	if !m.CheckAddress(&lab, netip.MustParseAddr("172.30.1.5"), 80, "").Allowed {
		t.Error("lab address outside the internal networks should be allowed")
	}
	if _, err := scope.NewMatcher(nil, nil, scope.Options{InternalNetworkCIDRs: []string{"nope"}}); err == nil {
		t.Error("invalid internal CIDR must be rejected")
	}
}
