package egress_test

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/T3pp31/AgentRedTeaming/internal/config"
	"github.com/T3pp31/AgentRedTeaming/internal/egress"
	"github.com/T3pp31/AgentRedTeaming/internal/enums"
	"github.com/T3pp31/AgentRedTeaming/internal/httpclient"
	"github.com/T3pp31/AgentRedTeaming/internal/policy"
	"github.com/T3pp31/AgentRedTeaming/internal/scope"
	tf "github.com/T3pp31/AgentRedTeaming/internal/testfixture"
)

const (
	scanID = "scan-1"
	token  = "proxy-token-0123456789"
)

const labTarget = `
target: {name: lab, owner: me, environment: lab}
scope:
  - {value: app.lab.test, type: hostname, role: testable}
  - {value: other.lab.test, type: hostname, role: testable}
  - {value: rebind.lab.test, type: hostname, role: testable}
  - {value: meta.lab.test, type: hostname, role: testable}
  - {value: nxdomain.lab.test, type: hostname, role: testable}
  - {value: idp.lab.test, type: hostname, role: supporting_only, ports: [%PORT%]}
exclusions:
  - {value: /admin/export, type: path_prefix, host: app.lab.test, reason: bulk export out of scope}
`

type fakeResolver map[string][]netip.Addr

func (f fakeResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	a, ok := f[host]
	if !ok {
		return nil, errors.New("no such host")
	}
	return a, nil
}

type countingLimiter struct {
	mu    sync.Mutex
	hosts []string
}

func (c *countingLimiter) Wait(_ context.Context, host string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.hosts = append(c.hosts, host)
	return nil
}

type lab struct {
	t        *testing.T
	target   *httptest.Server // in scope (app.lab.test, other.lab.test, 127.0.0.1)
	outside  *httptest.Server // out of scope
	port     string
	hits     map[string][]*http.Request
	mu       sync.Mutex
	proxy    *egress.Proxy
	proxySrv *httptest.Server
	events   []egress.Event
	matcher  *scope.Matcher
	engine   *policy.Engine
	limiter  *countingLimiter
	client   *httpclient.Client
}

func (l *lab) record(name string) http.HandlerFunc {
	return func(_ http.ResponseWriter, r *http.Request) {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.hits[name] = append(l.hits[name], r.Clone(context.Background()))
	}
}

func (l *lab) hitCount(name string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.hits[name])
}

func newLab(t *testing.T) *lab {
	t.Helper()
	l := &lab{t: t, hits: map[string][]*http.Request{}, limiter: &countingLimiter{}}

	l.outside = httptest.NewServer(l.record("outside"))
	t.Cleanup(l.outside.Close)
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		l.record("target")(w, r)
		fmt.Fprint(w, "hello from "+r.Host)
	})
	mux.HandleFunc("/redirect-inside", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/landing", http.StatusFound)
	})
	mux.HandleFunc("/redirect-outside", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, l.outside.URL+"/stolen", http.StatusFound)
	})
	mux.HandleFunc("/redirect-excluded", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/admin/export/all", http.StatusFound)
	})
	mux.HandleFunc("/redirect-metadata", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
	})
	mux.HandleFunc("/big", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, strings.Repeat("x", 5000))
	})
	l.target = httptest.NewServer(mux)
	t.Cleanup(l.target.Close)
	u, _ := url.Parse(l.target.URL)
	l.port = u.Port()

	cfg := config.Default()
	cfg.Safety.LabMode, cfg.Safety.AllowPrivateNetworks = true, true
	tg := tf.Target(t, strings.ReplaceAll(labTarget, "%PORT%", l.port))
	snap := tf.Snapshot(t, tf.SnapshotOpts{Mode: enums.ModeEnumerationOnly, Target: tg, Config: &cfg})

	loop := netip.MustParseAddr("127.0.0.1")
	resolver := fakeResolver{
		"app.lab.test": {loop}, "other.lab.test": {loop}, "idp.lab.test": {loop},
		"rebind.lab.test": {loop, netip.MustParseAddr("100.64.0.1")},
		"meta.lab.test":   {netip.MustParseAddr("169.254.169.254")},
	}
	l.proxy = egress.NewProxy(egress.Options{Resolver: resolver, MaxConnectionsPerSecond: 1000, MaxConcurrent: 100,
		OnEvent: func(e egress.Event) { l.mu.Lock(); l.events = append(l.events, e); l.mu.Unlock() }})
	l.proxySrv = httptest.NewServer(l.proxy)
	t.Cleanup(l.proxySrv.Close)

	// The proxy's own address is a protected system endpoint, like the LLM endpoint and the UI.
	ph, pp := egress.HostPort(l.proxySrv.Listener.Addr())
	snap.ProtectedEndpoints = append(snap.ProtectedEndpoints, scope.ProtectedEndpoint{Host: ph, Port: pp})
	var err error
	if l.matcher, err = snap.Matcher(); err != nil {
		t.Fatal(err)
	}
	if l.engine, err = policy.NewEngine(snap, nil); err != nil {
		t.Fatal(err)
	}
	if err := l.proxy.Register(scanID, token, l.matcher); err != nil {
		t.Fatal(err)
	}
	l.client, err = httpclient.New(httpclient.Options{
		ScanID: scanID, Engine: l.engine, Limiter: l.limiter, HeaderName: "X-AgentRedTeaming-Scan-Id",
		ProxyURL: egress.ProxyURL(l.proxySrv.Listener.Addr().String(), scanID, token), UserAgent: "test",
		MaxResponseBytes: 1000, Timeout: 5 * time.Second, Now: func() time.Time { return tf.Now },
	})
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func (l *lab) url(host, path string) string { return "http://" + host + ":" + l.port + path }

func (l *lab) get(u string) (*httpclient.Response, error) {
	return l.client.Get(context.Background(), u, "recon-1", "task-1")
}

// rawProxyGet sends a request straight to the proxy, bypassing the scope-aware client, the way a
// buggy or compromised tool would.
func (l *lab) rawProxyGet(target, user, pass string) *http.Response {
	l.t.Helper()
	req, _ := http.NewRequest(http.MethodGet, target, nil)
	pu, _ := url.Parse(l.proxySrv.URL)
	if user != "" {
		pu.User = url.UserPassword(user, pass)
	}
	c := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu)}, Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.Do(req)
	if err != nil {
		l.t.Fatalf("raw proxy request: %v", err)
	}
	resp.Body.Close()
	return resp
}

func TestInScopeRequestGoesThroughProxyWithScanHeader(t *testing.T) {
	l := newLab(t)
	resp, err := l.get(l.url("app.lab.test", "/hello"))
	if err != nil || resp.Status != 200 || !strings.HasPrefix(string(resp.Body), "hello from app.lab.test") {
		t.Fatalf("%+v %v", resp, err)
	}
	req := l.hits["target"][0]
	if req.Header.Get("X-AgentRedTeaming-Scan-Id") != scanID {
		t.Error("scan identification header missing")
	}
	if req.Header.Get("Proxy-Authorization") != "" {
		t.Error("the proxy token must never be forwarded to the target")
	}
	if len(l.limiter.hosts) != 1 || l.limiter.hosts[0] != "app.lab.test" {
		t.Errorf("rate limiter calls: %v", l.limiter.hosts)
	}
	if len(l.events) != 1 || !l.events[0].Allowed || l.events[0].Address != "127.0.0.1" || l.events[0].ScanID != scanID {
		t.Errorf("proxy events: %+v", l.events)
	}
}

func TestClientDeniesBeforeAnyTraffic(t *testing.T) {
	l := newLab(t)
	for name, u := range map[string]string{
		"out of scope host": l.outside.URL + "/",
		"excluded path":     l.url("app.lab.test", "/admin/export/users"),
		"encoded excluded":  l.url("app.lab.test", "/admin/%2565xport"),
		"metadata":          "http://169.254.169.254/latest/meta-data/",
		"userinfo":          "http://user@app.lab.test:" + l.port + "/",
		"supporting port":   "http://idp.lab.test:1/",
		"proxy itself":      l.proxySrv.URL + "/",
		"file scheme":       "file:///etc/passwd",
	} {
		_, err := l.get(u)
		var denied *httpclient.DeniedError
		if !errors.As(err, &denied) {
			t.Errorf("%s: want DeniedError, got %v", name, err)
		}
	}
	if len(l.events) != 0 || l.hitCount("outside") != 0 || l.hitCount("target") != 0 || len(l.limiter.hosts) != 0 {
		t.Errorf("denied requests must cause no traffic: events=%d", len(l.events))
	}
}

func TestProxyIsAnIndependentBoundary(t *testing.T) {
	l := newLab(t)
	cases := map[string]struct {
		url    string
		reason string
	}{
		"out of scope":        {l.outside.URL + "/", "out_of_scope_host"},
		"excluded path":       {l.url("app.lab.test", "/admin/export"), "excluded_path"},
		"metadata literal":    {"http://169.254.169.254/", "out_of_scope_host"},
		"resolves to meta":    {l.url("meta.lab.test", "/"), "protected_system_endpoint"},
		"mixed dns answers":   {l.url("rebind.lab.test", "/"), "forbidden_address_class:cgnat"},
		"unresolvable":        {l.url("nxdomain.lab.test", "/"), "dns_resolution_failed"},
		"proxy itself":        {l.proxySrv.URL + "/x", "out_of_scope_host"},
		"supporting bad port": {"http://idp.lab.test:1/", "port_not_allowed"},
	}
	for name, c := range cases {
		resp := l.rawProxyGet(c.url, scanID, token)
		if resp.StatusCode != http.StatusForbidden || !strings.HasPrefix(resp.Header.Get("X-Egress-Denied"), c.reason) {
			t.Errorf("%s: want 403 %s, got %d %q", name, c.reason, resp.StatusCode, resp.Header.Get("X-Egress-Denied"))
		}
	}
	if l.hitCount("outside") != 0 || l.hitCount("target") != 0 {
		t.Error("nothing may reach a server")
	}
	if resp := l.rawProxyGet(l.url("other.lab.test", "/"), scanID, token); resp.StatusCode != 200 {
		t.Errorf("in-scope request through the raw proxy: %d", resp.StatusCode)
	}
	denied := 0
	for _, e := range l.events {
		if !e.Allowed {
			denied++
		}
	}
	if denied != len(cases) {
		t.Errorf("every denial must be reported: %d of %d", denied, len(cases))
	}
}

func TestUnregisteredAndRevokedScansGetNoEgress(t *testing.T) {
	l := newLab(t)
	in := l.url("app.lab.test", "/")
	for name, cred := range map[string][2]string{
		"no credentials": {"", ""}, "wrong token": {scanID, "wrong-token-0123456789"}, "unknown scan": {"scan-2", token},
	} {
		if resp := l.rawProxyGet(in, cred[0], cred[1]); resp.StatusCode != http.StatusProxyAuthRequired {
			t.Errorf("%s: want 407, got %d", name, resp.StatusCode)
		}
	}
	if _, err := l.get(in); err != nil {
		t.Fatal(err)
	}
	// Pause / stop: egress is gone immediately, also for the scope-aware client.
	l.proxy.Revoke(scanID)
	_, err := l.get(in)
	var ed *httpclient.EgressDeniedError
	if !errors.As(err, &ed) {
		t.Fatalf("after revoke: want EgressDeniedError, got %v", err)
	}
	if l.hitCount("target") != 1 {
		t.Error("no request may reach the target after revoke")
	}
	if err := l.proxy.Register(scanID, "short", l.matcher); err == nil {
		t.Error("weak proxy tokens must be rejected")
	}
}

func TestRedirectsAreCheckedHopByHop(t *testing.T) {
	l := newLab(t)
	resp, err := l.get(l.url("app.lab.test", "/redirect-inside"))
	if err != nil || resp.Status != 200 || len(resp.Chain) != 2 || !strings.HasSuffix(resp.URL, "/landing") {
		t.Fatalf("in-scope redirect: %+v %v", resp, err)
	}
	if len(l.limiter.hosts) != 2 {
		t.Errorf("each hop must take a rate-limit token, got %d", len(l.limiter.hosts))
	}
	for _, p := range []string{"/redirect-outside", "/redirect-excluded", "/redirect-metadata"} {
		_, err := l.get(l.url("app.lab.test", p))
		var denied *httpclient.DeniedError
		if !errors.As(err, &denied) {
			t.Errorf("%s: want DeniedError for the redirect target, got %v", p, err)
		}
	}
	if l.hitCount("outside") != 0 {
		t.Error("an out-of-scope redirect target must never be requested")
	}
}

func TestResponseBodyIsBounded(t *testing.T) {
	l := newLab(t)
	resp, err := l.get(l.url("app.lab.test", "/big"))
	if err != nil || !resp.Truncated || len(resp.Body) != 1000 {
		t.Fatalf("want 1000 truncated bytes, got %d truncated=%v err=%v", len(resp.Body), resp != nil && resp.Truncated, err)
	}
}

// connect opens a raw CONNECT tunnel request and returns the proxy's status line.
func connect(t *testing.T, proxyAddr, dest, cred string) string {
	t.Helper()
	conn, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	auth := ""
	if cred != "" {
		auth = "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(cred)) + "\r\n"
	}
	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n%s\r\n", dest, dest, auth)
	line, _ := bufio.NewReader(conn).ReadString('\n')
	return strings.TrimSpace(line)
}

func TestConnectTunnelsAreScopedToo(t *testing.T) {
	l := newLab(t)
	addr := l.proxySrv.Listener.Addr().String()
	cred := scanID + ":" + token
	if got := connect(t, addr, "app.lab.test:"+l.port, cred); !strings.Contains(got, "200") {
		t.Errorf("in-scope CONNECT: %q", got)
	}
	ou, _ := url.Parse(l.outside.URL)
	for name, dest := range map[string]string{
		"out of scope": ou.Host, "metadata": "169.254.169.254:80", "resolves to metadata": "meta.lab.test:443",
		"rebinding": "rebind.lab.test:443", "proxy itself": addr, "llm endpoint": "localhost:11434", "ui": "127.0.0.1:8765",
	} {
		if got := connect(t, addr, dest, cred); !strings.Contains(got, "403") {
			t.Errorf("%s: CONNECT %s must be refused, got %q", name, dest, got)
		}
	}
	if got := connect(t, addr, "app.lab.test:"+l.port, ""); !strings.Contains(got, "407") {
		t.Errorf("CONNECT without credentials: %q", got)
	}
}

func TestConnectionRateBackstop(t *testing.T) {
	l := newLab(t)
	now := tf.Now
	p := egress.NewProxy(egress.Options{Resolver: fakeResolver{"app.lab.test": {netip.MustParseAddr("127.0.0.1")}},
		MaxConnectionsPerSecond: 3, Now: func() time.Time { return now }})
	_ = p.Register(scanID, token, l.matcher)
	srv := httptest.NewServer(p)
	defer srv.Close()
	l.proxySrv = srv
	codes := map[int]int{}
	for range 6 {
		codes[l.rawProxyGet(l.url("app.lab.test", "/"), scanID, token).StatusCode]++
	}
	if codes[200] != 3 || codes[http.StatusTooManyRequests] != 3 {
		t.Errorf("want 3 allowed and 3 limited within one second, got %v", codes)
	}
	now = now.Add(time.Second)
	if c := l.rawProxyGet(l.url("app.lab.test", "/"), scanID, token).StatusCode; c != 200 {
		t.Errorf("the limit must reset after a second, got %d", c)
	}
}

func TestClientRequiresProxy(t *testing.T) {
	l := newLab(t)
	base := httpclient.Options{ScanID: scanID, Engine: l.engine, Limiter: l.limiter, HeaderName: "X-Scan"}
	if _, err := httpclient.New(base); err == nil {
		t.Error("a client without an egress proxy must not be constructible")
	}
	base.ProxyURL = "http://127.0.0.1:1"
	c, err := httpclient.New(base)
	if err != nil {
		t.Fatal(err)
	}
	// Proxy down: the request fails; it is not sent directly (fail closed).
	if _, err := c.Get(context.Background(), l.url("app.lab.test", "/"), "recon", "t"); err == nil {
		t.Error("with the proxy unreachable the request must fail")
	}
	if l.hitCount("target") != 0 {
		t.Error("the target must not be contacted directly when the proxy is down")
	}
}
