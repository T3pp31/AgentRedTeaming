// Package egress implements the egress proxy: the network-level scope boundary (design §14.9).
//
// It is a forward proxy that does not terminate TLS. For every connection it
//
//  1. authenticates the scan (Proxy-Authorization); a scan that is not registered, or whose
//     registration was revoked by a pause or stop, gets no egress at all (fail closed);
//  2. checks the destination host and port against the scan's immutable scope;
//  3. resolves DNS itself and checks every resolved address against the address policy
//     (design §14.10); if any address is forbidden the connection is refused;
//  4. connects to the checked address, so the address that was validated is the address that is
//     used (DNS pinning);
//  5. applies connection-rate and concurrency limits and reports the decision.
//
// Because TLS is not terminated the proxy sees only host and port of HTTPS traffic. Path exclusions,
// the scan header and the request rate are enforced by the scope-aware HTTP client instead. For
// plain HTTP the proxy does see the URL and applies path exclusions as an additional check.
package egress

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/T3pp31/AgentRedTeaming/internal/netutil"
	"github.com/T3pp31/AgentRedTeaming/internal/scope"
)

// Resolver resolves host names for the proxy. The control plane's resolver is used; clients never
// resolve target names themselves.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// Event describes one connection decision, for the audit log and the activity monitor.
type Event struct {
	ScanID  string `json:"scan_id"`
	Method  string `json:"method"`
	Host    string `json:"host"`
	Port    int    `json:"port"`
	Address string `json:"address,omitempty"`
	Allowed bool   `json:"allowed"`
	Reason  string `json:"reason"`
}

// Options configure NewProxy.
type Options struct {
	// Resolver defaults to the system resolver.
	Resolver Resolver
	// OnEvent receives every decision; nil discards them.
	OnEvent func(Event)
	// MaxConnectionsPerSecond and MaxConcurrent are backstops behind the request rate limiter.
	MaxConnectionsPerSecond int
	MaxConcurrent           int
	// DialTimeout bounds DNS resolution plus connection set-up.
	DialTimeout time.Duration
	// Now is the time source; nil means time.Now.
	Now func() time.Time
}

type registration struct {
	token   string
	matcher *scope.Matcher
}

// Proxy is the egress proxy. It is safe for concurrent use.
type Proxy struct {
	opts Options

	mu       sync.Mutex
	scans    map[string]registration
	window   time.Time
	inWindow int
	active   int
}

// NewProxy returns a proxy with no registered scans: until Register is called it refuses everything.
func NewProxy(opts Options) *Proxy {
	if opts.Resolver == nil {
		opts.Resolver = net.DefaultResolver
	}
	if opts.OnEvent == nil {
		opts.OnEvent = func(Event) {}
	}
	if opts.MaxConnectionsPerSecond <= 0 {
		opts.MaxConnectionsPerSecond = 10
	}
	if opts.MaxConcurrent <= 0 {
		opts.MaxConcurrent = 32
	}
	if opts.DialTimeout <= 0 {
		opts.DialTimeout = 10 * time.Second
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	return &Proxy{opts: opts, scans: map[string]registration{}}
}

// Register allows egress for a scan within the scope of m. token authenticates the scan's clients.
func (p *Proxy) Register(scanID, token string, m *scope.Matcher) error {
	if scanID == "" || len(token) < 16 || m == nil {
		return errors.New("egress: scan id, a token of at least 16 characters and a matcher are required")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.scans[scanID] = registration{token: token, matcher: m}
	return nil
}

// Revoke removes a scan's egress immediately (pause, stop, completion, expired authorization).
// Established tunnels are not tracked individually; callers cancel their requests as well.
func (p *Proxy) Revoke(scanID string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.scans, scanID)
}

// authenticate returns the scan's matcher for valid Proxy-Authorization credentials.
func (p *Proxy) authenticate(r *http.Request) (string, *scope.Matcher, bool) {
	const prefix = "Basic "
	h := r.Header.Get("Proxy-Authorization")
	if !strings.HasPrefix(h, prefix) {
		return "", nil, false
	}
	raw, err := base64.StdEncoding.DecodeString(h[len(prefix):])
	if err != nil {
		return "", nil, false
	}
	scanID, token, ok := strings.Cut(string(raw), ":")
	if !ok {
		return "", nil, false
	}
	p.mu.Lock()
	reg, found := p.scans[scanID]
	p.mu.Unlock()
	if !found || subtle.ConstantTimeCompare([]byte(token), []byte(reg.token)) != 1 {
		return "", nil, false
	}
	return scanID, reg.matcher, true
}

// acquire applies the connection-rate and concurrency backstops.
func (p *Proxy) acquire() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.opts.Now()
	if now.Sub(p.window) >= time.Second {
		p.window, p.inWindow = now, 0
	}
	if p.inWindow >= p.opts.MaxConnectionsPerSecond || p.active >= p.opts.MaxConcurrent {
		return false
	}
	p.inWindow++
	p.active++
	return true
}

func (p *Proxy) release() {
	p.mu.Lock()
	p.active--
	p.mu.Unlock()
}

// errDenied carries the reason a destination was refused.
type errDenied struct{ reason string }

func (e errDenied) Error() string { return "egress denied: " + e.reason }

// resolveAndCheck validates the destination and returns the single address to connect to.
// rawURL is the full URL for plain HTTP, or "http://host:port/" for CONNECT.
func (p *Proxy) resolveAndCheck(ctx context.Context, m *scope.Matcher, rawURL string) (netip.AddrPort, *scope.NormalizedURL, error) {
	d := m.CheckURL(rawURL)
	if !d.Allowed {
		return netip.AddrPort{}, d.URL, errDenied{d.Reason}
	}
	u := d.URL
	if u.IP.IsValid() {
		// CheckURL already applied the address policy to the literal.
		return netip.AddrPortFrom(u.IP, uint16(u.Port)), u, nil //nolint:gosec // port validated 1..65535
	}
	addrs, err := p.opts.Resolver.LookupNetIP(ctx, "ip", u.Host)
	if err != nil || len(addrs) == 0 {
		return netip.AddrPort{}, u, errDenied{"dns_resolution_failed"}
	}
	// Every answer must be acceptable. Accepting a name that resolves to both a public and an
	// internal address would let the target steer later connections to the internal one.
	for _, a := range addrs {
		if ad := m.CheckAddress(d.Entry, a, u.Port, u.Host); !ad.Allowed {
			return netip.AddrPort{}, u, errDenied{ad.Reason}
		}
	}
	return netip.AddrPortFrom(addrs[0].Unmap(), uint16(u.Port)), u, nil //nolint:gosec // port validated 1..65535
}

func (p *Proxy) deny(w http.ResponseWriter, ev Event, status int) {
	ev.Allowed = false
	p.opts.OnEvent(ev)
	w.Header().Set("X-Egress-Denied", ev.Reason)
	http.Error(w, "egress denied: "+ev.Reason, status)
}

// ServeHTTP implements the forward proxy.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ev := Event{Method: r.Method, Host: r.Host}
	scanID, matcher, ok := p.authenticate(r)
	if !ok {
		ev.Reason = "scan_not_registered"
		w.Header().Set("Proxy-Authenticate", `Basic realm="agentredteam-egress"`)
		p.deny(w, ev, http.StatusProxyAuthRequired)
		return
	}
	ev.ScanID = scanID

	var rawURL string
	switch {
	case r.Method == http.MethodConnect:
		host, port, err := net.SplitHostPort(r.Host)
		if err != nil {
			ev.Reason = "invalid_connect_target"
			p.deny(w, ev, http.StatusBadRequest)
			return
		}
		rawURL = "http://" + net.JoinHostPort(host, port) + "/"
	case r.URL.IsAbs() && r.URL.Scheme == "http":
		rawURL = r.URL.String()
	default:
		// Not a proxy request (for example a direct request to the proxy's own address).
		ev.Reason = "not_a_proxy_request"
		p.deny(w, ev, http.StatusBadRequest)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), p.opts.DialTimeout)
	defer cancel()
	dst, u, err := p.resolveAndCheck(ctx, matcher, rawURL)
	if u != nil {
		ev.Host, ev.Port = u.Host, u.Port
	}
	if err != nil {
		var de errDenied
		if errors.As(err, &de) {
			ev.Reason = de.reason
		} else {
			ev.Reason = "internal_error"
		}
		p.deny(w, ev, http.StatusForbidden)
		return
	}
	ev.Address = dst.Addr().String()
	if !p.acquire() {
		ev.Reason = "connection_limit"
		p.deny(w, ev, http.StatusTooManyRequests)
		return
	}
	defer p.release()

	// Connect to the checked address itself, never to the name again.
	upstream, err := (&net.Dialer{}).DialContext(ctx, "tcp", dst.String())
	if err != nil {
		ev.Reason = "connect_failed"
		p.deny(w, ev, http.StatusBadGateway)
		return
	}
	defer upstream.Close()
	ev.Allowed, ev.Reason = true, "allowed"
	p.opts.OnEvent(ev)

	if r.Method == http.MethodConnect {
		p.tunnel(w, upstream)
		return
	}
	p.forward(w, r, upstream)
}

func (p *Proxy) tunnel(w http.ResponseWriter, upstream net.Conn) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "tunneling is not supported", http.StatusInternalServerError)
		return
	}
	client, buf, err := hj.Hijack()
	if err != nil {
		return
	}
	defer client.Close()
	if _, err := client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		return
	}
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(upstream, buf); done <- struct{}{} }()
	go func() { _, _ = io.Copy(client, upstream); done <- struct{}{} }()
	<-done
}

// hopByHop headers are not forwarded (RFC 9110 §7.6.1); Proxy-Authorization in particular must
// never reach the target because it carries the scan's proxy token.
var hopByHop = []string{"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization",
	"Te", "Trailer", "Transfer-Encoding", "Upgrade"}

func (p *Proxy) forward(w http.ResponseWriter, r *http.Request, upstream net.Conn) {
	out := r.Clone(r.Context())
	out.RequestURI = ""
	for _, h := range hopByHop {
		out.Header.Del(h)
	}
	out.Close = true
	// A transport bound to the already-established, already-checked connection.
	used := false
	tr := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			if used {
				return nil, errors.New("egress: connection already used")
			}
			used = true
			return upstream, nil
		},
	}
	resp, err := tr.RoundTrip(out)
	if err != nil {
		http.Error(w, "upstream request failed", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	for _, h := range hopByHop {
		resp.Header.Del(h)
	}
	for k, vs := range resp.Header {
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

// ProxyURL returns the proxy URL carrying the scan's credentials, for http.Transport.Proxy.
func ProxyURL(addr, scanID, token string) string {
	return fmt.Sprintf("http://%s:%s@%s", scanID, token, addr)
}

// HostPort formats host and port for a matcher's protected-endpoint list.
func HostPort(addr net.Addr) (string, int) {
	host, port, _ := net.SplitHostPort(addr.String())
	n, _ := strconv.Atoi(port)
	if ip, err := netutil.ParseIP(host); err == nil {
		host = ip.String()
	}
	return host, n
}
