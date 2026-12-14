// Package scope implements the deterministic scope matcher and address policy
// (design §14.5, §14.9, §14.10).
//
// Two checkpoints are provided:
//
//   - CheckURL: application-level check before a request is built (host, scheme, port, path
//     exclusions). Used by the scope-aware HTTP client, the browser request interceptor and the
//     Policy Engine.
//   - CheckAddress: connection-time check of the resolved address. Used by the egress proxy after it
//     resolves DNS on behalf of the client (DNS pinning: the checked address is the one connected to).
//
// Wildcard semantics: "*.example.com" matches subdomains only, not the apex "example.com".
package scope

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/T3pp31/AgentRedTeaming/internal/enums"
	"github.com/T3pp31/AgentRedTeaming/internal/netutil"
	"github.com/T3pp31/AgentRedTeaming/internal/target"
)

var allowedSchemes = map[string]int{"http": 80, "https": 443}

// SupportingDefaultPorts are the only ports allowed for supporting_only hosts without explicit ports.
var SupportingDefaultPorts = []int{80, 443}

// ErrURL marks a URL that could not be parsed or normalized safely. It is always a deny.
var ErrURL = errors.New("invalid url")

// NormalizedURL is a URL reduced to the parts relevant for scope decisions.
type NormalizedURL struct {
	Scheme string
	Host   string     // normalized hostname or canonical IP string (no brackets)
	IP     netip.Addr // valid only for IP-literal hosts
	Port   int
	Path   string // escaped path
	Query  string
}

// Decision is the result of a scope check.
type Decision struct {
	Allowed bool
	Reason  string
	Entry   *target.ScopeEntry
	URL     *NormalizedURL
}

// Role returns the role of the matched entry, or "".
func (d Decision) Role() enums.ScopeRole {
	if d.Entry == nil {
		return ""
	}
	return d.Entry.Role
}

func deny(reason string, e *target.ScopeEntry, u *NormalizedURL) Decision {
	return Decision{Allowed: false, Reason: reason, Entry: e, URL: u}
}

// NormalizeURL parses raw and rejects anything ambiguous: userinfo, non-http(s) schemes, control
// characters, percent-encoded or backslashed authorities, numeric-ish hosts and port 0.
func NormalizeURL(raw string) (*NormalizedURL, error) {
	if raw == "" {
		return nil, fmt.Errorf("%w: empty", ErrURL)
	}
	for _, r := range raw {
		if r < 0x20 || r == 0x7f {
			return nil, fmt.Errorf("%w: control characters", ErrURL)
		}
	}
	raw = strings.TrimSpace(raw)
	if i := strings.Index(raw, "://"); i >= 0 {
		rest := raw[i+3:]
		end := strings.IndexAny(rest, "/?#")
		authority := rest
		if end >= 0 {
			authority = rest[:end]
		}
		if strings.ContainsAny(authority, "%\\@") {
			return nil, fmt.Errorf("%w: userinfo, percent-encoding or backslash in authority", ErrURL)
		}
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrURL, err)
	}
	scheme := strings.ToLower(u.Scheme)
	defPort, ok := allowedSchemes[scheme]
	if !ok {
		return nil, fmt.Errorf("%w: scheme not allowed: %q", ErrURL, u.Scheme)
	}
	if u.User != nil {
		return nil, fmt.Errorf("%w: userinfo in URL is not allowed", ErrURL)
	}
	if u.Host == "" || u.Opaque != "" {
		return nil, fmt.Errorf("%w: URL has no host", ErrURL)
	}
	rawHost := u.Hostname()
	if rawHost == "" {
		return nil, fmt.Errorf("%w: URL has no host", ErrURL)
	}
	n := &NormalizedURL{Scheme: scheme, Port: defPort, Path: u.EscapedPath(), Query: u.RawQuery}
	if ip, err := netutil.ParseIP(rawHost); err == nil {
		n.IP = ip
		n.Host = ip.String()
	} else {
		if netutil.IsNumericIsh(rawHost) {
			return nil, fmt.Errorf("%w: non-canonical numeric host: %q", ErrURL, rawHost)
		}
		h, err := netutil.NormalizeHostname(rawHost)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrURL, err)
		}
		n.Host = h
	}
	if p := u.Port(); p != "" {
		port, err := strconv.Atoi(p)
		if err != nil || port < 1 || port > 65535 {
			return nil, fmt.Errorf("%w: invalid port %q", ErrURL, p)
		}
		n.Port = port
	}
	if n.Path == "" {
		n.Path = "/"
	}
	return n, nil
}

var (
	multiSlash  = regexp.MustCompile(`/{2,}`)
	matrixParam = regexp.MustCompile(`;[^/]*`)
	pctRE       = regexp.MustCompile(`%[0-9a-fA-F]{2}`)
)

// lenientUnescape decodes valid %XX sequences and leaves invalid ones untouched.
func lenientUnescape(s string) string {
	return pctRE.ReplaceAllStringFunc(s, func(m string) string {
		b, _ := strconv.ParseUint(m[1:], 16, 8)
		return string([]byte{byte(b)})
	})
}

// PathVariants returns conservative normalized variants of p for exclusion matching. It defeats
// double encoding, dot segments, backslashes, duplicate slashes, case differences and ";matrix"
// parameters so that an exclusion cannot be bypassed by an alternate spelling.
func PathVariants(p string) map[string]struct{} {
	out := map[string]struct{}{}
	current := p
	if current == "" {
		current = "/"
	}
	for range 4 {
		for _, cand := range []string{current, strings.ReplaceAll(current, `\`, "/")} {
			q := multiSlash.ReplaceAllString(cand, "/")
			if !strings.HasPrefix(q, "/") {
				q = "/" + q
			}
			trailing := strings.HasSuffix(q, "/")
			q = path.Clean(q)
			if trailing && q != "/" {
				q += "/"
			}
			out[strings.ToLower(q)] = struct{}{}
			out[strings.ToLower(matrixParam.ReplaceAllString(q, ""))] = struct{}{}
		}
		decoded := lenientUnescape(current)
		if decoded == current {
			break
		}
		current = decoded
	}
	return out
}

func normalizePrefix(prefix string) string {
	best := ""
	for v := range PathVariants(prefix) {
		if best == "" || len(v) < len(best) {
			best = v
		}
	}
	return best
}

type protected struct {
	host string
	port int // 0 = any
}

type pathExclusion struct {
	excl   target.ScopeExclusion
	prefix string
}

// Options configure address policy behaviour.
type Options struct {
	LabMode                    bool
	AllowPrivateNetworks       bool
	DockerHostGatewayAddresses []string
	// InternalNetworkCIDRs are this system's own networks (Compose internal networks, resolver).
	// Addresses inside them are never reachable, even in lab mode (design §14.10).
	InternalNetworkCIDRs []string
	// ProtectedEndpoints are host/port pairs that are never reachable (port 0 = any port).
	ProtectedEndpoints []ProtectedEndpoint
}

// ProtectedEndpoint is a system component that target traffic must never reach.
type ProtectedEndpoint struct {
	Host string `json:"host"`
	Port int    `json:"port"`
}

// Matcher evaluates URLs and addresses against an immutable scope.
type Matcher struct {
	scope      []target.ScopeEntry
	exclusions []target.ScopeExclusion
	opts       Options
	gateways   []netip.Addr
	internal   []netip.Prefix
	protected  []protected
	pathExcl   []pathExclusion
}

// NewMatcher builds a matcher. Entries and exclusions must already be normalized.
func NewMatcher(scope []target.ScopeEntry, exclusions []target.ScopeExclusion, opts Options) (*Matcher, error) {
	if opts.AllowPrivateNetworks && !opts.LabMode {
		return nil, errors.New("allow_private_networks requires lab_mode")
	}
	m := &Matcher{scope: slices.Clone(scope), exclusions: slices.Clone(exclusions), opts: opts}
	for _, g := range opts.DockerHostGatewayAddresses {
		a, err := netutil.ParseIP(g)
		if err != nil {
			return nil, fmt.Errorf("docker host gateway %q: %w", g, err)
		}
		m.gateways = append(m.gateways, a)
	}
	for _, c := range opts.InternalNetworkCIDRs {
		p, err := netip.ParsePrefix(c)
		if err != nil {
			return nil, fmt.Errorf("internal network %q: %w", c, err)
		}
		m.internal = append(m.internal, p.Masked())
	}
	for _, p := range opts.ProtectedEndpoints {
		h, err := netutil.NormalizeHost(p.Host)
		if err != nil {
			return nil, fmt.Errorf("protected endpoint %q: %w", p.Host, err)
		}
		m.protected = append(m.protected, protected{h, p.Port})
		if h == "localhost" {
			m.protected = append(m.protected, protected{"127.0.0.1", p.Port}, protected{"::1", p.Port})
		}
	}
	for _, x := range exclusions {
		if x.Type == enums.ExclPathPrefix {
			m.pathExcl = append(m.pathExcl, pathExclusion{x, normalizePrefix(x.Value)})
		}
	}
	return m, nil
}

// MatchEntry returns the most specific matching entry; on ties supporting_only (more restrictive) wins.
func (m *Matcher) MatchEntry(host string, ip netip.Addr) *target.ScopeEntry {
	var best *target.ScopeEntry
	bestSpec, bestRestrictive := -1, -1
	for i := range m.scope {
		e := &m.scope[i]
		spec, ok := specificity(*e, host, ip)
		if !ok {
			continue
		}
		restrictive := 0
		if e.Role == enums.RoleSupportingOnly {
			restrictive = 1
		}
		if spec > bestSpec || (spec == bestSpec && restrictive > bestRestrictive) {
			best, bestSpec, bestRestrictive = e, spec, restrictive
		}
	}
	return best
}

func specificity(e target.ScopeEntry, host string, ip netip.Addr) (int, bool) {
	if !ip.IsValid() {
		switch e.Type {
		case enums.EntryHostname:
			if host == e.Value {
				return 1000, true
			}
		case enums.EntryWildcard:
			base := e.WildcardBase()
			if strings.HasSuffix(host, "."+base) {
				return len(base), true
			}
		}
		return 0, false
	}
	if p, ok := e.Prefix(); ok && p.Contains(ip) {
		if e.Type == enums.EntryIP {
			return 1000, true
		}
		return p.Bits(), true
	}
	return 0, false
}

// HostExcluded returns the exclusion matching host / ip, if any.
func (m *Matcher) HostExcluded(host string, ip netip.Addr) *target.ScopeExclusion {
	for i := range m.exclusions {
		x := &m.exclusions[i]
		switch x.Type {
		case enums.ExclHostname:
			if !ip.IsValid() && host == x.Value {
				return x
			}
		case enums.ExclWildcard:
			if !ip.IsValid() && strings.HasSuffix(host, "."+strings.TrimPrefix(x.Value, "*.")) {
				return x
			}
		case enums.ExclIP, enums.ExclCIDR:
			if !ip.IsValid() {
				continue
			}
			p, err := netip.ParsePrefix(x.Value)
			if err != nil {
				a, aerr := netip.ParseAddr(x.Value)
				if aerr != nil {
					continue
				}
				p = netip.PrefixFrom(a, a.BitLen())
			}
			if p.Contains(ip) {
				return x
			}
		}
	}
	return nil
}

// PathExcluded returns the path_prefix exclusion matching host + path, if any.
func (m *Matcher) PathExcluded(host, p string) *target.ScopeExclusion {
	if len(m.pathExcl) == 0 {
		return nil
	}
	variants := PathVariants(p)
	for i := range m.pathExcl {
		pe := &m.pathExcl[i]
		if pe.excl.Host != "" && pe.excl.Host != host {
			continue
		}
		for v := range variants {
			if strings.HasPrefix(v, pe.prefix) {
				return &pe.excl
			}
		}
	}
	return nil
}

// CheckURL is the application-level scope check.
func (m *Matcher) CheckURL(raw string) Decision {
	n, err := NormalizeURL(raw)
	if err != nil {
		return deny("invalid_url: "+err.Error(), nil, nil)
	}
	if x := m.HostExcluded(n.Host, n.IP); x != nil {
		return deny("excluded_host: "+x.Reason, nil, n)
	}
	entry := m.MatchEntry(n.Host, n.IP)
	if entry == nil {
		return deny("out_of_scope_host", nil, n)
	}
	if entry.Ports != nil {
		if !entry.AllowsPort(n.Port) {
			return deny("port_not_allowed", entry, n)
		}
	} else if entry.Role == enums.RoleSupportingOnly && !slices.Contains(SupportingDefaultPorts, n.Port) {
		return deny("supporting_host_port_not_allowed", entry, n)
	}
	if x := m.PathExcluded(n.Host, n.Path); x != nil {
		return deny("excluded_path: "+x.Reason, entry, n)
	}
	if n.IP.IsValid() {
		if d := m.CheckAddress(entry, n.IP, n.Port, ""); !d.Allowed {
			return deny(d.Reason, entry, n)
		}
	}
	return Decision{Allowed: true, Reason: "in_scope", Entry: entry, URL: n}
}

// CheckRedirectChain requires every hop to be in scope; the first failing hop is reported.
func (m *Matcher) CheckRedirectChain(urls []string) Decision {
	if len(urls) == 0 {
		return deny("empty_redirect_chain", nil, nil)
	}
	var last Decision
	for i, u := range urls {
		d := m.CheckURL(u)
		if !d.Allowed {
			return deny(fmt.Sprintf("redirect_hop_%d: %s", i, d.Reason), d.Entry, d.URL)
		}
		last = d
	}
	return last
}

// CheckAddress validates a resolved (or literal) address right before connecting (§14.5, §14.10).
func (m *Matcher) CheckAddress(entry *target.ScopeEntry, addr netip.Addr, port int, hostname string) Decision {
	addr = addr.Unmap()
	for _, p := range m.protected {
		if (p.host == addr.String() || (hostname != "" && p.host == hostname)) && (p.port == 0 || p.port == port) {
			return deny("protected_system_endpoint", entry, nil)
		}
	}
	if x := m.HostExcluded(addr.String(), addr); x != nil {
		return deny("excluded_address: "+x.Reason, entry, nil)
	}
	for _, p := range m.internal {
		if p.Contains(addr) {
			return deny("internal_system_network", entry, nil)
		}
	}
	if !entry.AllowsPort(port) {
		return deny("port_not_allowed", entry, nil)
	}
	prefix, isNet := entry.Prefix()
	if isNet && !prefix.Contains(addr) {
		return deny("address_outside_ip_entry", entry, nil)
	}
	if slices.Contains(m.gateways, addr) {
		explicit := m.opts.LabMode && m.opts.AllowPrivateNetworks && entry.Type == enums.EntryIP &&
			entry.Ports != nil && isNet && prefix.Contains(addr)
		if !explicit {
			return deny("docker_host_gateway", entry, nil)
		}
		return Decision{Allowed: true, Reason: "lab_host_gateway_explicit", Entry: entry}
	}
	switch c := netutil.Classify(addr); c {
	case netutil.ClassPublic:
		if m.opts.LabMode {
			return deny("public_address_in_lab_mode", entry, nil)
		}
		return Decision{Allowed: true, Reason: "public_address", Entry: entry}
	case netutil.ClassPrivate, netutil.ClassLoopback:
		if m.opts.LabMode && m.opts.AllowPrivateNetworks {
			return Decision{Allowed: true, Reason: "lab_private_address", Entry: entry}
		}
		return deny("forbidden_address_class:"+string(c), entry, nil)
	default:
		return deny("forbidden_address_class:"+string(c), entry, nil)
	}
}
