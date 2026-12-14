// Package authz verifies authorization before and during a scan (design §14.8).
//
//   - Public hostname / wildcard: manifest + DNS TXT record "_agentredteam-verify.<domain>".
//   - Public IP / CIDR: manifest + ownership evidence recorded in the manifest.
//   - Lab (private / loopback) scope: safety.lab_mode + manifest.
//
// Verification runs at scan start, at resume, at every scheduled / diff scan, and periodically while
// a scan runs (Monitor). These checks raise friction and leave evidence; they cannot prevent a user
// from modifying the OSS code (design §4.4).
package authz

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"slices"
	"sort"
	"time"

	"github.com/T3pp31/AgentRedTeaming/internal/config"
	"github.com/T3pp31/AgentRedTeaming/internal/enums"
	"github.com/T3pp31/AgentRedTeaming/internal/netutil"
	"github.com/T3pp31/AgentRedTeaming/internal/target"
)

// The verification record is "_agentredteam-verify.<domain> TXT agentredteam-verify=<token>"
// (design §14.8).
const (
	DNSTXTLabel       = "_agentredteam-verify"
	DNSTXTValuePrefix = "agentredteam-verify="
	// MinResolvers is the minimum number of distinct resolvers that must agree on the TXT
	// record (design §14.8: "複数の resolver で確認").
	MinResolvers = 2
)

// ErrLookupFailed signals a resolver failure (as opposed to a missing record).
var ErrLookupFailed = errors.New("dns lookup failed")

// TXTResolver looks up TXT records. It returns an empty slice for NXDOMAIN / no record and an error
// wrapping ErrLookupFailed when the lookup itself failed.
type TXTResolver interface {
	Name() string
	LookupTXT(ctx context.Context, name string) ([]string, error)
}

// NetResolver queries one explicit nameserver. It runs in the control plane only.
type NetResolver struct {
	server string
	r      *net.Resolver
}

// NewNetResolver builds a resolver for "ip" or "ip:port".
func NewNetResolver(server string) *NetResolver {
	addr := server
	if _, _, err := net.SplitHostPort(server); err != nil {
		addr = net.JoinHostPort(server, "53")
	}
	d := &net.Dialer{Timeout: 5 * time.Second}
	return &NetResolver{
		server: addr,
		r: &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return d.DialContext(ctx, network, addr)
			},
		},
	}
}

// Name returns the nameserver address; it identifies the resolver in audit records.
func (n *NetResolver) Name() string { return n.server }

// LookupTXT implements TXTResolver. Only a definitive "not found" is an empty result; every other
// failure is ErrLookupFailed so that verification fails closed.
func (n *NetResolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	vals, err := n.r.LookupTXT(ctx, name)
	if err != nil {
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
			return []string{}, nil
		}
		return nil, fmt.Errorf("%w: %v", ErrLookupFailed, err)
	}
	return vals, nil
}

// IssueToken returns a random nonce to publish as a TXT record for (target, scope_hash).
func IssueToken() (string, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// RecordName returns the TXT record name to publish for domain.
func RecordName(domain string) string { return DNSTXTLabel + "." + domain }

// ExpectedTXTValue returns the TXT record value that proves control of the domain for token.
func ExpectedTXTValue(token string) string { return DNSTXTValuePrefix + token }

// VerificationDomains returns every testable hostname / wildcard base that needs a TXT record.
func VerificationDomains(t *target.Target) []string {
	set := map[string]struct{}{}
	for _, e := range t.Scope {
		if e.Role != enums.RoleTestable {
			continue
		}
		switch e.Type {
		case enums.EntryHostname:
			set[e.Value] = struct{}{}
		case enums.EntryWildcard:
			set[e.WildcardBase()] = struct{}{}
		}
	}
	out := make([]string, 0, len(set))
	for d := range set {
		out = append(out, d)
	}
	sort.Strings(out)
	return out
}

// DNSStatus is the outcome of one domain check across all resolvers.
type DNSStatus string

// DNSVerified means every resolver returned the expected value. DNSMissing and DNSLookupFailed
// both fail verification.
const (
	DNSVerified     DNSStatus = "verified"
	DNSMissing      DNSStatus = "missing"
	DNSLookupFailed DNSStatus = "lookup_failed"
)

// DNSCheck records what each resolver answered, for the audit log (design §14.8).
type DNSCheck struct {
	Domain    string              `json:"domain"`
	Record    string              `json:"record"`
	Status    DNSStatus           `json:"status"`
	Resolvers map[string][]string `json:"resolvers"` // nil value = lookup failed
}

// Result is the outcome of a verification; it is recorded as an audit event.
type Result struct {
	OK           bool       `json:"ok"`
	CheckedAt    time.Time  `json:"checked_at"`
	Errors       []string   `json:"errors"`
	Warnings     []string   `json:"warnings"`
	SelfAttested bool       `json:"self_attested"`
	Expired      bool       `json:"expired"`
	ManifestHash string     `json:"manifest_hash,omitempty"`
	ScopeHash    string     `json:"scope_hash"`
	DNSChecks    []DNSCheck `json:"dns_checks"`
}

// Input bundles everything Verify needs.
type Input struct {
	Target       *target.Target
	Manifest     *target.Manifest // nil if absent
	ManifestHash string
	Config       config.Config
	Mode         enums.ScanMode
	Resolvers    []TXTResolver
	DNSToken     string
}

func distinctResolvers(rs []TXTResolver) int {
	seen := map[string]struct{}{}
	for _, r := range rs {
		seen[r.Name()] = struct{}{}
	}
	return len(seen)
}

func checkDNS(ctx context.Context, domain, token string, resolvers []TXTResolver) DNSCheck {
	record := RecordName(domain)
	expected := ExpectedTXTValue(token)
	c := DNSCheck{Domain: domain, Record: record, Status: DNSVerified, Resolvers: map[string][]string{}}
	for _, r := range resolvers {
		vals, err := r.LookupTXT(ctx, record)
		if err != nil {
			c.Resolvers[r.Name()] = nil
			if c.Status == DNSVerified {
				c.Status = DNSLookupFailed
			}
			continue
		}
		c.Resolvers[r.Name()] = vals
		if !slices.Contains(vals, expected) {
			c.Status = DNSMissing
		}
	}
	return c
}

func coveredByEvidence(e target.ScopeEntry, m *target.Manifest) bool {
	p, ok := e.Prefix()
	if !ok {
		return false
	}
	for _, ev := range m.IPOwnershipEvidence {
		evp, err := ev.Prefix()
		if err != nil {
			continue
		}
		if evp.Addr().BitLen() == p.Addr().BitLen() && evp.Bits() <= p.Bits() && evp.Contains(p.Addr()) {
			return true
		}
	}
	return false
}

// Verify runs all authorization checks at time now. It never returns OK on lookup failures (fail closed).
func Verify(ctx context.Context, in Input, now time.Time) Result {
	res := Result{CheckedAt: now.UTC(), ManifestHash: in.ManifestHash, ScopeHash: in.Target.ScopeHash(),
		Errors: []string{}, Warnings: []string{}, DNSChecks: []DNSCheck{}}
	errf := func(format string, a ...any) { res.Errors = append(res.Errors, fmt.Sprintf(format, a...)) }
	warnf := func(format string, a ...any) { res.Warnings = append(res.Warnings, fmt.Sprintf(format, a...)) }

	m := in.Manifest
	if m == nil {
		errf("authorization manifest is required")
		return res
	}
	safety := in.Config.Safety
	res.SelfAttested = m.SelfAttested()
	if res.SelfAttested {
		warnf("self-attested manifest: approver is the same person as requested_by")
	}
	if m.Target != in.Target.Target.Name {
		errf("manifest target %q does not match %q", m.Target, in.Target.Target.Name)
	}
	if now.Before(m.ValidFrom.Time) {
		errf("authorization window has not started")
	}
	if !now.Before(m.ValidUntil.Time) {
		res.Expired = true
		errf("authorization manifest has expired")
	}
	if !slices.Contains(m.AllowedModes, in.Mode) {
		errf("scan mode %q is not allowed by the manifest", in.Mode)
	}
	if m.ScopeHash != res.ScopeHash {
		errf("manifest scope_hash does not match the current target scope")
	}
	if in.Config.Scan.GlobalRateLimitRPS > m.MaxRateLimitRPS {
		errf("scan.global_rate_limit_rps exceeds manifest max_rate_limit_rps")
	}
	if safety.AllowStateChangingTests && !m.AllowStateChangingTests {
		warnf("state-changing tests enabled in config but not allowed by manifest; disabled")
	}

	if safety.LabMode {
		if !in.Target.IsAllLab() {
			errf("lab_mode requires every ip/cidr entry to be private/loopback and no wildcard entries")
		}
		if in.Target.Target.Environment != enums.EnvLab {
			warnf("lab_mode is enabled but target.environment is not 'lab'")
		}
	} else {
		for _, e := range in.Target.Scope {
			if p, ok := e.Prefix(); ok && !netutil.PrefixIsPublic(p) {
				errf("non-public scope entry %s requires lab_mode", e.Value)
			}
		}
		for _, e := range in.Target.PublicIPEntries() {
			if e.Role == enums.RoleTestable && !coveredByEvidence(e, m) {
				errf("public ip/cidr entry %s has no ownership evidence in the manifest", e.Value)
			}
		}
		if safety.RequireDNSTXTVerification {
			domains := VerificationDomains(in.Target)
			switch {
			case len(domains) == 0:
			case distinctResolvers(in.Resolvers) < MinResolvers:
				errf("DNS TXT verification requires at least %d distinct resolvers", MinResolvers)
			case in.DNSToken == "":
				errf("DNS TXT verification token has not been issued for this target")
			default:
				for _, d := range domains {
					c := checkDNS(ctx, d, in.DNSToken, in.Resolvers)
					res.DNSChecks = append(res.DNSChecks, c)
					if c.Status != DNSVerified {
						errf("DNS TXT verification %s for %s", c.Status, d)
					}
				}
			}
		}
	}
	res.OK = len(res.Errors) == 0
	return res
}

// MonitorAction is what the orchestrator must do after a periodic re-check.
type MonitorAction string

// MonitorContinue keeps the scan running; MonitorPause stops dispatch and revokes egress.
const (
	MonitorContinue MonitorAction = "continue"
	MonitorPause    MonitorAction = "pause"
)

// RecheckOutcome is the result of Monitor.Recheck. Resumable is false once the authorization has
// expired: such a scan needs a new manifest and cannot simply be resumed.
type RecheckOutcome struct {
	Action    MonitorAction
	Resumable bool
	Result    Result
}

// Monitor re-verifies authorization while a scan runs. Expiry yields a non-resumable pause (§14.8).
type Monitor struct{ in Input }

// NewMonitor returns a Monitor that re-runs Verify with in.
func NewMonitor(in Input) *Monitor { return &Monitor{in: in} }

// Recheck verifies authorization at time now and says whether to continue or pause.
func (m *Monitor) Recheck(ctx context.Context, now time.Time) RecheckOutcome {
	r := Verify(ctx, m.in, now)
	if r.OK {
		return RecheckOutcome{MonitorContinue, true, r}
	}
	return RecheckOutcome{MonitorPause, !r.Expired, r}
}
