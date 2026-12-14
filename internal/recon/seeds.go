// Package recon implements low-impact attack surface mapping (design §7 "Recon Worker", §9.1
// phase 1): which hosts answer, what they serve, and which endpoints and assets are visible to an
// ordinary visitor.
//
// Recon only performs payload-free reads through the scope-aware HTTP client. It never signs in,
// never submits forms and never sends test payloads. Everything it fetches is untrusted target
// data: it is parsed as inert bytes and never executed.
package recon

import (
	"net/netip"
	"slices"
	"strconv"

	"github.com/T3pp31/AgentRedTeaming/internal/config"
	"github.com/T3pp31/AgentRedTeaming/internal/enums"
	"github.com/T3pp31/AgentRedTeaming/internal/target"
)

// Seed is one host to probe, with the ports to try.
type Seed struct {
	Host  string
	Ports []int
	// Entry is the label of the scope entry the seed comes from.
	Entry string
	// Guessed marks a subdomain candidate below a wildcard; it may simply not exist.
	Guessed bool
}

// maxCIDRHosts bounds how many addresses of one CIDR entry are probed.
const maxCIDRHosts = 256

// Seeds derives the hosts to probe from the testable scope entries. supporting_only entries are
// never probed. truncated is true when max_hosts cut the list; the caller reports that as a
// coverage gap instead of silently scanning less (design §4.4).
func Seeds(scopeEntries []target.ScopeEntry, cfg config.Recon) (seeds []Seed, truncated bool) {
	seen := map[string]bool{}
	add := func(host string, e target.ScopeEntry, guessed bool) {
		if seen[host] {
			return
		}
		seen[host] = true
		ports := cfg.Ports
		if e.Ports != nil {
			ports = e.Ports
		}
		seeds = append(seeds, Seed{Host: host, Ports: slices.Clone(ports), Entry: e.Label(), Guessed: guessed})
	}
	// Explicit hosts first, so a max_hosts cut-off drops guesses rather than named targets.
	for _, e := range scopeEntries {
		if e.Role == enums.RoleTestable && (e.Type == enums.EntryHostname || e.Type == enums.EntryIP) {
			add(e.Value, e, false)
		}
	}
	for _, e := range scopeEntries {
		if e.Role != enums.RoleTestable || e.Type != enums.EntryCIDR {
			continue
		}
		p, err := netip.ParsePrefix(e.Value)
		if err != nil {
			continue
		}
		n := 0
		for a := p.Masked().Addr(); p.Contains(a) && n < maxCIDRHosts; a = a.Next() {
			add(a.String(), e, false)
			n++
		}
		if p.Addr().BitLen()-p.Bits() > 8 { // more addresses than maxCIDRHosts
			truncated = true
		}
	}
	for _, e := range scopeEntries {
		if e.Role != enums.RoleTestable || e.Type != enums.EntryWildcard {
			continue
		}
		for _, label := range cfg.SubdomainCandidates {
			add(label+"."+e.WildcardBase(), e, true)
		}
	}
	if len(seeds) > cfg.MaxHosts {
		seeds, truncated = seeds[:cfg.MaxHosts], true
	}
	return seeds, truncated
}

// schemesFor guesses the scheme from the port; both are tried only for unusual ports.
func schemesFor(port int) []string {
	switch port {
	case 443, 8443:
		return []string{"https"}
	case 80, 8080:
		return []string{"http"}
	}
	return []string{"http", "https"}
}

func origin(scheme, host string, port int) string {
	h := host
	if a, err := netip.ParseAddr(host); err == nil && a.Is6() {
		h = "[" + host + "]"
	}
	if (scheme == "http" && port == 80) || (scheme == "https" && port == 443) {
		return scheme + "://" + h
	}
	return scheme + "://" + h + ":" + strconv.Itoa(port)
}
