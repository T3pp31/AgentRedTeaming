// Package netutil provides deterministic host normalization and address classification
// (design §14.5, §14.10).
package netutil

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"

	"golang.org/x/net/idna"
)

var (
	labelRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	// Hosts such as "2130706433", "0x7f.1", "127.1" or "0177.0.0.1" are interpreted as IP addresses by
	// some resolvers and libc. They are rejected unless given as a canonical IP literal.
	numericIshRE = regexp.MustCompile(`^(0x[0-9a-f]*|[0-9]+)(\.(0x[0-9a-f]*|[0-9]*))*$`)

	idnaProfile = idna.New(idna.MapForLookup(), idna.Transitional(false), idna.StrictDomainName(true))

	// ErrHost marks a host that could not be normalized safely; callers must treat it as a deny.
	ErrHost = errors.New("invalid host")
)

// IsNumericIsh reports whether host looks like a non-canonical numeric IP form.
func IsNumericIsh(host string) bool {
	return numericIshRE.MatchString(strings.TrimSuffix(strings.ToLower(host), "."))
}

// NormalizeHostname lowercases, strips one trailing dot, converts IDN to punycode and validates labels.
// It rejects schemes, ports, paths, userinfo, wildcards, percent-encoding and numeric-ish hosts.
func NormalizeHostname(raw string) (string, error) {
	host := strings.TrimSpace(raw)
	if host == "" {
		return "", fmt.Errorf("%w: empty hostname", ErrHost)
	}
	if strings.ContainsAny(host, "/@:?#[]\\ *%") {
		return "", fmt.Errorf("%w: hostname must not contain scheme, port, path, userinfo or wildcard: %q", ErrHost, raw)
	}
	host = strings.TrimSuffix(host, ".")
	if host == "" || strings.HasSuffix(host, ".") {
		return "", fmt.Errorf("%w: %q", ErrHost, raw)
	}
	ascii, err := idnaProfile.ToASCII(host)
	if err != nil {
		return "", fmt.Errorf("%w: invalid IDN hostname %q: %v", ErrHost, raw, err)
	}
	host = strings.ToLower(ascii)
	if len(host) > 253 {
		return "", fmt.Errorf("%w: hostname too long", ErrHost)
	}
	if numericIshRE.MatchString(host) {
		return "", fmt.Errorf("%w: numeric host must be given as an ip entry: %q", ErrHost, raw)
	}
	for _, label := range strings.Split(host, ".") {
		if !labelRE.MatchString(label) {
			return "", fmt.Errorf("%w: invalid label %q in %q", ErrHost, label, raw)
		}
	}
	return host, nil
}

// ParseIP parses an IP literal (optionally bracketed IPv6). Zone identifiers are rejected and
// IPv4-mapped IPv6 addresses are normalized to IPv4.
func ParseIP(raw string) (netip.Addr, error) {
	text := strings.TrimSpace(raw)
	if strings.HasPrefix(text, "[") && strings.HasSuffix(text, "]") {
		text = text[1 : len(text)-1]
	}
	if strings.Contains(text, "%") {
		return netip.Addr{}, fmt.Errorf("%w: IPv6 zone identifiers are not allowed", ErrHost)
	}
	addr, err := netip.ParseAddr(text)
	if err != nil {
		return netip.Addr{}, err
	}
	return addr.Unmap(), nil
}

// NormalizeHost returns a canonical IP string for IP literals, otherwise a normalized hostname.
func NormalizeHost(raw string) (string, error) {
	if ip, err := ParseIP(raw); err == nil {
		return ip.String(), nil
	}
	return NormalizeHostname(raw)
}

// AddressClass classifies an address for the address policy.
type AddressClass string

// Address classes. Only ClassPublic is reachable by default; ClassPrivate and ClassLoopback are
// reachable in lab mode when explicitly in scope; the rest are always forbidden (design §14.10).
const (
	ClassPublic    AddressClass = "public"
	ClassLoopback  AddressClass = "loopback"
	ClassPrivate   AddressClass = "private"
	ClassLinkLocal AddressClass = "link_local" // includes cloud metadata 169.254.169.254
	ClassCGNAT     AddressClass = "cgnat"
	ClassReserved  AddressClass = "reserved"
)

type rule struct {
	prefix netip.Prefix
	class  AddressClass
}

func mustRules(pairs ...string) []rule {
	out := make([]rule, 0, len(pairs)/2)
	for i := 0; i < len(pairs); i += 2 {
		out = append(out, rule{netip.MustParsePrefix(pairs[i]), AddressClass(pairs[i+1])})
	}
	return out
}

var v4Rules = mustRules(
	"127.0.0.0/8", "loopback",
	"10.0.0.0/8", "private",
	"172.16.0.0/12", "private",
	"192.168.0.0/16", "private",
	"169.254.0.0/16", "link_local",
	"100.64.0.0/10", "cgnat",
	"0.0.0.0/8", "reserved",
	"192.0.0.0/24", "reserved",
	"192.0.2.0/24", "reserved",
	"198.18.0.0/15", "reserved",
	"198.51.100.0/24", "reserved",
	"203.0.113.0/24", "reserved",
	"224.0.0.0/4", "reserved",
	"240.0.0.0/4", "reserved",
)

var v6Rules = mustRules(
	"::1/128", "loopback",
	"::/128", "reserved",
	"fc00::/7", "private",
	"fe80::/10", "link_local",
	"64:ff9b::/96", "reserved",
	"64:ff9b:1::/48", "reserved",
	"2001:db8::/32", "reserved",
	"2002::/16", "reserved", // 6to4 can embed private IPv4
	"2001::/32", "reserved", // Teredo
	"ff00::/8", "reserved",
	"::/96", "reserved", // deprecated IPv4-compatible
)

// Classify returns the address class of addr (IPv4-mapped addresses are unmapped first).
func Classify(addr netip.Addr) AddressClass {
	addr = addr.Unmap()
	rules := v6Rules
	if addr.Is4() {
		rules = v4Rules
	}
	for _, r := range rules {
		if r.prefix.Contains(addr) {
			return r.class
		}
	}
	if !addr.IsGlobalUnicast() {
		return ClassReserved
	}
	return ClassPublic
}

// IsLabAddress reports whether addr may be explicitly targeted in lab mode.
func IsLabAddress(addr netip.Addr) bool {
	c := Classify(addr)
	return c == ClassPrivate || c == ClassLoopback
}

// LastAddr returns the last address in prefix p.
func LastAddr(p netip.Prefix) netip.Addr {
	p = p.Masked()
	b := p.Addr().AsSlice()
	bits := p.Bits()
	for i := range b {
		for bit := 0; bit < 8; bit++ {
			if i*8+bit >= bits {
				b[i] |= 0x80 >> bit
			}
		}
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

// PrefixIsLab reports whether every address in p is a lab address.
func PrefixIsLab(p netip.Prefix) bool {
	return IsLabAddress(p.Masked().Addr()) && IsLabAddress(LastAddr(p))
}

// PrefixIsPublic reports whether both ends of p are public addresses.
func PrefixIsPublic(p netip.Prefix) bool {
	return Classify(p.Masked().Addr()) == ClassPublic && Classify(LastAddr(p)) == ClassPublic
}
