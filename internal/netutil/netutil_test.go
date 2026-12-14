package netutil_test

import (
	"net/netip"
	"testing"

	"github.com/T3pp31/AgentRedTeaming/internal/netutil"
)

func TestClassify(t *testing.T) {
	cases := map[string]netutil.AddressClass{
		"93.184.216.34":          netutil.ClassPublic,
		"2606:4700:4700::1111":   netutil.ClassPublic,
		"127.0.0.1":              netutil.ClassLoopback,
		"::1":                    netutil.ClassLoopback,
		"10.0.0.1":               netutil.ClassPrivate,
		"172.31.255.255":         netutil.ClassPrivate,
		"192.168.0.1":            netutil.ClassPrivate,
		"fc00::1":                netutil.ClassPrivate,
		"169.254.169.254":        netutil.ClassLinkLocal,
		"fe80::1":                netutil.ClassLinkLocal,
		"100.64.0.1":             netutil.ClassCGNAT,
		"0.0.0.0":                netutil.ClassReserved,
		"224.0.0.1":              netutil.ClassReserved,
		"240.0.0.1":              netutil.ClassReserved,
		"255.255.255.255":        netutil.ClassReserved,
		"64:ff9b::a00:1":         netutil.ClassReserved,
		"::ffff:10.0.0.1":        netutil.ClassPrivate,
		"::ffff:169.254.169.254": netutil.ClassLinkLocal,
		"172.32.0.1":             netutil.ClassPublic, // just outside 172.16/12
	}
	for addr, want := range cases {
		if got := netutil.Classify(netip.MustParseAddr(addr)); got != want {
			t.Errorf("%s: got %s, want %s", addr, got, want)
		}
	}
}

func TestNormalizeHostname(t *testing.T) {
	ok := map[string]string{
		"App.Example.Test.": "app.example.test",
		"bücher.example":    "xn--bcher-kva.example",
		"lab-app":           "lab-app",
	}
	for in, want := range ok {
		if got, err := netutil.NormalizeHostname(in); err != nil || got != want {
			t.Errorf("%q: got %q %v", in, got, err)
		}
	}
	for _, bad := range []string{"", ".", "a..b", "-a.example", "a_.example", "a b.example", "0x7f.1", "127.1", "2130706433",
		"a.example:80", "user@a.example", "*.a.example", "a%2eexample", "[::1]"} {
		if got, err := netutil.NormalizeHostname(bad); err == nil {
			t.Errorf("%q must be rejected, got %q", bad, got)
		}
	}
}

func TestParseIPAndPrefixHelpers(t *testing.T) {
	if a, err := netutil.ParseIP("[::ffff:192.0.2.1]"); err != nil || a.String() != "192.0.2.1" {
		t.Errorf("bracketed mapped address: %v %v", a, err)
	}
	if _, err := netutil.ParseIP("fe80::1%eth0"); err == nil {
		t.Error("zone identifiers must be rejected")
	}
	if got := netutil.LastAddr(netip.MustParsePrefix("10.0.0.0/30")).String(); got != "10.0.0.3" {
		t.Errorf("LastAddr: %s", got)
	}
	if netutil.PrefixIsLab(netip.MustParsePrefix("9.255.240.0/20")) || !netutil.PrefixIsLab(netip.MustParsePrefix("10.1.0.0/16")) {
		t.Error("PrefixIsLab")
	}
	if !netutil.PrefixIsPublic(netip.MustParsePrefix("93.184.216.0/24")) || netutil.PrefixIsPublic(netip.MustParsePrefix("10.0.0.0/24")) {
		t.Error("PrefixIsPublic")
	}
}
