package config_test

import (
	"testing"

	"github.com/T3pp31/AgentRedTeaming/internal/config"
)

func TestParseOverridesOnTopOfSafeDefaults(t *testing.T) {
	c, err := config.Parse([]byte(`
scan: {max_workers: 2}
safety: {lab_mode: true, allow_private_networks: true}
egress:
  internal_network_cidrs: ["172.28.0.0/24"]
  docker_host_gateway_addresses: ["192.168.65.254"]
`))
	if err != nil {
		t.Fatal(err)
	}
	if c.Scan.MaxWorkers != 2 || c.Scan.GlobalRateLimitRPS != 2 || !c.Safety.RequireAuthorizationManifest ||
		c.UI.BindHost != "127.0.0.1" || len(c.Egress.InternalNetworkCIDRs) != 1 {
		t.Fatalf("unexpected config: %+v", c)
	}
	if p, err := c.Storage.SQLitePath(); err != nil || p != "./agentredteam.db" {
		t.Fatalf("sqlite path: %q %v", p, err)
	}
}

func TestRejectsInvalidValues(t *testing.T) {
	for _, y := range []string{
		"egress: {internal_network_cidrs: [\"172.28.0.1/24\"]}", // host bits set
		"egress: {internal_network_cidrs: [nope]}",
		"egress: {docker_host_gateway_addresses: [host.docker.internal]}",
		"storage: {database_url: \"postgres://x\"}",
		"llm: {base_url: \"file:///etc/passwd\"}",
		"safety: {authorization_recheck_interval_seconds: 1}",
		"safety: {request_header_name: \"\"}",
		"ui: {port: 0}",
		"scan: {max_workers: 2}\n---\nscan: {max_workers: 3}", // multiple documents
	} {
		if _, err := config.Parse([]byte(y)); err == nil {
			t.Errorf("%q must be rejected", y)
		}
	}
	if _, err := config.Load("/nonexistent/config.yaml"); err == nil {
		t.Error("missing config file must be an error")
	}
}

// A list given in config.yaml replaces the default list; it is not appended to it. Otherwise an
// operator who narrows recon.ports or dns_resolvers would silently keep the defaults as well.
func TestListsReplaceDefaults(t *testing.T) {
	c, err := config.Parse([]byte("recon: {ports: [9000], subdomain_candidates: []}\nsafety: {dns_resolvers: [9.9.9.9, 1.0.0.1]}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Recon.Ports) != 1 || c.Recon.Ports[0] != 9000 || len(c.Recon.SubdomainCandidates) != 0 {
		t.Errorf("recon lists: %+v", c.Recon)
	}
	if len(c.Safety.DNSResolvers) != 2 || c.Safety.DNSResolvers[0] != "9.9.9.9" {
		t.Errorf("dns_resolvers: %v", c.Safety.DNSResolvers)
	}
}
