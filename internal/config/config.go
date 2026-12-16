// Package config loads config.yaml (design §13.3). Environment-dependent values live in config,
// secrets in .env.local / OS keyring. Unsafe values are rejected rather than silently accepted.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/T3pp31/AgentRedTeaming/internal/enums"
	"github.com/T3pp31/AgentRedTeaming/internal/netutil"
)

// Hard ceilings applied regardless of configuration (safe defaults, design §12.3).
const (
	MaxWorkersCeiling   = 32
	MaxGlobalRPSCeiling = 50.0
)

// LLM configures the OpenAI-compatible endpoint and model profiles (design §8). The API key itself
// is read from the environment variable named by APIKeyEnv, never from this file.
type LLM struct {
	Provider        string  `yaml:"provider"`
	BaseURL         string  `yaml:"base_url"`
	PlannerModel    string  `yaml:"planner_model"`
	ExplorerModel   string  `yaml:"explorer_model"`
	VerifierModel   string  `yaml:"verifier_model"`
	ReporterModel   string  `yaml:"reporter_model"`
	EmbedderModel   string  `yaml:"embedder_model"`
	TimeoutSeconds  int     `yaml:"timeout_seconds"`
	MaxOutputTokens int     `yaml:"max_output_tokens"`
	Temperature     float64 `yaml:"temperature"`
	APIKeyEnv       string  `yaml:"api_key_env"`
	// MaxStructuredRetries is how often a structured request is repaired after invalid output
	// before the caller falls back to deterministic behaviour (design §8.2, §8.3).
	MaxStructuredRetries int `yaml:"max_structured_retries"`
	// MaxPromptChars bounds the size of one request so target data cannot exhaust the context.
	MaxPromptChars int `yaml:"max_prompt_chars"`
	// AllowExternalEndpoint must be set explicitly to send prompts (which contain target data) to
	// an endpoint that is not local (design §5 "Local-first").
	AllowExternalEndpoint bool `yaml:"allow_external_endpoint"`
}

// Scan holds scan defaults and rate limits; values above the hard ceilings are rejected.
type Scan struct {
	DefaultMode           enums.ScanMode `yaml:"default_mode"`
	MaxWorkers            int            `yaml:"max_workers"`
	GlobalRateLimitRPS    float64        `yaml:"global_rate_limit_rps"`
	PerHostRateLimitRPS   float64        `yaml:"per_host_rate_limit_rps"`
	RequestTimeoutSeconds int            `yaml:"request_timeout_seconds"`
	ArtifactDir           string         `yaml:"artifact_dir"`
}

// UI configures the local Web UI. It binds to loopback unless exposure is explicitly enabled (§14.6).
type UI struct {
	Enabled         bool   `yaml:"enabled"`
	BindHost        string `yaml:"bind_host"`
	Port            int    `yaml:"port"`
	ExposeToNetwork bool   `yaml:"expose_to_network"`
	// AttackMapMaxEndpoints bounds the endpoint nodes rendered in the ER-style attack surface map.
	AttackMapMaxEndpoints int `yaml:"attack_map_max_endpoints"`
	// PublishedLocally states that the UI runs in a container whose port is published on the
	// host's loopback interface only (Docker Compose "127.0.0.1:8765:8765"). The listener then has
	// to bind all interfaces inside the container, but it is not reachable from other machines.
	PublishedLocally bool `yaml:"published_locally"`
}

// Safety holds the guardrail switches (design §14). Every default is the safe choice.
type Safety struct {
	RequireAuthorizationManifest        bool   `yaml:"require_authorization_manifest"`
	RequireDNSTXTVerification           bool   `yaml:"require_dns_txt_verification"`
	LabMode                             bool   `yaml:"lab_mode"`
	AllowPrivateNetworks                bool   `yaml:"allow_private_networks"`
	AllowStateChangingTests             bool   `yaml:"allow_state_changing_tests"`
	PauseOnPolicyViolation              bool   `yaml:"pause_on_policy_violation"`
	RequestHeaderName                   string `yaml:"request_header_name"`
	AuthorizationRecheckIntervalSeconds int    `yaml:"authorization_recheck_interval_seconds"`
	// DNSResolvers are the resolvers ("ip" or "ip:port") the control plane queries for DNS TXT
	// verification. At least two distinct resolvers must agree (design §14.8).
	DNSResolvers []string `yaml:"dns_resolvers"`
}

// ProtectedEndpoint is a system component that target traffic must never reach, even in lab mode.
type ProtectedEndpoint struct {
	Host string `yaml:"host"`
	Port int    `yaml:"port"` // 0 = any port
}

// Egress configures the egress proxy and the addresses target traffic must never reach (§14.9-§14.11).
type Egress struct {
	ProxyURL                   string   `yaml:"proxy_url"`
	ResolveDNSAtProxy          bool     `yaml:"resolve_dns_at_proxy"`
	TLSInterception            bool     `yaml:"tls_interception"`
	DisableQUIC                bool     `yaml:"disable_quic"`
	DockerHostGatewayAddresses []string `yaml:"docker_host_gateway_addresses"`
	// InternalNetworkCIDRs are the networks of this system's own containers (control-net, scan-net,
	// llm-net, resolver). Target traffic never reaches them, even in lab mode (design §14.10).
	InternalNetworkCIDRs []string            `yaml:"internal_network_cidrs"`
	ProtectedEndpoints   []ProtectedEndpoint `yaml:"protected_endpoints"`
	// EmbeddedDevProxy runs the egress proxy inside the application process instead of using
	// ProxyURL. All scope and address checks still apply, but there is no container-level network
	// isolation behind them. It is the explicit developer override that design §17.3 requires for
	// running a scan outside the Docker Compose topology.
	EmbeddedDevProxy bool `yaml:"embedded_dev_proxy"`
	// MaxConnectionsPerSecond and MaxConcurrentConnections are the proxy's backstops behind the
	// request rate limiter (design §14.9).
	MaxConnectionsPerSecond  int `yaml:"max_connections_per_second"`
	MaxConcurrentConnections int `yaml:"max_concurrent_connections"`
	// Listen and ControlListen are the addresses of the standalone proxy process ("agentredteam
	// proxy"): the proxy port used by workers and the control port used by the orchestrator.
	Listen        string `yaml:"listen"`
	ControlListen string `yaml:"control_listen"`
	// ControlURL is where the orchestrator registers and revokes scans at the standalone proxy.
	ControlURL string `yaml:"control_url"`
	// ControlTokenEnv names the environment variable with the shared secret of the control API.
	ControlTokenEnv string `yaml:"control_token_env"`
	// SelfCheckTargets are "host:port" addresses that a worker must NOT be able to reach directly.
	// A worker refuses to run when one of them is reachable (design §17.3).
	SelfCheckTargets []string `yaml:"self_check_targets"`
}

// Workers configures worker processes that run outside the orchestrator process (design §17.1).
type Workers struct {
	// APIListen is the address of the orchestrator's worker API. Empty disables it; workers then
	// run inside the orchestrator process, which is only allowed with egress.embedded_dev_proxy.
	APIListen string `yaml:"api_listen"`
	// APIURL is where a worker process reaches the worker API.
	APIURL string `yaml:"api_url"`
	// TokenEnv names the environment variable with the shared secret of the worker API.
	TokenEnv string `yaml:"token_env"`
	// LeaseSeconds is how long a worker may hold a task before it is given to another worker.
	LeaseSeconds int `yaml:"lease_seconds"`
}

// Recon configures low-impact attack surface mapping (design §7 "Recon Worker").
type Recon struct {
	// Ports are the web ports probed on each host when a scope entry does not list ports itself.
	Ports []int `yaml:"ports"`
	// SubdomainCandidates are the labels tried below each wildcard scope entry.
	SubdomainCandidates []string `yaml:"subdomain_candidates"`
	// MaxHosts bounds how many hosts one scan probes; the rest is reported as a coverage gap.
	MaxHosts int `yaml:"max_hosts"`
	// MaxPagesPerHost and MaxDepth bound the crawl of one host and port.
	MaxPagesPerHost int `yaml:"max_pages_per_host"`
	MaxDepth        int `yaml:"max_depth"`
	// MaxResponseBytes bounds how much of one response is read.
	MaxResponseBytes int `yaml:"max_response_bytes"`
	// UserAgent identifies the scanner to the target's operators.
	UserAgent string `yaml:"user_agent"`
}

// Storage configures the state store. Only SQLite is supported in the MVP.
type Storage struct {
	DatabaseURL string `yaml:"database_url"`
}

// SQLitePath returns the file path of a sqlite:/// URL.
func (s Storage) SQLitePath() (string, error) {
	const prefix = "sqlite:///"
	if !strings.HasPrefix(s.DatabaseURL, prefix) {
		return "", errors.New("only sqlite:/// database URLs are supported in the MVP")
	}
	return strings.TrimPrefix(s.DatabaseURL, prefix), nil
}

// Config is the parsed config.yaml (design §13.3).
type Config struct {
	LLM     LLM     `yaml:"llm"`
	Scan    Scan    `yaml:"scan"`
	UI      UI      `yaml:"ui"`
	Safety  Safety  `yaml:"safety"`
	Egress  Egress  `yaml:"egress"`
	Recon   Recon   `yaml:"recon"`
	Workers Workers `yaml:"workers"`
	Storage Storage `yaml:"storage"`
}

// Default returns the safe default configuration.
func Default() Config {
	return Config{
		LLM: LLM{
			Provider:        "openai_compatible",
			BaseURL:         "http://localhost:11434/v1",
			PlannerModel:    "local-planner",
			ExplorerModel:   "local-explorer",
			VerifierModel:   "local-verifier",
			ReporterModel:   "local-reporter",
			TimeoutSeconds:  120,
			MaxOutputTokens: 4096,
			APIKeyEnv:       "OPENAI_API_KEY",

			MaxStructuredRetries: 2,
			MaxPromptChars:       200_000,
		},
		Scan: Scan{
			DefaultMode:           enums.ModeEnumerationOnly,
			MaxWorkers:            4,
			GlobalRateLimitRPS:    2,
			PerHostRateLimitRPS:   1,
			RequestTimeoutSeconds: 15,
			ArtifactDir:           "./artifacts",
		},
		UI: UI{Enabled: true, BindHost: "127.0.0.1", Port: 8765, AttackMapMaxEndpoints: 200},
		Safety: Safety{
			RequireAuthorizationManifest:        true,
			RequireDNSTXTVerification:           true,
			PauseOnPolicyViolation:              true,
			RequestHeaderName:                   "X-AgentRedTeaming-Scan-Id",
			AuthorizationRecheckIntervalSeconds: 300,
			DNSResolvers:                        []string{"1.1.1.1", "8.8.8.8"},
		},
		Egress: Egress{
			ProxyURL:          "http://egress-proxy:3128",
			ResolveDNSAtProxy: true,
			DisableQUIC:       true,

			MaxConnectionsPerSecond:  10,
			MaxConcurrentConnections: 32,
			Listen:                   ":3128",
			ControlListen:            ":3129",
			ControlTokenEnv:          "AGENTREDTEAM_PROXY_CONTROL_TOKEN",
			SelfCheckTargets:         []string{"1.1.1.1:443"},
		},
		Workers: Workers{TokenEnv: "AGENTREDTEAM_WORKER_TOKEN", LeaseSeconds: 600},
		Recon: Recon{
			Ports:               []int{80, 443, 8080, 8443},
			SubdomainCandidates: []string{"www", "app", "api", "admin", "auth", "login", "portal", "staging", "dev", "test"},
			MaxHosts:            64,
			MaxPagesPerHost:     30,
			MaxDepth:            2,
			MaxResponseBytes:    2 << 20,
			UserAgent:           "AgentRedTeaming/0.1 (authorized security testing)",
		},
		Storage: Storage{DatabaseURL: "sqlite:///./agentredteam.db"},
	}
}

// DecodeStrictYAML decodes YAML into dst, rejecting unknown fields and multiple documents.
func DecodeStrictYAML(data []byte, dst any) error {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(dst); err != nil {
		if errors.Is(err, io.EOF) {
			return nil
		}
		return err
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("multiple YAML documents are not allowed")
	}
	return nil
}

// Parse decodes config YAML on top of the safe defaults and validates the result.
func Parse(data []byte) (Config, error) {
	cfg := Default()
	if err := DecodeStrictYAML(data, &cfg); err != nil {
		return Config{}, fmt.Errorf("config: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// Load reads config.yaml. An empty path yields the safe defaults.
func Load(path string) (Config, error) {
	if path == "" {
		cfg := Default()
		return cfg, cfg.Validate()
	}
	data, err := os.ReadFile(path) //nolint:gosec // operator-supplied config path
	if err != nil {
		return Config{}, err
	}
	return Parse(data)
}

// Validate rejects unsafe or inconsistent values.
func (c Config) Validate() error {
	var errs []error
	add := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }

	if u, err := url.Parse(c.LLM.BaseURL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		add("llm.base_url must be an http(s) URL")
	}
	if c.LLM.TimeoutSeconds <= 0 || c.LLM.TimeoutSeconds > 3600 {
		add("llm.timeout_seconds must be 1..3600")
	}
	if c.LLM.MaxOutputTokens <= 0 {
		add("llm.max_output_tokens must be positive")
	}
	if c.LLM.Temperature < 0 || c.LLM.Temperature > 2 {
		add("llm.temperature must be 0..2")
	}
	if c.LLM.MaxStructuredRetries < 0 || c.LLM.MaxStructuredRetries > 5 {
		add("llm.max_structured_retries must be 0..5")
	}
	if c.LLM.MaxPromptChars < 1000 || c.LLM.MaxPromptChars > 4_000_000 {
		add("llm.max_prompt_chars must be 1000..4000000")
	}
	if !c.LLM.AllowExternalEndpoint && !c.LLM.EndpointIsLocal() {
		add("llm.base_url is not a local endpoint; prompts contain target data, so set llm.allow_external_endpoint: true to opt in (design §5)")
	}
	if _, err := enums.ParseScanMode(string(c.Scan.DefaultMode)); err != nil {
		add("scan.default_mode: %v", err)
	}
	if c.Scan.MaxWorkers < 1 || c.Scan.MaxWorkers > MaxWorkersCeiling {
		add("scan.max_workers must be 1..%d", MaxWorkersCeiling)
	}
	if c.Scan.GlobalRateLimitRPS <= 0 || c.Scan.GlobalRateLimitRPS > MaxGlobalRPSCeiling {
		add("scan.global_rate_limit_rps must be >0 and <=%v", MaxGlobalRPSCeiling)
	}
	if c.Scan.PerHostRateLimitRPS <= 0 || c.Scan.PerHostRateLimitRPS > c.Scan.GlobalRateLimitRPS {
		add("scan.per_host_rate_limit_rps must be >0 and must not exceed global_rate_limit_rps")
	}
	if c.Scan.RequestTimeoutSeconds <= 0 || c.Scan.RequestTimeoutSeconds > 300 {
		add("scan.request_timeout_seconds must be 1..300")
	}
	if c.UI.Port < 1 || c.UI.Port > 65535 {
		add("ui.port must be 1..65535")
	}
	if c.UI.AttackMapMaxEndpoints < 1 || c.UI.AttackMapMaxEndpoints > 2000 {
		add("ui.attack_map_max_endpoints must be 1..2000")
	}
	if !c.UI.ExposeToNetwork {
		switch c.UI.BindHost {
		case "127.0.0.1", "::1", "localhost":
		default:
			add("ui.bind_host must be loopback unless ui.expose_to_network is explicitly true")
		}
	}
	if c.Safety.AllowPrivateNetworks && !c.Safety.LabMode {
		add("safety.allow_private_networks requires safety.lab_mode: true (design §14.10)")
	}
	if c.Safety.RequestHeaderName == "" {
		add("safety.request_header_name must not be empty")
	}
	if i := c.Safety.AuthorizationRecheckIntervalSeconds; i < 30 || i > 3600 {
		add("safety.authorization_recheck_interval_seconds must be 30..3600")
	}
	for _, r := range c.Safety.DNSResolvers {
		host := r
		if h, _, err := net.SplitHostPort(r); err == nil {
			host = h
		}
		if _, err := netip.ParseAddr(host); err != nil {
			add("safety.dns_resolvers: %q must be an IP address or ip:port", r)
		}
	}
	if c.Egress.TLSInterception {
		add("egress.tls_interception is not supported in the MVP (design §14.9)")
	}
	for _, p := range c.Egress.ProtectedEndpoints {
		if p.Host == "" || p.Port < 0 || p.Port > 65535 {
			add("egress.protected_endpoints entries need a host and a port 0..65535")
		}
	}
	for _, cidr := range c.Egress.InternalNetworkCIDRs {
		if p, err := netip.ParsePrefix(cidr); err != nil || p.Masked() != p {
			add("egress.internal_network_cidrs: %q is not a valid CIDR", cidr)
		}
	}
	for _, a := range c.Egress.DockerHostGatewayAddresses {
		if _, err := netip.ParseAddr(a); err != nil {
			add("egress.docker_host_gateway_addresses: %q is not an IP address", a)
		}
	}
	if c.Egress.EmbeddedDevProxy && c.Workers.APIListen != "" {
		add("egress.embedded_dev_proxy and workers.api_listen are mutually exclusive: choose the development or the Compose topology")
	}
	if c.Workers.APIListen != "" && c.Egress.ControlURL == "" {
		add("workers.api_listen requires egress.control_url (the standalone egress proxy)")
	}
	for _, u := range []string{c.Egress.ControlURL, c.Workers.APIURL} {
		if u == "" {
			continue
		}
		if p, err := url.Parse(u); err != nil || p.Scheme != "http" || p.Host == "" {
			add("%q must be an http:// URL on the internal control network", u)
		}
	}
	if c.Workers.LeaseSeconds < 30 || c.Workers.LeaseSeconds > 7200 {
		add("workers.lease_seconds must be 30..7200")
	}
	for _, t := range c.Egress.SelfCheckTargets {
		if _, _, err := net.SplitHostPort(t); err != nil {
			add("egress.self_check_targets: %q must be host:port", t)
		}
	}
	if c.UI.PublishedLocally && !c.UI.ExposeToNetwork {
		add("ui.published_locally only applies together with ui.expose_to_network (container deployment)")
	}
	if c.Egress.MaxConnectionsPerSecond < 1 || c.Egress.MaxConnectionsPerSecond > 1000 ||
		c.Egress.MaxConcurrentConnections < 1 || c.Egress.MaxConcurrentConnections > 1000 {
		add("egress.max_connections_per_second and max_concurrent_connections must be 1..1000")
	}
	if len(c.Recon.Ports) == 0 || len(c.Recon.Ports) > 20 {
		add("recon.ports must list 1..20 ports")
	}
	for _, p := range c.Recon.Ports {
		if p < 1 || p > 65535 {
			add("recon.ports: invalid port %d", p)
		}
	}
	for _, l := range c.Recon.SubdomainCandidates {
		if _, err := netutil.NormalizeHostname(l); err != nil || strings.Contains(l, ".") {
			add("recon.subdomain_candidates: %q is not a single DNS label", l)
		}
	}
	if len(c.Recon.SubdomainCandidates) > 200 {
		add("recon.subdomain_candidates must list at most 200 labels")
	}
	if c.Recon.MaxHosts < 1 || c.Recon.MaxHosts > 1024 || c.Recon.MaxPagesPerHost < 1 || c.Recon.MaxPagesPerHost > 500 ||
		c.Recon.MaxDepth < 0 || c.Recon.MaxDepth > 5 {
		add("recon limits out of range (max_hosts 1..1024, max_pages_per_host 1..500, max_depth 0..5)")
	}
	if c.Recon.MaxResponseBytes < 1024 || c.Recon.MaxResponseBytes > 32<<20 {
		add("recon.max_response_bytes must be 1024..33554432")
	}
	if _, err := c.Storage.SQLitePath(); err != nil {
		add("storage.database_url: %v", err)
	}
	return errors.Join(errs...)
}

// EndpointIsLocal reports whether the LLM endpoint is on this machine or a private network:
// a loopback / private IP, "localhost", a single-label name (e.g. a Compose service) or a name
// under .local / .internal / .lan / .test. Anything else counts as external and needs an explicit
// opt-in, because prompts contain target data (design §5 "Local-first").
func (l LLM) EndpointIsLocal() bool {
	u, err := url.Parse(l.BaseURL)
	if err != nil {
		return false
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "" {
		return false
	}
	if ip, err := netutil.ParseIP(host); err == nil {
		return netutil.IsLabAddress(ip)
	}
	if !strings.Contains(host, ".") {
		return true
	}
	for _, suffix := range []string{".local", ".internal", ".lan", ".test", ".localhost"} {
		if strings.HasSuffix(host, suffix) {
			return true
		}
	}
	return false
}
