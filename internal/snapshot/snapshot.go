// Package snapshot builds the immutable scan policy snapshot (design §5 "Model は scope を決めない",
// §9.1 phase 0).
//
// The snapshot is produced once authorization succeeds and is referenced by hash from every task.
// The only allowed change during a scan is an append-only amendment that adds an operator-approved
// supporting_only host; it yields a new version that links to its parent hash.
package snapshot

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/T3pp31/AgentRedTeaming/internal/authz"
	"github.com/T3pp31/AgentRedTeaming/internal/config"
	"github.com/T3pp31/AgentRedTeaming/internal/enums"
	"github.com/T3pp31/AgentRedTeaming/internal/scope"
	"github.com/T3pp31/AgentRedTeaming/internal/target"
)

// SchemaVersion of machine-readable artifacts.
const SchemaVersion = "1.0"

// AlwaysProhibited actions are never allowed regardless of manifest or config (design §14.2).
var AlwaysProhibited = []enums.ActionClass{
	enums.ActionBulkRead,
	enums.ActionCredentialHarvesting,
	enums.ActionPersistence,
	enums.ActionExfiltration,
	enums.ActionDenialOfService,
	enums.ActionShell,
	enums.ActionExternalNotification,
}

// CredentialLabel is what the LLM and workers may know about a test account: labels only.
type CredentialLabel struct {
	Name   string `json:"name"`
	Role   string `json:"role,omitempty"`
	Tenant string `json:"tenant,omitempty"`
}

// PolicySnapshot is passed by value; use Amend to derive a new version.
type PolicySnapshot struct {
	SchemaVersion           string            `json:"schema_version"`
	Version                 int               `json:"version"`
	ParentHash              string            `json:"parent_hash,omitempty"`
	ScanID                  string            `json:"scan_id"`
	TargetName              string            `json:"target_name"`
	Environment             enums.Environment `json:"environment"`
	Mode                    enums.ScanMode    `json:"mode"`
	CreatedAt               time.Time         `json:"created_at"`
	AuthorizationValidUntil time.Time         `json:"authorization_valid_until"`
	ManifestHash            string            `json:"manifest_hash"`
	ScopeHash               string            `json:"scope_hash"`
	SelfAttested            bool              `json:"self_attested"`

	Scope                      []target.ScopeEntry       `json:"scope"`
	Exclusions                 []target.ScopeExclusion   `json:"exclusions"`
	LabMode                    bool                      `json:"lab_mode"`
	AllowPrivateNetworks       bool                      `json:"allow_private_networks"`
	DockerHostGatewayAddresses []string                  `json:"docker_host_gateway_addresses"`
	InternalNetworkCIDRs       []string                  `json:"internal_network_cidrs"`
	ProtectedEndpoints         []scope.ProtectedEndpoint `json:"protected_endpoints"`

	GlobalRateLimitRPS  float64 `json:"global_rate_limit_rps"`
	PerHostRateLimitRPS float64 `json:"per_host_rate_limit_rps"`
	RequestHeaderName   string  `json:"request_header_name"`

	AllowStateChangingTests     bool                `json:"allow_state_changing_tests"`
	AllowProductionStateChanges bool                `json:"allow_production_state_changes"`
	ProhibitedActions           []enums.ActionClass `json:"prohibited_actions"`
	AllowedPayloadClasses       []string            `json:"allowed_payload_classes"`
	AllowedValidators           []string            `json:"allowed_validators"`
	Credentials                 []CredentialLabel   `json:"credentials"`
	Amendments                  []string            `json:"amendments"`
}

// Hash returns "sha256:<hex>" of the canonical JSON form.
func (s PolicySnapshot) Hash() string {
	b, err := json.Marshal(s)
	if err != nil {
		panic(fmt.Sprintf("snapshot marshal: %v", err)) // all fields are plain data; cannot fail
	}
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// Matcher builds a scope matcher for this snapshot.
func (s PolicySnapshot) Matcher() (*scope.Matcher, error) {
	return scope.NewMatcher(s.Scope, s.Exclusions, scope.Options{
		LabMode:                    s.LabMode,
		AllowPrivateNetworks:       s.AllowPrivateNetworks,
		DockerHostGatewayAddresses: s.DockerHostGatewayAddresses,
		InternalNetworkCIDRs:       s.InternalNetworkCIDRs,
		ProtectedEndpoints:         s.ProtectedEndpoints,
	})
}

// AmendWithSupportingHost adds an operator-approved supporting_only host (append-only, design §12.3).
func (s PolicySnapshot) AmendWithSupportingHost(entry target.ScopeEntry, approvedBy, reason string) (PolicySnapshot, error) {
	if err := entry.Normalize(); err != nil {
		return PolicySnapshot{}, err
	}
	if entry.Role != enums.RoleSupportingOnly {
		return PolicySnapshot{}, errors.New("mid-scan amendments may only add supporting_only hosts")
	}
	if strings.TrimSpace(approvedBy) == "" || strings.TrimSpace(reason) == "" {
		return PolicySnapshot{}, errors.New("approved_by and reason are required")
	}
	for _, e := range s.Scope {
		if e.Label() == entry.Label() {
			return PolicySnapshot{}, errors.New("host already present in scope")
		}
	}
	next := s.clone()
	next.Version = s.Version + 1
	next.ParentHash = s.Hash()
	next.Scope = append(next.Scope, entry)
	next.Amendments = append(next.Amendments,
		fmt.Sprintf("v%d: +supporting %s by %s: %s", next.Version, entry.Label(), approvedBy, reason))
	return next, nil
}

func (s PolicySnapshot) clone() PolicySnapshot {
	c := s
	c.Scope = slices.Clone(s.Scope)
	for i := range c.Scope {
		c.Scope[i].Ports = slices.Clone(s.Scope[i].Ports)
	}
	c.Exclusions = slices.Clone(s.Exclusions)
	c.DockerHostGatewayAddresses = slices.Clone(s.DockerHostGatewayAddresses)
	c.InternalNetworkCIDRs = slices.Clone(s.InternalNetworkCIDRs)
	c.ProtectedEndpoints = slices.Clone(s.ProtectedEndpoints)
	c.ProhibitedActions = slices.Clone(s.ProhibitedActions)
	c.AllowedPayloadClasses = slices.Clone(s.AllowedPayloadClasses)
	c.AllowedValidators = slices.Clone(s.AllowedValidators)
	c.Credentials = slices.Clone(s.Credentials)
	c.Amendments = slices.Clone(s.Amendments)
	return c
}

// MatcherOptions derives the address-policy options from the configuration. It is the single
// place that maps config to scope.Options so the CLI and the snapshot cannot drift apart.
func MatcherOptions(cfg config.Config) scope.Options {
	return scope.Options{
		LabMode:                    cfg.Safety.LabMode,
		AllowPrivateNetworks:       cfg.Safety.AllowPrivateNetworks,
		DockerHostGatewayAddresses: cfg.Egress.DockerHostGatewayAddresses,
		InternalNetworkCIDRs:       cfg.Egress.InternalNetworkCIDRs,
		ProtectedEndpoints:         SystemProtectedEndpoints(cfg),
	}
}

// SystemProtectedEndpoints lists own components that target traffic must never reach (§14.10).
func SystemProtectedEndpoints(cfg config.Config) []scope.ProtectedEndpoint {
	var out []scope.ProtectedEndpoint
	for _, p := range cfg.Egress.ProtectedEndpoints {
		out = append(out, scope.ProtectedEndpoint{Host: p.Host, Port: p.Port})
	}
	addURL := func(raw string) {
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() == "" {
			return
		}
		port, _ := strconv.Atoi(u.Port())
		if port == 0 {
			port = map[string]int{"http": 80, "https": 443}[u.Scheme]
		}
		out = append(out, scope.ProtectedEndpoint{Host: u.Hostname(), Port: port})
	}
	addURL(cfg.LLM.BaseURL)
	addURL(cfg.Egress.ProxyURL)
	uiHost := cfg.UI.BindHost
	if uiHost == "localhost" {
		uiHost = "127.0.0.1"
	}
	out = append(out, scope.ProtectedEndpoint{Host: uiHost, Port: cfg.UI.Port})
	out = append(out, scope.ProtectedEndpoint{Host: "169.254.169.254", Port: 0})
	slices.SortStableFunc(out, func(a, b scope.ProtectedEndpoint) int {
		return strings.Compare(a.Host+":"+strconv.Itoa(a.Port), b.Host+":"+strconv.Itoa(b.Port))
	})
	return slices.Compact(out)
}

// BuildInput bundles everything needed to build a snapshot.
type BuildInput struct {
	ScanID                string
	Target                *target.Target
	Manifest              *target.Manifest
	Authorization         authz.Result
	Config                config.Config
	Mode                  enums.ScanMode
	AllowedPayloadClasses []string
	AllowedValidators     []string
	Now                   time.Time
}

// Build creates the version-1 snapshot. It refuses to run without successful authorization.
func Build(in BuildInput) (PolicySnapshot, error) {
	if !in.Authorization.OK {
		return PolicySnapshot{}, errors.New("cannot build a policy snapshot without successful authorization")
	}
	if in.Authorization.ManifestHash == "" || in.Manifest == nil {
		return PolicySnapshot{}, errors.New("authorization result has no manifest")
	}
	prohibited := slices.Clone(AlwaysProhibited)
	for _, a := range in.Manifest.ProhibitedActions {
		if !slices.Contains(prohibited, a) {
			prohibited = append(prohibited, a)
		}
	}
	slices.Sort(prohibited)
	creds := make([]CredentialLabel, 0, len(in.Target.Credentials))
	for _, c := range in.Target.Credentials {
		creds = append(creds, CredentialLabel{Name: c.Name, Role: c.Role, Tenant: c.Tenant})
	}
	s := PolicySnapshot{
		SchemaVersion:               SchemaVersion,
		Version:                     1,
		ScanID:                      in.ScanID,
		TargetName:                  in.Target.Target.Name,
		Environment:                 in.Target.Target.Environment,
		Mode:                        in.Mode,
		CreatedAt:                   in.Now.UTC(),
		AuthorizationValidUntil:     in.Manifest.ValidUntil.UTC(),
		ManifestHash:                in.Authorization.ManifestHash,
		ScopeHash:                   in.Target.ScopeHash(),
		SelfAttested:                in.Authorization.SelfAttested,
		Scope:                       in.Target.Scope,
		Exclusions:                  in.Target.Exclusions,
		LabMode:                     in.Config.Safety.LabMode,
		AllowPrivateNetworks:        in.Config.Safety.AllowPrivateNetworks,
		DockerHostGatewayAddresses:  in.Config.Egress.DockerHostGatewayAddresses,
		InternalNetworkCIDRs:        in.Config.Egress.InternalNetworkCIDRs,
		ProtectedEndpoints:          SystemProtectedEndpoints(in.Config),
		GlobalRateLimitRPS:          min(in.Config.Scan.GlobalRateLimitRPS, in.Manifest.MaxRateLimitRPS),
		PerHostRateLimitRPS:         min(in.Config.Scan.PerHostRateLimitRPS, in.Manifest.MaxRateLimitRPS),
		RequestHeaderName:           in.Config.Safety.RequestHeaderName,
		AllowStateChangingTests:     in.Config.Safety.AllowStateChangingTests && in.Manifest.AllowStateChangingTests,
		AllowProductionStateChanges: in.Manifest.AllowProductionStateChanges,
		ProhibitedActions:           prohibited,
		AllowedPayloadClasses:       in.AllowedPayloadClasses,
		AllowedValidators:           in.AllowedValidators,
		Credentials:                 creds,
		Amendments:                  []string{},
	}
	return s.clone(), nil
}
