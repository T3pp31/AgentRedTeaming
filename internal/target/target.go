// Package target defines the target / scope / authorization manifest input contract
// (design §12.3, §12.4, §13.4, §14.8).
package target

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/T3pp31/AgentRedTeaming/internal/config"
	"github.com/T3pp31/AgentRedTeaming/internal/enums"
	"github.com/T3pp31/AgentRedTeaming/internal/netutil"
)

// Maximum CIDR sizes (design §14.8). Lab networks (e.g. a Docker bridge /16) may be larger.
var (
	MinPrefixPublic = map[int]int{4: 24, 6: 64}
	MinPrefixLab    = map[int]int{4: 16, 6: 48}
)

var (
	secretRefRE  = regexp.MustCompile(`^(env:[A-Z][A-Z0-9_]*|keyring:[A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-]+)$`)
	nameRE       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.\-]{0,63}$`)
	credentialRE = regexp.MustCompile(`^[A-Za-z0-9_.\-]{1,64}$`)
	sha256RefRE  = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// ScopeEntry is one inclusion entry. Wildcard "*.example.com" matches subdomains only, not the apex.
type ScopeEntry struct {
	Value string               `yaml:"value" json:"value"`
	Type  enums.ScopeEntryType `yaml:"type" json:"type"`
	Role  enums.ScopeRole      `yaml:"role" json:"role"`
	// Ports optionally restricts allowed ports. Required for Docker host gateway entries in lab mode.
	Ports []int `yaml:"ports,omitempty" json:"ports,omitempty"`
}

// NormalizeHostValue normalizes a host-like value for the given entry type.
func NormalizeHostValue(typ string, value string) (string, error) {
	switch typ {
	case "hostname":
		return netutil.NormalizeHostname(value)
	case "wildcard":
		if !strings.HasPrefix(value, "*.") {
			return "", fmt.Errorf("wildcard must look like '*.example.com': %q", value)
		}
		base, err := netutil.NormalizeHostname(value[2:])
		if err != nil {
			return "", err
		}
		if !strings.Contains(base, ".") {
			return "", fmt.Errorf("wildcard base must have at least two labels: %q", value)
		}
		return "*." + base, nil
	case "ip":
		a, err := netutil.ParseIP(value)
		if err != nil {
			return "", err
		}
		return a.String(), nil
	case "cidr":
		p, err := netip.ParsePrefix(strings.TrimSpace(value))
		if err != nil {
			return "", err
		}
		if p.Masked() != p {
			return "", fmt.Errorf("cidr %q has host bits set", value)
		}
		return p.String(), nil
	}
	return "", fmt.Errorf("unsupported entry type %q", typ)
}

// Normalize validates and canonicalizes the entry in place.
func (e *ScopeEntry) Normalize() error {
	if !slices.Contains(enums.AllScopeEntryTypes, e.Type) {
		return fmt.Errorf("scope entry %q: invalid type %q", e.Value, e.Type)
	}
	if !slices.Contains(enums.AllScopeRoles, e.Role) {
		return fmt.Errorf("scope entry %q: invalid role %q", e.Value, e.Role)
	}
	v, err := NormalizeHostValue(string(e.Type), e.Value)
	if err != nil {
		return fmt.Errorf("invalid scope entry %q: %w", e.Value, err)
	}
	e.Value = v
	if e.Ports != nil {
		if len(e.Ports) == 0 {
			return errors.New("ports must be a non-empty list")
		}
		for _, p := range e.Ports {
			if p < 1 || p > 65535 {
				return fmt.Errorf("invalid port %d", p)
			}
		}
		slices.Sort(e.Ports)
		e.Ports = slices.Compact(e.Ports)
	}
	if e.Type == enums.EntryCIDR {
		p, _ := netip.ParsePrefix(e.Value)
		limits := MinPrefixPublic
		if netutil.PrefixIsLab(p) {
			limits = MinPrefixLab
		}
		ver := 4
		if p.Addr().Is6() {
			ver = 6
		}
		if p.Bits() < limits[ver] {
			return fmt.Errorf("CIDR %s is too large (minimum prefix /%d for this range)", e.Value, limits[ver])
		}
	}
	return nil
}

// Prefix returns the network of ip / cidr entries.
func (e ScopeEntry) Prefix() (netip.Prefix, bool) {
	switch e.Type {
	case enums.EntryIP:
		a, err := netip.ParseAddr(e.Value)
		if err != nil {
			return netip.Prefix{}, false
		}
		return netip.PrefixFrom(a, a.BitLen()), true
	case enums.EntryCIDR:
		p, err := netip.ParsePrefix(e.Value)
		return p, err == nil
	}
	return netip.Prefix{}, false
}

// WildcardBase returns "example.com" for "*.example.com".
func (e ScopeEntry) WildcardBase() string {
	if e.Type == enums.EntryWildcard {
		return strings.TrimPrefix(e.Value, "*.")
	}
	return ""
}

// AllowsPort reports whether the entry's optional port restriction allows port.
func (e ScopeEntry) AllowsPort(port int) bool {
	return e.Ports == nil || slices.Contains(e.Ports, port)
}

// Label is a stable human-readable identifier such as "wildcard:*.example.com".
func (e ScopeEntry) Label() string { return string(e.Type) + ":" + e.Value }

// ScopeExclusion is a host or path that must never be touched even when in scope.
type ScopeExclusion struct {
	Value  string              `yaml:"value" json:"value"`
	Type   enums.ExclusionType `yaml:"type" json:"type"`
	Reason string              `yaml:"reason" json:"reason"`
	// Host restricts a path_prefix exclusion to one host (optional).
	Host string `yaml:"host,omitempty" json:"host,omitempty"`
}

// Normalize validates and canonicalizes the exclusion in place. A reason is mandatory.
func (x *ScopeExclusion) Normalize() error {
	if strings.TrimSpace(x.Reason) == "" {
		return fmt.Errorf("exclusion %q: reason is required", x.Value)
	}
	if !slices.Contains(enums.AllExclusionTypes, x.Type) {
		return fmt.Errorf("exclusion %q: invalid type %q", x.Value, x.Type)
	}
	if x.Type == enums.ExclPathPrefix {
		if !strings.HasPrefix(x.Value, "/") {
			return fmt.Errorf("path_prefix exclusion must start with '/': %q", x.Value)
		}
		if x.Host != "" {
			h, err := netutil.NormalizeHost(x.Host)
			if err != nil {
				return err
			}
			x.Host = h
		}
		return nil
	}
	if x.Host != "" {
		return errors.New("exclusions[].host is only valid for path_prefix exclusions")
	}
	v, err := NormalizeHostValue(string(x.Type), x.Value)
	if err != nil {
		return fmt.Errorf("invalid exclusion %q: %w", x.Value, err)
	}
	x.Value = v
	return nil
}

// CredentialRef references a dedicated test account. Secret values never appear in config (§8.4).
type CredentialRef struct {
	Name          string `yaml:"name"`
	Role          string `yaml:"role,omitempty"`
	Tenant        string `yaml:"tenant,omitempty"`
	UsernameRef   string `yaml:"username_ref,omitempty"`
	SecretRef     string `yaml:"secret_ref"`
	TOTPSecretRef string `yaml:"totp_secret_ref,omitempty"`
	LoginURL      string `yaml:"login_url,omitempty"`
	Note          string `yaml:"note,omitempty"`
}

// Validate rejects literal secrets: only env: / keyring: references are accepted.
func (c CredentialRef) Validate() error {
	if !credentialRE.MatchString(c.Name) {
		return fmt.Errorf("invalid credential name %q", c.Name)
	}
	if c.SecretRef == "" {
		return fmt.Errorf("credential %q: secret_ref is required", c.Name)
	}
	for _, ref := range []string{c.SecretRef, c.TOTPSecretRef, c.UsernameRef} {
		if ref != "" && !secretRefRE.MatchString(ref) {
			return fmt.Errorf("credential %q: references must be 'env:NAME' or 'keyring:service/name' (no literal secrets)", c.Name)
		}
	}
	return nil
}

// RepositoryRef points to a local, read-only checkout used as white-box context. It is never
// built, installed or executed (design §12.3).
type RepositoryRef struct {
	Name          string   `yaml:"name"`
	Path          string   `yaml:"path"`
	ReleaseBranch string   `yaml:"release_branch,omitempty"`
	Hosts         []string `yaml:"hosts,omitempty"`
}

// Meta identifies the target and the environment it represents.
type Meta struct {
	Name        string            `yaml:"name"`
	Owner       string            `yaml:"owner"`
	Environment enums.Environment `yaml:"environment"`
}

// AuthorizationRef locates the authorization manifest, relative to the target file.
type AuthorizationRef struct {
	Manifest string `yaml:"manifest"`
}

// Target is the parsed and normalized targets/*.yaml.
type Target struct {
	Target        Meta              `yaml:"target"`
	Authorization *AuthorizationRef `yaml:"authorization,omitempty"`
	Scope         []ScopeEntry      `yaml:"scope"`
	Exclusions    []ScopeExclusion  `yaml:"exclusions,omitempty"`
	Credentials   []CredentialRef   `yaml:"credentials,omitempty"`
	Repositories  []RepositoryRef   `yaml:"repositories,omitempty"`
}

// Normalize validates and canonicalizes the target in place.
func (t *Target) Normalize() error {
	var errs []error
	if !nameRE.MatchString(t.Target.Name) {
		errs = append(errs, fmt.Errorf("invalid target.name %q", t.Target.Name))
	}
	if strings.TrimSpace(t.Target.Owner) == "" {
		errs = append(errs, errors.New("target.owner is required"))
	}
	if !slices.Contains(enums.AllEnvironments, t.Target.Environment) {
		errs = append(errs, fmt.Errorf("invalid target.environment %q", t.Target.Environment))
	}
	if len(t.Scope) == 0 {
		errs = append(errs, errors.New("scope must not be empty"))
	}
	testable := false
	seen := map[string]bool{}
	for i := range t.Scope {
		if err := t.Scope[i].Normalize(); err != nil {
			errs = append(errs, err)
			continue
		}
		if t.Scope[i].Role == enums.RoleTestable {
			testable = true
		}
		if seen[t.Scope[i].Label()] {
			errs = append(errs, fmt.Errorf("duplicate scope entry %s", t.Scope[i].Label()))
		}
		seen[t.Scope[i].Label()] = true
	}
	if len(t.Scope) > 0 && !testable {
		errs = append(errs, errors.New("scope must contain at least one testable entry"))
	}
	for i := range t.Exclusions {
		if err := t.Exclusions[i].Normalize(); err != nil {
			errs = append(errs, err)
		}
	}
	names := map[string]bool{}
	for _, c := range t.Credentials {
		if err := c.Validate(); err != nil {
			errs = append(errs, err)
		}
		if names[c.Name] {
			errs = append(errs, fmt.Errorf("duplicate credential name %q", c.Name))
		}
		names[c.Name] = true
	}
	return errors.Join(errs...)
}

// ScopeHash is the canonical hash of scope + exclusions recorded in the authorization manifest.
func (t *Target) ScopeHash() string { return ComputeScopeHash(t.Scope, t.Exclusions) }

// IsAllLab reports whether every ip/cidr entry is private/loopback and no wildcard is used.
// Hostname entries cannot be classified statically; in lab mode their resolved addresses are
// restricted at connection time (scope.Matcher.CheckAddress).
func (t *Target) IsAllLab() bool {
	for _, e := range t.Scope {
		if e.Type == enums.EntryWildcard {
			return false
		}
		if p, ok := e.Prefix(); ok && !netutil.PrefixIsLab(p) {
			return false
		}
	}
	return true
}

// PublicIPEntries returns ip/cidr entries consisting of public addresses.
func (t *Target) PublicIPEntries() []ScopeEntry {
	var out []ScopeEntry
	for _, e := range t.Scope {
		if p, ok := e.Prefix(); ok && netutil.PrefixIsPublic(p) {
			out = append(out, e)
		}
	}
	return out
}

// ComputeScopeHash returns "sha256:<hex>" of the canonical, order-independent scope representation.
func ComputeScopeHash(scope []ScopeEntry, exclusions []ScopeExclusion) string {
	s := slices.Clone(scope)
	sort.Slice(s, func(i, j int) bool {
		a, b := s[i], s[j]
		return string(a.Type)+"\x00"+a.Value+"\x00"+string(a.Role) < string(b.Type)+"\x00"+b.Value+"\x00"+string(b.Role)
	})
	x := slices.Clone(exclusions)
	sort.Slice(x, func(i, j int) bool {
		a, b := x[i], x[j]
		return string(a.Type)+"\x00"+a.Value+"\x00"+a.Host < string(b.Type)+"\x00"+b.Value+"\x00"+b.Host
	})
	if s == nil {
		s = []ScopeEntry{}
	}
	if x == nil {
		x = []ScopeExclusion{}
	}
	payload, _ := json.Marshal(struct {
		Scope      []ScopeEntry     `json:"scope"`
		Exclusions []ScopeExclusion `json:"exclusions"`
	}{s, x})
	sum := sha256.Sum256(payload)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// ParseTarget decodes and normalizes a target YAML document.
func ParseTarget(data []byte) (*Target, error) {
	var t Target
	if err := config.DecodeStrictYAML(data, &t); err != nil {
		return nil, fmt.Errorf("target: %w", err)
	}
	if err := t.Normalize(); err != nil {
		return nil, err
	}
	return &t, nil
}

// LoadTarget reads and parses a target YAML file.
func LoadTarget(path string) (*Target, error) {
	data, err := os.ReadFile(path) //nolint:gosec // operator-supplied config path
	if err != nil {
		return nil, err
	}
	return ParseTarget(data)
}

// ManifestPath resolves the manifest path relative to the target file.
func ManifestPath(targetPath string, t *Target) string {
	if t.Authorization == nil || t.Authorization.Manifest == "" {
		return ""
	}
	if filepath.IsAbs(t.Authorization.Manifest) {
		return t.Authorization.Manifest
	}
	return filepath.Join(filepath.Dir(targetPath), t.Authorization.Manifest)
}

// ---------------------------------------------------------------- Authorization manifest

// Timestamp is an RFC 3339 timestamp that must carry an explicit timezone.
type Timestamp struct{ time.Time }

// MarshalYAML writes the timestamp as RFC 3339 in UTC.
func (ts Timestamp) MarshalYAML() (any, error) {
	return ts.UTC().Format(time.RFC3339), nil
}

// UnmarshalYAML rejects timestamps without an explicit timezone and stores the value in UTC.
func (ts *Timestamp) UnmarshalYAML(n *yaml.Node) error {
	t, err := time.Parse(time.RFC3339, n.Value)
	if err != nil {
		return fmt.Errorf("timestamp %q must be RFC 3339 with a timezone (e.g. 2026-12-01T00:00:00Z): %w", n.Value, err)
	}
	ts.Time = t.UTC()
	return nil
}

// IPOwnershipEvidence records how ownership of a public IP / CIDR entry was confirmed.
type IPOwnershipEvidence struct {
	Entry      string `yaml:"entry"`
	Method     string `yaml:"method"` // e.g. rdap, whois, cloud_account_allocation
	Reference  string `yaml:"reference"`
	VerifiedBy string `yaml:"verified_by"`
}

// Prefix returns the evidence network.
func (e IPOwnershipEvidence) Prefix() (netip.Prefix, error) {
	text := strings.TrimSpace(e.Entry)
	if strings.Contains(text, "/") {
		p, err := netip.ParsePrefix(text)
		if err != nil {
			return netip.Prefix{}, err
		}
		return p.Masked(), nil
	}
	a, err := netutil.ParseIP(text)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// Manifest is the authorization manifest (design §11 authorization_manifests, §14.8).
type Manifest struct {
	Target                      string                `yaml:"target"`
	Approver                    string                `yaml:"approver"`
	RequestedBy                 string                `yaml:"requested_by"`
	ValidFrom                   Timestamp             `yaml:"valid_from"`
	ValidUntil                  Timestamp             `yaml:"valid_until"`
	AllowedModes                []enums.ScanMode      `yaml:"allowed_modes"`
	ScopeHash                   string                `yaml:"scope_hash"`
	MaxRateLimitRPS             float64               `yaml:"max_rate_limit_rps"`
	ProhibitedActions           []enums.ActionClass   `yaml:"prohibited_actions,omitempty"`
	AllowStateChangingTests     bool                  `yaml:"allow_state_changing_tests"`
	AllowProductionStateChanges bool                  `yaml:"allow_production_state_changes"`
	IPOwnershipEvidence         []IPOwnershipEvidence `yaml:"ip_ownership_evidence,omitempty"`
	Signature                   string                `yaml:"signature,omitempty"`
}

// Validate checks the manifest on its own; Verify in package authz checks it against a target.
func (m *Manifest) Validate() error {
	var errs []error
	add := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }
	if m.Target == "" {
		add("manifest.target is required")
	}
	if strings.TrimSpace(m.Approver) == "" {
		add("manifest.approver is required")
	}
	if strings.TrimSpace(m.RequestedBy) == "" {
		add("manifest.requested_by is required")
	}
	if m.ValidFrom.IsZero() || m.ValidUntil.IsZero() {
		add("manifest.valid_from and valid_until are required")
	} else if !m.ValidUntil.After(m.ValidFrom.Time) {
		add("manifest.valid_until must be after valid_from")
	}
	if len(m.AllowedModes) == 0 {
		add("manifest.allowed_modes must not be empty")
	}
	if !sha256RefRE.MatchString(m.ScopeHash) {
		add("manifest.scope_hash must look like sha256:<64 hex>")
	}
	if m.MaxRateLimitRPS <= 0 || m.MaxRateLimitRPS > 1000 {
		add("manifest.max_rate_limit_rps must be >0 and <=1000")
	}
	for _, ev := range m.IPOwnershipEvidence {
		if _, err := ev.Prefix(); err != nil {
			add("ip_ownership_evidence entry %q: %v", ev.Entry, err)
		}
		if ev.Method == "" || ev.Reference == "" || ev.VerifiedBy == "" {
			add("ip_ownership_evidence %q needs method, reference and verified_by", ev.Entry)
		}
	}
	return errors.Join(errs...)
}

// SelfAttested reports whether the approver is the person who runs the scans.
func (m *Manifest) SelfAttested() bool {
	return strings.EqualFold(strings.TrimSpace(m.Approver), strings.TrimSpace(m.RequestedBy))
}

// ParseManifest decodes and validates a manifest and returns the sha256 of the raw bytes.
func ParseManifest(data []byte) (*Manifest, string, error) {
	var m Manifest
	if err := config.DecodeStrictYAML(data, &m); err != nil {
		return nil, "", fmt.Errorf("manifest: %w", err)
	}
	if err := m.Validate(); err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(data)
	return &m, "sha256:" + hex.EncodeToString(sum[:]), nil
}

// LoadManifest reads and parses a manifest file.
func LoadManifest(path string) (*Manifest, string, error) {
	data, err := os.ReadFile(path) //nolint:gosec // operator-supplied config path
	if err != nil {
		return nil, "", err
	}
	return ParseManifest(data)
}

// IsSecretRef reports whether s is a reference to a secret ("env:NAME" or "keyring:service/name")
// rather than a literal value.
func IsSecretRef(s string) bool { return secretRefRE.MatchString(s) }
