package web

import (
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/T3pp31/AgentRedTeaming/internal/enums"
	"github.com/T3pp31/AgentRedTeaming/internal/netutil"
	"github.com/T3pp31/AgentRedTeaming/internal/target"
)

// The forms are rendered without JavaScript, so they offer a fixed number of spare rows.
const (
	spareRows     = 4
	maxRows       = 100
	dateTimeLocal = "2006-01-02T15:04"
)

type scopeRow struct{ Value, Type, Role, Ports string }

type exclusionRow struct{ Type, Value, Host, Reason string }

type credentialRow struct{ Name, Role, Tenant, UsernameRef, SecretRef, TOTPRef, LoginURL, Note string }

// targetForm is the state of the target form: what the user typed (kept on validation errors) and
// the option lists for the selects.
type targetForm struct {
	IsEdit       bool
	Name         string
	Owner        string
	Environment  string
	Scope        []scopeRow
	Exclusions   []exclusionRow
	Credentials  []credentialRow
	Error        string
	Environments []enums.Environment
	EntryTypes   []enums.ScopeEntryType
	Roles        []enums.ScopeRole
	ExclTypes    []enums.ExclusionType
}

func (f *targetForm) options() {
	f.Environments, f.EntryTypes, f.Roles, f.ExclTypes =
		enums.AllEnvironments, enums.AllScopeEntryTypes, enums.AllScopeRoles, enums.AllExclusionTypes
}

func joinPorts(ports []int) string {
	s := make([]string, len(ports))
	for i, p := range ports {
		s[i] = strconv.Itoa(p)
	}
	return strings.Join(s, ",")
}

// newTargetForm returns an empty form, or one pre-filled from t, padded with spare rows.
func newTargetForm(t *target.Target) *targetForm {
	f := &targetForm{Environment: string(enums.EnvStaging)}
	if t != nil {
		f.IsEdit, f.Name, f.Owner, f.Environment = true, t.Target.Name, t.Target.Owner, string(t.Target.Environment)
		for _, e := range t.Scope {
			f.Scope = append(f.Scope, scopeRow{e.Value, string(e.Type), string(e.Role), joinPorts(e.Ports)})
		}
		for _, x := range t.Exclusions {
			f.Exclusions = append(f.Exclusions, exclusionRow{string(x.Type), x.Value, x.Host, x.Reason})
		}
		for _, c := range t.Credentials {
			f.Credentials = append(f.Credentials, credentialRow{c.Name, c.Role, c.Tenant, c.UsernameRef, c.SecretRef,
				c.TOTPSecretRef, c.LoginURL, c.Note})
		}
	}
	f.pad()
	return f
}

func (f *targetForm) pad() {
	f.options()
	for range spareRows {
		f.Scope = append(f.Scope, scopeRow{Role: string(enums.RoleTestable)})
		f.Exclusions = append(f.Exclusions, exclusionRow{Type: string(enums.ExclHostname)})
		f.Credentials = append(f.Credentials, credentialRow{})
	}
}

func at(vals []string, i int) string {
	if i < len(vals) {
		return strings.TrimSpace(vals[i])
	}
	return ""
}

// parseTargetForm reads the submitted rows. fixedName is set when editing: the name is the identity
// of the target and is taken from the URL, never from the form.
func parseTargetForm(v url.Values, fixedName string) *targetForm {
	f := &targetForm{
		IsEdit:      fixedName != "",
		Name:        strings.TrimSpace(v.Get("name")),
		Owner:       strings.TrimSpace(v.Get("owner")),
		Environment: v.Get("environment"),
	}
	if fixedName != "" {
		f.Name = fixedName
	}
	for i := range min(len(v["scope_value"]), maxRows) {
		row := scopeRow{at(v["scope_value"], i), at(v["scope_type"], i), at(v["scope_role"], i), at(v["scope_ports"], i)}
		if row.Value != "" {
			f.Scope = append(f.Scope, row)
		}
	}
	for i := range min(len(v["excl_value"]), maxRows) {
		row := exclusionRow{at(v["excl_type"], i), at(v["excl_value"], i), at(v["excl_host"], i), at(v["excl_reason"], i)}
		if row.Value != "" {
			f.Exclusions = append(f.Exclusions, row)
		}
	}
	for i := range min(len(v["cred_name"]), maxRows) {
		row := credentialRow{at(v["cred_name"], i), at(v["cred_role"], i), at(v["cred_tenant"], i), at(v["cred_username_ref"], i),
			at(v["cred_secret_ref"], i), at(v["cred_totp_ref"], i), at(v["cred_login_url"], i), at(v["cred_note"], i)}
		if row.Name != "" {
			f.Credentials = append(f.Credentials, row)
		}
	}
	return f
}

// inferEntryType picks the entry type from the shape of the value when the user chose "auto".
func inferEntryType(value string) enums.ScopeEntryType {
	switch {
	case strings.HasPrefix(value, "*."):
		return enums.EntryWildcard
	case strings.Contains(value, "/"):
		return enums.EntryCIDR
	}
	if _, err := netutil.ParseIP(value); err == nil {
		return enums.EntryIP
	}
	return enums.EntryHostname
}

func parsePorts(s string) ([]int, error) {
	if s == "" {
		return nil, nil
	}
	var out []int
	for _, part := range strings.Split(s, ",") {
		p, err := strconv.Atoi(strings.TrimSpace(part))
		if err != nil {
			return nil, fmt.Errorf("port %q は数値で指定してください", part)
		}
		out = append(out, p)
	}
	return out, nil
}

// build converts the form into a validated target. All validation is done by the same code that
// validates target YAML files, so the GUI cannot register anything the CLI would reject. On error
// the form keeps the submitted rows and gains spare rows again for re-display.
func (f *targetForm) build() (*target.Target, error) {
	t := &target.Target{Target: target.Meta{Name: f.Name, Owner: f.Owner, Environment: enums.Environment(f.Environment)}}
	var errs []error
	for _, row := range f.Scope {
		typ := enums.ScopeEntryType(row.Type)
		if row.Type == "" || row.Type == "auto" {
			typ = inferEntryType(row.Value)
		}
		ports, err := parsePorts(row.Ports)
		if err != nil {
			errs = append(errs, fmt.Errorf("scope %q: %w", row.Value, err))
		}
		t.Scope = append(t.Scope, target.ScopeEntry{Value: row.Value, Type: typ, Role: enums.ScopeRole(row.Role), Ports: ports})
	}
	for _, row := range f.Exclusions {
		t.Exclusions = append(t.Exclusions, target.ScopeExclusion{
			Value: row.Value, Type: enums.ExclusionType(row.Type), Host: row.Host, Reason: row.Reason})
	}
	for _, row := range f.Credentials {
		t.Credentials = append(t.Credentials, target.CredentialRef{
			Name: row.Name, Role: row.Role, Tenant: row.Tenant, UsernameRef: row.UsernameRef, SecretRef: row.SecretRef,
			TOTPSecretRef: row.TOTPRef, LoginURL: row.LoginURL, Note: row.Note})
	}
	if err := t.Normalize(); err != nil {
		errs = append(errs, err)
	}
	if err := errors.Join(errs...); err != nil {
		// A value that is not a reference may be a password typed by mistake. Never echo it back
		// into the page (design §14.6: no secret values in the GUI).
		for i := range f.Credentials {
			c := &f.Credentials[i]
			for _, ref := range []*string{&c.UsernameRef, &c.SecretRef, &c.TOTPRef} {
				if *ref != "" && !target.IsSecretRef(*ref) {
					*ref = ""
				}
			}
		}
		f.pad()
		return nil, err
	}
	return t, nil
}

// ---------------------------------------------------------------- manifest form

type evidenceRow struct{ Entry, Method, Reference, VerifiedBy string }

type modeOption struct {
	Mode    enums.ScanMode
	Checked bool
}

// manifestForm is the state of the authorization manifest form.
type manifestForm struct {
	TargetName   string
	Environment  enums.Environment
	ScopeHash    string
	Scope        []target.ScopeEntry
	Exclusions   []target.ScopeExclusion
	Approver     string
	RequestedBy  string
	ValidFrom    string
	ValidUntil   string
	Modes        []modeOption
	MaxRate      string
	AllowState   bool
	AllowProd    bool
	Evidence     []evidenceRow
	PublicIPs    []string
	Confirmed    bool
	Error        string
	selectedMode []enums.ScanMode
}

func (f *manifestForm) setTarget(t *target.Target) {
	f.TargetName, f.Environment, f.ScopeHash = t.Target.Name, t.Target.Environment, t.ScopeHash()
	f.Scope, f.Exclusions = t.Scope, t.Exclusions
	f.PublicIPs = nil
	for _, e := range t.PublicIPEntries() {
		if e.Role == enums.RoleTestable {
			f.PublicIPs = append(f.PublicIPs, e.Value)
		}
	}
	f.Modes = nil
	for _, m := range enums.AllScanModes {
		f.Modes = append(f.Modes, modeOption{m, slices.Contains(f.selectedMode, m)})
	}
	for len(f.Evidence) < max(len(f.PublicIPs), 1)+1 {
		f.Evidence = append(f.Evidence, evidenceRow{})
	}
}

// newManifestForm proposes the safest starting point: enumeration only, a 30-day window, the
// default rate limit and no state changes.
func newManifestForm(t *target.Target, now time.Time) *manifestForm {
	f := &manifestForm{
		ValidFrom:    now.UTC().Format(dateTimeLocal),
		ValidUntil:   now.UTC().Add(30 * 24 * time.Hour).Format(dateTimeLocal),
		MaxRate:      "2",
		selectedMode: []enums.ScanMode{enums.ModeEnumerationOnly},
	}
	f.setTarget(t)
	return f
}

func parseManifestForm(v url.Values, t *target.Target) *manifestForm {
	f := &manifestForm{
		Approver:    strings.TrimSpace(v.Get("approver")),
		RequestedBy: strings.TrimSpace(v.Get("requested_by")),
		ValidFrom:   strings.TrimSpace(v.Get("valid_from")),
		ValidUntil:  strings.TrimSpace(v.Get("valid_until")),
		MaxRate:     strings.TrimSpace(v.Get("max_rate")),
		AllowState:  v.Get("allow_state") == "on",
		AllowProd:   v.Get("allow_prod") == "on",
		Confirmed:   v.Get("confirm") == "on",
	}
	for _, m := range v["modes"] {
		f.selectedMode = append(f.selectedMode, enums.ScanMode(m))
	}
	for i := range min(len(v["ev_entry"]), maxRows) {
		row := evidenceRow{at(v["ev_entry"], i), at(v["ev_method"], i), at(v["ev_reference"], i), at(v["ev_verified_by"], i)}
		if row.Entry != "" {
			f.Evidence = append(f.Evidence, row)
		}
	}
	f.setTarget(t)
	return f
}

func parseUTC(name, s string) (time.Time, error) {
	t, err := time.ParseInLocation(dateTimeLocal, s, time.UTC)
	if err != nil {
		return time.Time{}, fmt.Errorf("%s は UTC の日時（例: 2026-12-15T00:00）で指定してください", name)
	}
	return t, nil
}

// build converts the form into a manifest bound to the target's current scope hash. The operator
// must tick the confirmation box: the manifest is a statement that testing this exact scope is
// authorized (design §14.8).
func (f *manifestForm) build(t *target.Target) (*target.Manifest, error) {
	var errs []error
	if !f.Confirmed {
		errs = append(errs, errors.New("対象の所有者から、上記 scope のテスト許可を得ていることを確認してください"))
	}
	from, err := parseUTC("有効期間の開始", f.ValidFrom)
	errs = append(errs, err)
	until, err := parseUTC("有効期間の終了", f.ValidUntil)
	errs = append(errs, err)
	rate, err := strconv.ParseFloat(f.MaxRate, 64)
	if err != nil {
		errs = append(errs, errors.New("最大 rate limit は数値で指定してください"))
	}
	for _, m := range f.selectedMode {
		if !slices.Contains(enums.AllScanModes, m) {
			errs = append(errs, fmt.Errorf("不正な scan mode: %q", m))
		}
	}
	m := &target.Manifest{
		Target:                      t.Target.Name,
		Approver:                    f.Approver,
		RequestedBy:                 f.RequestedBy,
		ValidFrom:                   target.Timestamp{Time: from},
		ValidUntil:                  target.Timestamp{Time: until},
		AllowedModes:                f.selectedMode,
		ScopeHash:                   t.ScopeHash(),
		MaxRateLimitRPS:             rate,
		AllowStateChangingTests:     f.AllowState,
		AllowProductionStateChanges: f.AllowProd,
	}
	for _, row := range f.Evidence {
		if row.Entry != "" {
			m.IPOwnershipEvidence = append(m.IPOwnershipEvidence, target.IPOwnershipEvidence{
				Entry: row.Entry, Method: row.Method, Reference: row.Reference, VerifiedBy: row.VerifiedBy})
		}
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	if err := m.Validate(); err != nil {
		return nil, err
	}
	return m, nil
}
