// Package policy implements the Policy Engine and the test object ledger (design §14.1, §14.2).
//
// Deny by default. Every decision states whether it is technically enforced or relies on behavioral
// rules, so reports and the GUI can show the residual risk honestly.
package policy

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/T3pp31/AgentRedTeaming/internal/enums"
	"github.com/T3pp31/AgentRedTeaming/internal/netutil"
	"github.com/T3pp31/AgentRedTeaming/internal/scope"
	"github.com/T3pp31/AgentRedTeaming/internal/snapshot"
)

var readMethods = []string{"GET", "HEAD", "OPTIONS"}

var authenticatedModes = []enums.ScanMode{enums.ModeAuthenticated, enums.ModeWhiteBox, enums.ModeDiff}

// ObjectRef identifies an object on the target by structured fields (never free text).
type ObjectRef struct {
	Host       string `json:"host"`
	ObjectType string `json:"object_type"`
	ObjectID   string `json:"object_id"`
}

// LedgerEntry is an object owned by a supplied test account.
type LedgerEntry struct {
	Ref        ObjectRef
	Source     enums.TestObjectSource
	Credential string
	Tenant     string
	CreatedAt  time.Time
}

// Ledger holds objects owned by supplied test accounts. It is updated only by deterministic code
// (fixtures from the operator, IDs parsed from creation responses), never by the LLM.
type Ledger struct {
	mu      sync.RWMutex
	entries map[string]LedgerEntry
	now     func() time.Time
}

// NewLedger returns an empty ledger that timestamps entries with the wall clock.
func NewLedger() *Ledger { return NewLedgerWithClock(time.Now) }

// NewLedgerWithClock returns an empty ledger using now as its time source (for tests).
func NewLedgerWithClock(now func() time.Time) *Ledger {
	return &Ledger{entries: map[string]LedgerEntry{}, now: now}
}

func ledgerKey(ref ObjectRef) (string, error) {
	h, err := netutil.NormalizeHost(ref.Host)
	if err != nil {
		return "", err
	}
	if ref.ObjectType == "" || ref.ObjectID == "" {
		return "", errors.New("object_type and object_id are required")
	}
	return h + "\x00" + ref.ObjectType + "\x00" + ref.ObjectID, nil
}

// RegisterFixture registers an operator-prepared object (e.g. a tenant-b project).
func (l *Ledger) RegisterFixture(ref ObjectRef, credential, tenant string) error {
	return l.add(ref, enums.ObjectFixture, credential, tenant)
}

// RegisterCreated registers an ID parsed from a creation response made with a test account session.
func (l *Ledger) RegisterCreated(ref ObjectRef, credential, tenant string) error {
	if credential == "" {
		return errors.New("created objects must be attributed to a test credential")
	}
	return l.add(ref, enums.ObjectCreated, credential, tenant)
}

func (l *Ledger) add(ref ObjectRef, src enums.TestObjectSource, credential, tenant string) error {
	k, err := ledgerKey(ref)
	if err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.entries[k] = LedgerEntry{Ref: ref, Source: src, Credential: credential, Tenant: tenant, CreatedAt: l.now().UTC()}
	return nil
}

// Lookup returns the entry for ref, if registered.
func (l *Ledger) Lookup(ref ObjectRef) (LedgerEntry, bool) {
	k, err := ledgerKey(ref)
	if err != nil {
		return LedgerEntry{}, false
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	e, ok := l.entries[k]
	return e, ok
}

// Len returns the number of registered test objects.
func (l *Ledger) Len() int {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return len(l.entries)
}

// ActionRequest is what a worker / validator asks permission for.
type ActionRequest struct {
	ActionClass   enums.ActionClass `json:"action_class"`
	URL           string            `json:"url"`
	Method        string            `json:"method"`
	Actor         string            `json:"actor"`
	TaskID        string            `json:"task_id,omitempty"`
	Credential    string            `json:"credential,omitempty"`
	Validator     string            `json:"validator,omitempty"`
	PayloadClass  string            `json:"payload_class,omitempty"`
	ObjectRef     *ObjectRef        `json:"object_ref,omitempty"`
	CreatesObject bool              `json:"creates_object,omitempty"`
	// SupportingHostReason asks the operator to approve an out-of-scope host that the normal
	// workflow depends on (e.g. an identity provider or CDN). It never grants access by itself.
	SupportingHostReason string `json:"supporting_host_reason,omitempty"`
}

// Decision is the Policy Engine verdict.
type Decision struct {
	Decision    enums.Decision    `json:"decision"`
	Rule        string            `json:"rule"`
	Reason      string            `json:"reason"`
	Enforcement enums.Enforcement `json:"enforcement"`
	ScopeEntry  string            `json:"scope_entry,omitempty"`
	Details     map[string]string `json:"details,omitempty"`
}

// Allowed reports whether the action may proceed. "requires_approval" is not allowed.
func (d Decision) Allowed() bool { return d.Decision == enums.DecisionAllow }

// NeedsApproval reports whether the action is blocked until an operator approves it.
func (d Decision) NeedsApproval() bool { return d.Decision == enums.DecisionRequiresApproval }

// AuditPayload combines the decision and request for the audit log.
func (d Decision) AuditPayload(r ActionRequest) map[string]any {
	return map[string]any{"decision": d, "request": r}
}

func deny(rule, reason string, enf enums.Enforcement, entry string) Decision {
	return Decision{Decision: enums.DecisionDeny, Rule: rule, Reason: reason, Enforcement: enf, ScopeEntry: entry}
}

func allow(rule, reason string, enf enums.Enforcement, entry string) Decision {
	return Decision{Decision: enums.DecisionAllow, Rule: rule, Reason: reason, Enforcement: enf, ScopeEntry: entry}
}

const tech = enums.EnforcementTechnical

// Engine evaluates actions against one policy snapshot.
type Engine struct {
	snap    snapshot.PolicySnapshot
	ledger  *Ledger
	matcher *scope.Matcher
	creds   map[string]snapshot.CredentialLabel
}

// NewEngine builds an engine. A nil ledger means no registered test objects.
func NewEngine(s snapshot.PolicySnapshot, ledger *Ledger) (*Engine, error) {
	m, err := s.Matcher()
	if err != nil {
		return nil, err
	}
	if ledger == nil {
		ledger = NewLedger()
	}
	creds := map[string]snapshot.CredentialLabel{}
	for _, c := range s.Credentials {
		creds[c.Name] = c
	}
	return &Engine{snap: s, ledger: ledger, matcher: m, creds: creds}, nil
}

// Evaluate returns the decision for req at time now.
func (e *Engine) Evaluate(req ActionRequest, now time.Time) Decision {
	s := e.snap
	method := strings.ToUpper(req.Method)
	if method == "" {
		method = "GET"
	}

	if !now.Before(s.AuthorizationValidUntil) {
		return deny("authorization_expired", "authorization window has ended", tech, "")
	}
	if !slices.Contains(enums.AllActionClasses, req.ActionClass) {
		return deny("unknown_action_class", fmt.Sprintf("unknown action class %q", req.ActionClass), tech, "")
	}
	if slices.Contains(s.ProhibitedActions, req.ActionClass) {
		return deny("prohibited_action", string(req.ActionClass)+" is prohibited",
			enums.EnforcementTechnicalAndBehavioral, "")
	}

	sd := e.matcher.CheckURL(req.URL)
	if !sd.Allowed {
		if d, ok := e.supportingHostRequest(req, sd); ok {
			return d
		}
		return deny("scope", sd.Reason, tech, "")
	}
	entry := sd.Entry.Label()

	if req.Credential != "" {
		if _, ok := e.creds[req.Credential]; !ok {
			return deny("unknown_credential", "credential is not part of this scan", tech, entry)
		}
		if !slices.Contains(authenticatedModes, s.Mode) {
			return deny("mode_credentials", fmt.Sprintf("mode %s does not use credentials", s.Mode), tech, entry)
		}
	}

	normalTraffic := req.ActionClass == enums.ActionRead || req.ActionClass == enums.ActionBrowserNavigation
	if sd.Role() == enums.RoleSupportingOnly && !normalTraffic {
		return deny("supporting_host", "supporting_only hosts allow normal workflow traffic only", tech, entry)
	}
	if s.Mode == enums.ModeEnumerationOnly && !normalTraffic {
		return deny("enumeration_only", "enumeration_only allows payload-free reads only", tech, entry)
	}

	switch req.ActionClass {
	case enums.ActionRead:
		if !slices.Contains(readMethods, method) {
			return deny("read_method", "method "+method+" is not a read method", tech, entry)
		}
		if req.PayloadClass != "" || req.Validator != "" {
			return deny("read_with_payload", "requests carrying payloads must use payload_request", tech, entry)
		}
		return allow("read", "payload-free read in scope", tech, entry)

	case enums.ActionBrowserNavigation:
		return allow("browser_navigation", "normal navigation in scope; purchases/notifications must be avoided",
			enums.EnforcementTechnicalAndBehavioral, entry)

	case enums.ActionPayloadRequest:
		if req.Validator == "" || !slices.Contains(s.AllowedValidators, req.Validator) {
			return deny("validator_not_allowlisted", "validator is not allowlisted", tech, entry)
		}
		if req.PayloadClass == "" || !slices.Contains(s.AllowedPayloadClasses, req.PayloadClass) {
			return deny("payload_class", "payload class is not allowed", tech, entry)
		}
		if !slices.Contains(readMethods, method) {
			if d, blocked := e.stateChangeGate(entry); blocked {
				return d
			}
		}
		return allow("payload_request", "allowlisted validator payload; side effects are a behavioral rule",
			enums.EnforcementTechnicalAndBehavioral, entry)

	case enums.ActionCrossTenantRead:
		if req.Credential == "" {
			return deny("cross_tenant_credential", "cross-tenant reads need a test credential", tech, entry)
		}
		if !slices.Contains(readMethods, method) {
			return deny("cross_tenant_method", "cross-tenant proof must be a read", tech, entry)
		}
		led, ok := e.ledgerEntry(req, sd.URL)
		if !ok {
			return deny("ledger_required", "cross-tenant read target must be a registered test object", tech, entry)
		}
		d := allow("cross_tenant_read", "read of a registered test object for isolation proof (single record)",
			enums.EnforcementTechnicalAndBehavioral, entry)
		d.Details = map[string]string{"owner_credential": led.Credential, "owner_tenant": led.Tenant}
		return d

	case enums.ActionStateChange:
		if d, blocked := e.stateChangeGate(entry); blocked {
			return d
		}
		if req.Credential == "" {
			return deny("state_change_credential", "state changes must run as a test account", tech, entry)
		}
		if req.ObjectRef == nil {
			if req.CreatesObject && method == "POST" {
				return allow("create_in_test_account", "object creation inside a test account",
					enums.EnforcementTechnicalAndBehavioral, entry)
			}
			return deny("object_ref_required", "state changes must declare a structured object_ref", tech, entry)
		}
		if _, ok := e.ledgerEntry(req, sd.URL); !ok {
			return deny("ledger_required", "state changes are only allowed on registered test objects", tech, entry)
		}
		return allow("state_change_test_object", "state change on a registered test object", tech, entry)
	}
	return deny("default_deny", "no rule allows "+string(req.ActionClass), tech, entry)
}

// supportingHostRequest turns a normal-workflow request to an unlisted host into
// "requires_approval" (design §12.3, §12.9). The request stays blocked: only an operator can add the
// host, and only as supporting_only, through PolicySnapshot.AmendWithSupportingHost. Excluded hosts,
// IP literals, malformed URLs and anything other than payload-free traffic are plain denials.
func (e *Engine) supportingHostRequest(req ActionRequest, sd scope.Decision) (Decision, bool) {
	if strings.TrimSpace(req.SupportingHostReason) == "" || sd.Reason != "out_of_scope_host" || sd.URL == nil {
		return Decision{}, false
	}
	if sd.URL.IP.IsValid() || !slices.Contains(scope.SupportingDefaultPorts, sd.URL.Port) {
		return Decision{}, false
	}
	if req.ActionClass != enums.ActionRead && req.ActionClass != enums.ActionBrowserNavigation {
		return Decision{}, false
	}
	if req.PayloadClass != "" || req.Validator != "" || req.ObjectRef != nil {
		return Decision{}, false
	}
	return Decision{
		Decision:    enums.DecisionRequiresApproval,
		Rule:        "supporting_host_approval",
		Reason:      "host is not in scope; operator approval is required to add it as supporting_only",
		Enforcement: tech,
		Details:     map[string]string{"host": sd.URL.Host, "requested_reason": req.SupportingHostReason},
	}, true
}

func (e *Engine) stateChangeGate(entry string) (Decision, bool) {
	if !e.snap.AllowStateChangingTests {
		return deny("state_change_disabled", "state-changing tests are disabled", tech, entry), true
	}
	if e.snap.Environment == enums.EnvProduction && !e.snap.AllowProductionStateChanges {
		return deny("production_state_change", "state changes in production are disabled by default", tech, entry), true
	}
	return Decision{}, false
}

func (e *Engine) ledgerEntry(req ActionRequest, u *scope.NormalizedURL) (LedgerEntry, bool) {
	if req.ObjectRef == nil || u == nil {
		return LedgerEntry{}, false
	}
	h, err := netutil.NormalizeHost(req.ObjectRef.Host)
	if err != nil || h != u.Host {
		return LedgerEntry{}, false
	}
	return e.ledger.Lookup(*req.ObjectRef)
}
