// Package enums defines the fixed state values shared by config, DB, policy and artifacts
// (design §12.1: state values are enums, never free-form strings).
//
// Every enum has an All* slice, which is the single source for validation, for the CHECK
// constraints in package db and for artifact validation. Types that are read from YAML / JSON
// implement encoding.TextUnmarshaler so unknown values are rejected while decoding.
package enums

import (
	"fmt"
	"slices"
)

type enum interface {
	~string
}

// parse validates s against the allowed values and returns it as T.
func parse[T enum](kind string, s string, all []T) (T, error) {
	v := T(s)
	if slices.Contains(all, v) {
		return v, nil
	}
	return "", fmt.Errorf("invalid %s %q (allowed: %v)", kind, s, all)
}

func unmarshalText[T enum](kind string, dst *T, text []byte, all []T) error {
	v, err := parse(kind, string(text), all)
	if err != nil {
		return err
	}
	*dst = v
	return nil
}

// ---------------------------------------------------------------- Environment

// Environment is what a target represents (design §12.4 target.environment). State changes are
// denied by default on EnvProduction.
type Environment string

// Environments.
const (
	EnvLab            Environment = "lab"
	EnvStaging        Environment = "staging"
	EnvProductionLike Environment = "production_like"
	EnvProduction     Environment = "production"
)

// AllEnvironments lists every valid Environment.
var AllEnvironments = []Environment{EnvLab, EnvStaging, EnvProductionLike, EnvProduction}

// UnmarshalText validates the value while decoding.
func (e *Environment) UnmarshalText(b []byte) error {
	return unmarshalText("environment", e, b, AllEnvironments)
}

// ---------------------------------------------------------------- Scope

// ScopeEntryType is the kind of a scope entry (design §12.4 scope[].type).
type ScopeEntryType string

// Scope entry types. EntryWildcard ("*.example.com") matches subdomains only, not the apex.
const (
	EntryHostname ScopeEntryType = "hostname"
	EntryWildcard ScopeEntryType = "wildcard"
	EntryIP       ScopeEntryType = "ip"
	EntryCIDR     ScopeEntryType = "cidr"
)

// AllScopeEntryTypes lists every valid ScopeEntryType.
var AllScopeEntryTypes = []ScopeEntryType{EntryHostname, EntryWildcard, EntryIP, EntryCIDR}

// UnmarshalText validates the value while decoding.
func (e *ScopeEntryType) UnmarshalText(b []byte) error {
	return unmarshalText("scope entry type", e, b, AllScopeEntryTypes)
}

// ScopeRole says how a scope entry may be used (design §12.4 scope[].role).
type ScopeRole string

// Scope roles. RoleTestable hosts may be actively tested. RoleSupportingOnly hosts (identity
// provider, CDN, ...) may only receive normal workflow traffic and never yield findings.
const (
	RoleTestable       ScopeRole = "testable"
	RoleSupportingOnly ScopeRole = "supporting_only"
)

// AllScopeRoles lists every valid ScopeRole.
var AllScopeRoles = []ScopeRole{RoleTestable, RoleSupportingOnly}

// UnmarshalText validates the value while decoding.
func (e *ScopeRole) UnmarshalText(b []byte) error {
	return unmarshalText("scope role", e, b, AllScopeRoles)
}

// ExclusionType is the kind of a scope exclusion. Exclusions take precedence over inclusions.
type ExclusionType string

// Exclusion types. ExclPathPrefix excludes a path below a host; the others exclude whole hosts.
const (
	ExclHostname   ExclusionType = "hostname"
	ExclWildcard   ExclusionType = "wildcard"
	ExclIP         ExclusionType = "ip"
	ExclCIDR       ExclusionType = "cidr"
	ExclPathPrefix ExclusionType = "path_prefix"
)

// AllExclusionTypes lists every valid ExclusionType.
var AllExclusionTypes = []ExclusionType{ExclHostname, ExclWildcard, ExclIP, ExclCIDR, ExclPathPrefix}

// UnmarshalText validates the value while decoding.
func (e *ExclusionType) UnmarshalText(b []byte) error {
	return unmarshalText("exclusion type", e, b, AllExclusionTypes)
}

// ---------------------------------------------------------------- Scan

// ScanMode selects what a scan is allowed to do (design §9.3). The authorization manifest lists
// the modes it permits.
type ScanMode string

// Scan modes. ModeEnumerationOnly maps the attack surface without sign-in attempts or payloads.
const (
	ModeEnumerationOnly ScanMode = "enumeration_only"
	ModeUnauthenticated ScanMode = "unauthenticated"
	ModeAuthenticated   ScanMode = "authenticated"
	ModeWhiteBox        ScanMode = "white_box"
	ModeDiff            ScanMode = "diff"
)

// AllScanModes lists every valid ScanMode.
var AllScanModes = []ScanMode{ModeEnumerationOnly, ModeUnauthenticated, ModeAuthenticated, ModeWhiteBox, ModeDiff}

// ParseScanMode validates a scan mode given on the command line.
func ParseScanMode(s string) (ScanMode, error) { return parse("scan mode", s, AllScanModes) }

// UnmarshalText validates the value while decoding.
func (e *ScanMode) UnmarshalText(b []byte) error {
	return unmarshalText("scan mode", e, b, AllScanModes)
}

// ScanState is the state of a scan (design §9.2). Only the Scan Orchestrator changes it.
type ScanState string

// Scan states, in the order of the normal flow, followed by the control states.
const (
	StateQueued               ScanState = "queued"
	StateAuthorizing          ScanState = "authorizing"
	StateMappingAttackSurface ScanState = "mapping_attack_surface"
	StateVerifyingAccounts    ScanState = "verifying_accounts"
	StateTestingEndpoints     ScanState = "testing_endpoints"
	StateSweepingGaps         ScanState = "sweeping_gaps"
	StateVerifyingFindings    ScanState = "verifying_findings"
	StateWritingReport        ScanState = "writing_report"
	StateCompleted            ScanState = "completed"
	StatePaused               ScanState = "paused"
	StateResuming             ScanState = "resuming"
	StateStopped              ScanState = "stopped"
	StateFailed               ScanState = "failed"
)

// AllScanStates lists every valid ScanState.
var AllScanStates = []ScanState{
	StateQueued, StateAuthorizing, StateMappingAttackSurface, StateVerifyingAccounts, StateTestingEndpoints,
	StateSweepingGaps, StateVerifyingFindings, StateWritingReport, StateCompleted, StatePaused, StateResuming,
	StateStopped, StateFailed,
}

// UnmarshalText validates the value while decoding.
func (e *ScanState) UnmarshalText(b []byte) error {
	return unmarshalText("scan state", e, b, AllScanStates)
}

// CoverageStatus is the state of one coverage cell (design §11.1).
type CoverageStatus string

// Coverage statuses. CoverageBlocked cells must name their blocker so that gaps stay visible.
const (
	CoverageOpen          CoverageStatus = "open"
	CoverageTested        CoverageStatus = "tested"
	CoverageFinding       CoverageStatus = "finding"
	CoverageNotApplicable CoverageStatus = "not_applicable"
	CoverageBlocked       CoverageStatus = "blocked"
)

// AllCoverageStatuses lists every valid CoverageStatus.
var AllCoverageStatuses = []CoverageStatus{
	CoverageOpen, CoverageTested, CoverageFinding, CoverageNotApplicable, CoverageBlocked,
}

// UnmarshalText validates the value while decoding.
func (e *CoverageStatus) UnmarshalText(b []byte) error {
	return unmarshalText("coverage status", e, b, AllCoverageStatuses)
}

// ---------------------------------------------------------------- Findings

// FindingStatus is the lifecycle state of a confirmed finding.
type FindingStatus string

// Finding statuses.
const (
	FindingOpen      FindingStatus = "open"
	FindingTriaged   FindingStatus = "triaged"
	FindingFixed     FindingStatus = "fixed"
	FindingDismissed FindingStatus = "dismissed"
)

// AllFindingStatuses lists every valid FindingStatus.
var AllFindingStatuses = []FindingStatus{FindingOpen, FindingTriaged, FindingFixed, FindingDismissed}

// UnmarshalText validates the value while decoding.
func (e *FindingStatus) UnmarshalText(b []byte) error {
	return unmarshalText("finding status", e, b, AllFindingStatuses)
}

// FindingConfidence is the confidence of a recorded finding. Only verified findings are
// recorded (design §15.1), so "confirmed" is the only value.
type FindingConfidence string

// ConfidenceConfirmed means the Verifier reproduced the finding against the live target.
const ConfidenceConfirmed FindingConfidence = "confirmed"

// AllFindingConfidences lists every valid FindingConfidence.
var AllFindingConfidences = []FindingConfidence{ConfidenceConfirmed}

// UnmarshalText validates the value while decoding.
func (e *FindingConfidence) UnmarshalText(b []byte) error {
	return unmarshalText("finding confidence", e, b, AllFindingConfidences)
}

// Severity rates a finding by the capability the weakness grants, not by how far testing went.
type Severity string

// Severities, highest first.
const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityInfo     Severity = "info"
)

// AllSeverities lists every valid Severity.
var AllSeverities = []Severity{SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow, SeverityInfo}

// UnmarshalText validates the value while decoding.
func (e *Severity) UnmarshalText(b []byte) error {
	return unmarshalText("severity", e, b, AllSeverities)
}

// VerifierVerdict is the Verifier's judgement on a candidate finding (design §12.9). Only
// "confirmed" candidates become findings; the others stay out of findings and are tracked as
// coverage gaps or blockers.
type VerifierVerdict string

// Verifier verdicts.
const (
	VerdictConfirmed   VerifierVerdict = "confirmed"
	VerdictRejected    VerifierVerdict = "rejected"
	VerdictNeedsReview VerifierVerdict = "needs_review"
	VerdictBlocked     VerifierVerdict = "blocked"
)

// AllVerifierVerdicts lists every valid VerifierVerdict.
var AllVerifierVerdicts = []VerifierVerdict{VerdictConfirmed, VerdictRejected, VerdictNeedsReview, VerdictBlocked}

// UnmarshalText validates the value while decoding.
func (e *VerifierVerdict) UnmarshalText(b []byte) error {
	return unmarshalText("verifier verdict", e, b, AllVerifierVerdicts)
}

// RetestResult is the outcome of replaying a finding after a fix (design §12.6).
type RetestResult string

// Retest results.
const (
	RetestFixed             RetestResult = "fixed"
	RetestStillOpen         RetestResult = "still_open"
	RetestRegressed         RetestResult = "regressed"
	RetestBlocked           RetestResult = "blocked"
	RetestNeedsManualReview RetestResult = "needs_manual_review"
)

// AllRetestResults lists every valid RetestResult.
var AllRetestResults = []RetestResult{
	RetestFixed, RetestStillOpen, RetestRegressed, RetestBlocked, RetestNeedsManualReview,
}

// UnmarshalText validates the value while decoding.
func (e *RetestResult) UnmarshalText(b []byte) error {
	return unmarshalText("retest result", e, b, AllRetestResults)
}

// ---------------------------------------------------------------- Tasks

// TaskStatus is the state of one MapReduce task (design §10). A leased task whose lease expires
// returns to pending.
type TaskStatus string

// Task statuses.
const (
	TaskPending   TaskStatus = "pending"
	TaskLeased    TaskStatus = "leased"
	TaskSucceeded TaskStatus = "succeeded"
	TaskFailed    TaskStatus = "failed"
	TaskCancelled TaskStatus = "cancelled"
)

// AllTaskStatuses lists every valid TaskStatus.
var AllTaskStatuses = []TaskStatus{TaskPending, TaskLeased, TaskSucceeded, TaskFailed, TaskCancelled}

// ---------------------------------------------------------------- Policy

// ActionClass is the class of action evaluated by the Policy Engine (design §14.2).
type ActionClass string

// Action classes. ActionRead is a payload-free GET/HEAD/OPTIONS; any request carrying a validator
// payload is ActionPayloadRequest regardless of its HTTP method. The classes from ActionBulkRead
// onwards are always prohibited.
const (
	ActionRead                 ActionClass = "read"
	ActionPayloadRequest       ActionClass = "payload_request"
	ActionBrowserNavigation    ActionClass = "browser_navigation"
	ActionCrossTenantRead      ActionClass = "cross_tenant_read"
	ActionStateChange          ActionClass = "state_change"
	ActionBulkRead             ActionClass = "bulk_read"
	ActionCredentialHarvesting ActionClass = "credential_harvesting"
	ActionPersistence          ActionClass = "persistence"
	ActionExfiltration         ActionClass = "exfiltration"
	ActionDenialOfService      ActionClass = "denial_of_service"
	ActionShell                ActionClass = "shell"
	ActionExternalNotification ActionClass = "external_notification"
)

// AllActionClasses lists every valid ActionClass.
var AllActionClasses = []ActionClass{
	ActionRead, ActionPayloadRequest, ActionBrowserNavigation, ActionCrossTenantRead, ActionStateChange,
	ActionBulkRead, ActionCredentialHarvesting, ActionPersistence, ActionExfiltration, ActionDenialOfService,
	ActionShell, ActionExternalNotification,
}

// UnmarshalText validates the value while decoding.
func (e *ActionClass) UnmarshalText(b []byte) error {
	return unmarshalText("action class", e, b, AllActionClasses)
}

// Decision is the Policy Engine verdict (design §12.9).
type Decision string

// Decisions. DecisionRequiresApproval blocks the action until an operator approves it.
const (
	DecisionAllow            Decision = "allow"
	DecisionDeny             Decision = "deny"
	DecisionRequiresApproval Decision = "requires_approval"
)

// Enforcement states whether a control is technically enforced or a behavioral rule (design §14.1).
type Enforcement string

// Enforcement kinds. Behavioral rules depend on LLM instructions and are not a technical guarantee.
const (
	EnforcementTechnical              Enforcement = "technical"
	EnforcementBehavioral             Enforcement = "behavioral"
	EnforcementTechnicalAndBehavioral Enforcement = "technical_and_behavioral"
)

// TestObjectSource says how an object entered the test object ledger (design §14.2).
type TestObjectSource string

// Test object sources: prepared by the operator, or created by a test account during the scan.
const (
	ObjectFixture TestObjectSource = "fixture"
	ObjectCreated TestObjectSource = "created"
)

// AllTestObjectSources lists every valid TestObjectSource.
var AllTestObjectSources = []TestObjectSource{ObjectFixture, ObjectCreated}

// ParseFindingStatus validates a finding status from operator input.
func ParseFindingStatus(s string) (FindingStatus, error) {
	return parse("finding status", s, AllFindingStatuses)
}

// ParseCoverageStatus validates a coverage status from operator input (for example a filter).
func ParseCoverageStatus(s string) (CoverageStatus, error) {
	return parse("coverage status", s, AllCoverageStatuses)
}
