// Package broker is the trusted execution broker: typed operations, connection
// capabilities, organisation policy, consent grants, revalidation, required
// hooks, credential resolution and audit. The paired operator alone can reuse
// saved grants. Agent proposals require an independent, action-specific decision.
package broker

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/source"
)

// Family is an activity family. Each has distinct routes and capabilities.
type Family string

const (
	FamilyRead      Family = "read"
	FamilyReview    Family = "review"
	FamilyPublish   Family = "publish"
	FamilyWrite     Family = "write"
	FamilyExport    Family = "export"
	FamilyInference Family = "inference"
	FamilyAdmin     Family = "admin"
	FamilyTool      Family = "tool"
)

// Grant kinds.
const (
	GrantOnce   = "once"
	GrantExact  = "exact"
	GrantScoped = "scoped"
)

// OpSpec describes a registered operation. Operations are defined in code, not by views or agents.
type OpSpec struct {
	ID            string        `json:"id"`
	Family        Family        `json:"family"`
	Provider      string        `json:"provider"`
	Title         string        `json:"title"`
	Route         string        `json:"route"`
	AllowedGrants []string      `json:"allowedGrants"`
	MaxSavedUses  int           `json:"maxSavedUses"`
	MaxSavedTTL   time.Duration `json:"-"`
	Irreversible  bool          `json:"irreversible"`
}

// Catalog of write operations available in M1.
var Catalog = map[string]OpSpec{
	"github.review.approve": {ID: "github.review.approve", Family: FamilyReview, Provider: "github", Title: "Approve pull request",
		Route: "/v1/review/github/approve", AllowedGrants: []string{GrantOnce, GrantExact}, MaxSavedUses: 3, MaxSavedTTL: 24 * time.Hour, Irreversible: false},
	"discord.message.publish": {ID: "discord.message.publish", Family: FamilyPublish, Provider: "discord", Title: "Post message to channel",
		Route: "/v1/publish/discord/message", AllowedGrants: []string{GrantOnce, GrantExact, GrantScoped}, MaxSavedUses: 10, MaxSavedTTL: 24 * time.Hour, Irreversible: true},
}

// Connection modes.
const (
	ModeReadOnly  = "read-only"
	ModeWriteOnly = "write-only"
	ModeReadWrite = "read-write"
	ModeDisabled  = "disabled"
)

// Connection is an operator-configured connection profile.
type Connection struct {
	ID            string   `json:"id"`
	Provider      string   `json:"provider"`
	Title         string   `json:"title"`
	Account       string   `json:"account"`
	Tenant        string   `json:"tenant"`
	Mode          string   `json:"mode"`
	ReadOps       []string `json:"readOps"`
	WriteOps      []string `json:"writeOps"`
	Targets       []string `json:"targets"`
	CredentialRef string   `json:"-"`
	HasCredential bool     `json:"hasCredential"`
	Egress        []string `json:"egress"`
	Simulated     bool     `json:"simulated"`
}

// CanRead reports whether reads are permitted.
func (c *Connection) CanRead() bool { return c.Mode == ModeReadOnly || c.Mode == ModeReadWrite }

// CanWrite reports whether writes are permitted.
func (c *Connection) CanWrite() bool { return c.Mode == ModeWriteOnly || c.Mode == ModeReadWrite }

// SupportsMode reports whether the connection advertises operations for a mode.
func (c *Connection) SupportsMode(mode string) bool {
	switch mode {
	case ModeDisabled:
		return true
	case ModeReadOnly:
		return len(c.ReadOps) > 0
	case ModeWriteOnly:
		return len(c.WriteOps) > 0
	case ModeReadWrite:
		return len(c.ReadOps) > 0 && len(c.WriteOps) > 0
	default:
		return false
	}
}

func (c Connection) clone() Connection {
	c.ReadOps = slices.Clone(c.ReadOps)
	c.WriteOps = slices.Clone(c.WriteOps)
	c.Targets = slices.Clone(c.Targets)
	c.Egress = slices.Clone(c.Egress)
	return c
}

// OrgPolicy is administrator policy that always prevails over saved consent.
type OrgPolicy struct {
	Version            int                 `json:"version"`
	DenyOperations     []string            `json:"denyOperations"`
	MaxPublishAudience int                 `json:"maxPublishAudience"`
	RequireHooks       map[string][]string `json:"requireHooks"`
	// Processors lists model/agent processors and the most sensitive data
	// classification each may receive.
	Processors map[string]source.Classification `json:"processors"`
	// FixtureRequest is a bootstrap consent for one exact in-process fixture
	// registration. Never derive a grant from the processor ceiling alone.
	FixtureRequest *FixtureRequestGrant `json:"-"`
}

func (p OrgPolicy) clone() OrgPolicy {
	out := p
	if p.FixtureRequest != nil {
		g := *p.FixtureRequest
		g.Scope = g.Scope.clone()
		out.FixtureRequest = &g
	}
	out.DenyOperations = slices.Clone(p.DenyOperations)
	out.RequireHooks = make(map[string][]string, len(p.RequireHooks))
	for op, ids := range p.RequireHooks {
		out.RequireHooks[op] = slices.Clone(ids)
	}
	out.Processors = make(map[string]source.Classification, len(p.Processors))
	for id, class := range p.Processors {
		out.Processors[id] = class
	}
	return out
}

// DataRef references an observed item used to compose a proposal.
type DataRef struct {
	SourceID string `json:"sourceId"`
	ItemID   string `json:"itemId"`
}

// DataUse is the resolved provenance of a DataRef.
type DataUse struct {
	SourceID       string                `json:"sourceId"`
	ItemID         string                `json:"itemId"`
	Known          bool                  `json:"known"`
	Classification source.Classification `json:"classification"`
	Simulated      bool                  `json:"simulated"`
	Collector      string                `json:"collector,omitempty"`
	ConnectionID   string                `json:"connectionId,omitempty"`
	Method         string                `json:"method,omitempty"`
	Observation    string                `json:"observation,omitempty"`
}

// Effective is the fully resolved request shown to the operator and rechecked before execution.
type Effective struct {
	Binding           Binding               `json:"binding"`
	PolicyVersion     int                   `json:"policyVersion"`
	ContextDigest     string                `json:"contextDigest"`
	Operation         string                `json:"operation"`
	Family            Family                `json:"family"`
	Title             string                `json:"title"`
	Provider          string                `json:"provider"`
	ConnectionID      string                `json:"connectionId"`
	Account           string                `json:"account"`
	Tenant            string                `json:"tenant"`
	Destination       string                `json:"destination"`
	DestinationID     string                `json:"destinationId"`
	Audience          string                `json:"audience"`
	AudienceSize      int                   `json:"audienceSize"`
	TargetRevision    string                `json:"targetRevision,omitempty"`
	Payload           string                `json:"payload"`
	Facts             [][2]string           `json:"facts"`
	Data              []DataUse             `json:"data"`
	MaxClassification source.Classification `json:"maxClassification"`
	ProvenanceKnown   bool                  `json:"provenanceKnown"`
	Proposer          string                `json:"proposer"`
	Rationale         string                `json:"rationale,omitempty"`
	RequiredHooks     []string              `json:"requiredHooks"`
	Irreversible      bool                  `json:"irreversible"`
	Simulated         bool                  `json:"simulated"`
	Digest            string                `json:"digest"`
}

// Only closed, JSON-safe broker records are hashed here. No delimiter-dependent
// field packing. Observations with fallible fields are encoded before hashing.
func digest(domain string, value any) string {
	raw, err := json.Marshal([]any{"ctrlaltdek/consent/v2", domain, value})
	if err != nil {
		panic(err) // programming error: unsupported broker record type
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// ComputeDigest binds the entire resolved request, not its own digest.
func (e Effective) ComputeDigest() string {
	e.Digest = ""
	return digest("request", e)
}

// Only the text of a scoped channel post may vary. Changes to provenance,
// audience, rationale, checks or other material facts require fresh consent.
func (e Effective) scopeDigest() string {
	e.Digest, e.Payload = "", ""
	return digest("publish-scope", e)
}

func (e Effective) allowsSaved() bool {
	return e.Binding.Origin == operatorOrigin && e.ProvenanceKnown &&
		(e.MaxClassification == source.Public || e.MaxClassification == source.Internal)
}

// PayloadDigest hashes only the payload text.
func (e *Effective) PayloadDigest() string {
	sum := sha256.Sum256([]byte(e.Payload))
	return hex.EncodeToString(sum[:])
}

// Check is one pre-execution verification.
type Check struct {
	Name   string `json:"name"`
	Status string `json:"status"` // pass | fail | skipped
	Detail string `json:"detail"`
}

// Decision records how an action was authorised or denied.
type Decision struct {
	By              string    `json:"by"`
	At              time.Time `json:"at"`
	Choice          string    `json:"choice"`
	GrantID         string    `json:"grantId,omitempty"`
	Auto            bool      `json:"auto"`
	ActionID        string    `json:"actionId"`
	EffectiveDigest string    `json:"effectiveDigest"`
	GrantDigest     string    `json:"grantDigest,omitempty"`
}

// Outcome is the result of execution.
type Outcome struct {
	At                time.Time `json:"at"`
	Result            string    `json:"result"` // succeeded | failed | unknown
	ProviderRequestID string    `json:"providerRequestId,omitempty"`
	Detail            string    `json:"detail"`
	Simulated         bool      `json:"simulated"`
}

// Action states.
const (
	StatePending   = "pending"
	StateExecuting = "executing"
	StateSucceeded = "succeeded"
	StateFailed    = "failed"
	StateUnknown   = "unknown"
	StateDenied    = "denied"
	StateBlocked   = "blocked"
	StateStale     = "stale"
	StateCancelled = "cancelled"
)

// Action is one proposed operation and its lifecycle.
type Action struct {
	ID             string    `json:"id"`
	CreatedAt      time.Time `json:"createdAt"`
	UpdatedAt      time.Time `json:"updatedAt"`
	State          string    `json:"state"`
	Effective      Effective `json:"effective"`
	Intent         []byte    `json:"intent"`
	Reasons        []string  `json:"reasons,omitempty"`
	AllowedChoices []string  `json:"allowedChoices"`
	Decision       *Decision `json:"decision,omitempty"`
	Checks         []Check   `json:"checks,omitempty"`
	Outcome        *Outcome  `json:"outcome,omitempty"`
	Attempts       int       `json:"attempts"`
}

func (a Action) clone() Action {
	a.Intent = slices.Clone(a.Intent)
	a.Reasons = slices.Clone(a.Reasons)
	a.AllowedChoices = slices.Clone(a.AllowedChoices)
	a.Checks = slices.Clone(a.Checks)
	a.Effective.Facts = slices.Clone(a.Effective.Facts)
	a.Effective.Data = slices.Clone(a.Effective.Data)
	a.Effective.RequiredHooks = slices.Clone(a.Effective.RequiredHooks)
	if a.Decision != nil {
		d := *a.Decision
		a.Decision = &d
	}
	if a.Outcome != nil {
		o := *a.Outcome
		a.Outcome = &o
	}
	return a
}

// Grant is a saved or single-use consent.
type Grant struct {
	Binding           Binding               `json:"binding"`
	ScopeDigest       string                `json:"scopeDigest,omitempty"`
	ID                string                `json:"id"`
	Kind              string                `json:"kind"`
	CreatedAt         time.Time             `json:"createdAt"`
	CreatedBy         string                `json:"createdBy"`
	ExpiresAt         time.Time             `json:"expiresAt"`
	Operation         string                `json:"operation"`
	ConnectionID      string                `json:"connectionId"`
	Account           string                `json:"account"`
	DestinationID     string                `json:"destinationId"`
	Destination       string                `json:"destination"`
	AudienceSize      int                   `json:"audienceSize"`
	TargetRevision    string                `json:"targetRevision,omitempty"`
	PayloadDigest     string                `json:"payloadDigest,omitempty"`
	EffectiveDigest   string                `json:"effectiveDigest,omitempty"`
	MaxClassification source.Classification `json:"maxClassification"`
	ActionID          string                `json:"actionId,omitempty"`
	MaxUses           int                   `json:"maxUses"`
	Uses              int                   `json:"uses"`
	Revoked           bool                  `json:"revoked"`
	RevokedAt         time.Time             `json:"revokedAt,omitzero"`
	PolicyVersion     int                   `json:"policyVersion"`
	Simulated         bool                  `json:"simulated"`
}

// termsDigest binds the immutable consent terms to the issuing decision.
// Use count and revocation are checked separately against current state.
func (g *Grant) termsDigest() string {
	return digest("grant", []any{g.ID, g.ActionID, g.Kind, g.Binding, g.CreatedBy, g.MaxUses,
		g.CreatedAt.UTC().Format(time.RFC3339Nano), g.ExpiresAt.UTC().Format(time.RFC3339Nano),
		g.PolicyVersion, g.EffectiveDigest, g.ScopeDigest})
}

// Active checks time and usage, not applicability to a particular request.
func (g *Grant) Active(now time.Time) bool {
	return g.Binding.Principal != "" && g.CreatedBy == g.Binding.Principal &&
		!g.Revoked && g.RevokedAt.IsZero() && !now.Before(g.CreatedAt) && now.Before(g.ExpiresAt) && g.Uses >= 0 && g.Uses < g.MaxUses
}

// Matches reports whether the grant covers the effective request and why not.
func (g *Grant) Matches(e *Effective, actionID string, now time.Time) (bool, string) {
	switch {
	case g.Revoked:
		return false, "grant revoked"
	case !now.Before(g.ExpiresAt):
		return false, "grant expired"
	case g.Uses >= g.MaxUses:
		return false, "grant use limit reached"
	case !g.Active(now) || g.ID == "" || g.Binding != e.Binding || g.PolicyVersion <= 0 || g.PolicyVersion != e.PolicyVersion ||
		!g.Simulated || !e.Simulated || e.ContextDigest == "" || e.Digest != e.ComputeDigest():
		return false, "grant identity, policy or request changed"
	case g.Kind != GrantOnce && !e.allowsSaved():
		return false, "saved consent is unavailable for this origin or provenance"
	case g.Operation != e.Operation || g.ConnectionID != e.ConnectionID || g.Account != e.Account || g.DestinationID != e.DestinationID:
		return false, "grant covers a different operation, account or destination"
	case g.Destination != e.Destination || e.AudienceSize != g.AudienceSize || g.MaxClassification != e.MaxClassification:
		return false, "destination, audience or classification changed"
	}
	switch g.Kind {
	case GrantOnce:
		if actionID == "" || g.ActionID != actionID || g.MaxUses != 1 || g.EffectiveDigest != e.Digest {
			return false, "single-use grant is bound to a different request"
		}
	case GrantExact:
		if g.PayloadDigest != e.PayloadDigest() || g.TargetRevision != e.TargetRevision || g.EffectiveDigest != e.Digest {
			return false, "exact grant does not match this payload or target revision"
		}
	case GrantScoped:
		if e.Operation != "discord.message.publish" || g.ScopeDigest != e.scopeDigest() {
			return false, "request falls outside the authorised scope"
		}
	default:
		return false, "unknown grant kind"
	}
	return true, ""
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

func shortSHA(s string) string {
	if len(s) > 7 {
		return s[:7]
	}
	return s
}

func joinNonEmpty(parts ...string) string {
	var out []string
	for _, p := range parts {
		if p != "" {
			out = append(out, p)
		}
	}
	return strings.Join(out, " · ")
}
