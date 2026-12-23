package broker

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/audit"
	"github.com/ctrlaltdek/ctrlaltdek/internal/crypt"
	"github.com/ctrlaltdek/ctrlaltdek/internal/events"
	"github.com/ctrlaltdek/ctrlaltdek/internal/hooks"
	"github.com/ctrlaltdek/ctrlaltdek/internal/profile"
	"github.com/ctrlaltdek/ctrlaltdek/internal/schema"
	"github.com/ctrlaltdek/ctrlaltdek/internal/source"
	"github.com/ctrlaltdek/ctrlaltdek/internal/vault"
	"github.com/ctrlaltdek/ctrlaltdek/internal/view"
)

// Errors.
var (
	ErrNotFound      = errors.New("not found")
	ErrNotPending    = errors.New("action is not awaiting a decision")
	ErrNotRetryable  = errors.New("only blocked actions can be rechecked")
	ErrDigestChanged = errors.New("the request changed since it was displayed; review it again")
	ErrChoice        = errors.New("consent scope not available for this action")
	ErrReadOnly      = errors.New("this profile permits registered reads only")
)

// Resolution is a handler's view of current provider state for an intent.
type Resolution struct {
	Effective Effective
	// Mismatches are material differences between the intent and current state.
	Mismatches []string
}

// Handler implements one operation against one provider family.
type Handler interface {
	Spec() OpSpec
	Resolve(ctx context.Context, conn Connection, intent any) (*Resolution, error)
	Execute(ctx context.Context, conn Connection, eff Effective, credential []byte) Outcome
}

// ItemLookup resolves data references.
type ItemLookup interface {
	Item(sourceID, itemID string) (source.Item, bool)
	Descriptor(id string) (source.Descriptor, bool)
	Snapshot() ([]source.Descriptor, []source.State, map[string][]source.Item)
}

// Config wires a Broker.
type Config struct {
	Identity     FixtureIdentity
	LiveTransfer *LiveTransferConfig
	LiveViews    *view.Service
	Connections  []Connection
	Org          OrgPolicy
	Handlers     []Handler
	Hooks        *hooks.Registry
	Vault        vault.Vault
	Items        ItemLookup
	Audit        *audit.Log
	Persist      audit.PolicyStore
	Hub          *events.Hub
	Simulated    bool
}

// Broker is the trusted policy and execution component.
type Broker struct {
	operator      Binding
	agent         Binding
	workspaces    []string
	mu            sync.Mutex
	handlers      map[string]Handler
	conns         map[string]*Connection
	connIDs       []string
	org           OrgPolicy
	actions       map[string]*Action
	grants        map[string]*Grant
	transfers     map[string]*processorGrant
	trial         *trialBudget
	liveTransfer  *LiveTransferConfig
	hooks         *hooks.Registry
	vault         vault.Vault
	items         ItemLookup
	audit         *audit.Log
	persist       audit.PolicyStore
	versions      map[slot][sha256.Size]byte
	fault         error
	liveConfigErr error
	adapterWaits  map[string]adapterWait
	liveViews     *view.Service
	modelReceipts map[string]modelReceipt
	viewProposals map[string]*viewProposal
	viewClaims    map[string]viewClaim
	dispatch      *sync.RWMutex
	initializing  bool
	modeEpoch     uint64
	hub           *events.Hub
	now           func() time.Time
	sim           bool
	// ExecTimeout bounds a provider call.
	ExecTimeout time.Duration
}

// New creates a broker and loads persisted state.
func New(cfg Config) (*Broker, error) {
	return newBroker(cfg, nil)
}

// NewLiveTrial binds this trusted entrypoint to one explicitly selected,
// persistent live profile. It does not configure or launch a worker.
func NewLiveTrial(cfg Config, selected profile.Identity) (*Broker, error) {
	if cfg.LiveTransfer == nil || !cfg.LiveTransfer.LiveTrial || cfg.LiveTransfer.UserRequested {
		return nil, ErrReadOnly
	}
	return newLiveProfileBroker(cfg, selected)
}

// NewLiveInference binds normal user-requested inference to the actual live
// profile without imposing the experimental trial's expiry or debit ceiling.
func NewLiveInference(cfg Config, selected profile.Identity) (*Broker, error) {
	if cfg.LiveTransfer == nil || cfg.LiveTransfer.LiveTrial || !cfg.LiveTransfer.UserRequested {
		return nil, ErrReadOnly
	}
	return newLiveProfileBroker(cfg, selected)
}

func newLiveProfileBroker(cfg Config, selected profile.Identity) (*Broker, error) {
	store, ok := cfg.Persist.(interface{ Profile() profile.Identity })
	if !ok || cfg.Audit == nil || !cfg.Audit.Uses(cfg.Persist) ||
		selected.Validate() != nil || selected.Mode != profile.Live ||
		selected.Operator != profile.LocalOperator || !selected.Persistent ||
		store.Profile() != selected || cfg.Simulated || cfg.LiveTransfer == nil ||
		cfg.LiveTransfer.Installation != string(selected.Installation) ||
		cfg.LiveTransfer.ProfileID != string(selected.Profile) {
		return nil, ErrReadOnly
	}
	return newBroker(cfg, &selected)
}

func newBroker(cfg Config, selected *profile.Identity) (*Broker, error) {
	if cfg.LiveTransfer != nil && (cfg.LiveTransfer.LiveTrial || cfg.LiveTransfer.UserRequested) {
		if selected == nil {
			return nil, ErrReadOnly
		}
	}
	if !cfg.Audit.Uses(cfg.Persist) {
		return nil, errors.New("broker: policy and audit require the same transactional store")
	}
	b := &Broker{handlers: map[string]Handler{}, conns: map[string]*Connection{}, org: cfg.Org.clone(), actions: map[string]*Action{}, grants: map[string]*Grant{},
		hooks: cfg.Hooks, vault: cfg.Vault, items: cfg.Items, audit: cfg.Audit, persist: cfg.Persist, hub: cfg.Hub, now: time.Now, sim: cfg.Simulated, ExecTimeout: 10 * time.Second}
	b.versions = make(map[slot][sha256.Size]byte)
	b.dispatch = brokerAuthorityLock(cfg)
	b.initializing = true
	b.liveViews = cfg.LiveViews
	b.modelReceipts = make(map[string]modelReceipt)
	b.viewProposals = make(map[string]*viewProposal)
	if err := b.bind(cfg); err != nil {
		return nil, err
	}
	for _, h := range cfg.Handlers {
		if b.handlers[h.Spec().ID] != nil {
			return nil, errors.New("duplicate operation registration")
		}
		b.handlers[h.Spec().ID] = h
	}
	for i := range cfg.Connections {
		c := cfg.Connections[i].clone()
		if b.conns[c.ID] != nil {
			return nil, errors.New("duplicate connection registration")
		}
		if !b.validMode(c.Mode) || !c.SupportsMode(c.Mode) {
			return nil, errors.New("connection mode exceeds registered operations")
		}
		b.conns[c.ID] = &c
		b.connIDs = append(b.connIDs, c.ID)
	}
	if cfg.LiveTransfer != nil {
		if err := b.bindLiveTransfer(cfg.LiveTransfer); err != nil {
			b.liveConfigErr = err
		}
	}
	if b.liveConfigErr != nil && selected != nil {
		return nil, b.liveConfigErr
	}
	if err := b.loadTrialBudget(selected); err != nil {
		return nil, err
	}
	if err := b.load(); err != nil {
		return nil, err
	}
	if err := b.loadViewClaims(); err != nil {
		return nil, err
	}
	if b.liveConfigErr != nil {
		return nil, b.liveConfigErr
	}
	if err := b.bindFixtureRequest(cfg.Identity); err != nil {
		return nil, err
	}
	if err := b.bindLiveTransferConsent(); err != nil {
		return nil, err
	}
	b.initializing = false
	return b, nil
}

func (b *Broker) load() error {
	raws, err := b.persist.LoadPolicy("connection-mode")
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, raw := range raws {
		var m struct{ ID, Mode string }
		if err := schema.UnmarshalStrict(raw, schema.DefaultLimits, &m); err != nil {
			return err
		}
		if m.ID == "" || seen[m.ID] || !b.validMode(m.Mode) {
			return errors.New("invalid persisted connection mode")
		}
		seen[m.ID] = true
		b.versions[slot{"connection-mode", m.ID}] = sha256.Sum256(raw)
		if c, ok := b.conns[m.ID]; ok {
			if !c.SupportsMode(m.Mode) {
				return errors.New("persisted connection mode exceeds registered operations")
			}
			c.Mode = m.Mode
		}
	}
	if raws, err = b.persist.LoadPolicy("grant"); err != nil {
		return err
	}
	for _, raw := range raws {
		var g Grant
		if err := schema.UnmarshalStrict(raw, schema.DefaultLimits, &g); err != nil {
			return err
		}
		if g.ID == "" || b.grants[g.ID] != nil {
			return errors.New("ambiguous persisted grant")
		}
		b.grants[g.ID] = &g
		b.versions[slot{"grant", g.ID}] = sha256.Sum256(raw)
	}
	if raws, err = b.persist.LoadPolicy("action"); err != nil {
		return err
	}
	for _, raw := range raws {
		var a Action
		// Includes both the base64 intent and resolved display fields.
		if err := schema.UnmarshalStrict(raw, schema.Limits{MaxBytes: 256 << 10, MaxDepth: 8, MaxTokens: 8192}, &a); err != nil {
			return err
		}
		if a.ID == "" || b.actions[a.ID] != nil {
			return errors.New("ambiguous persisted action")
		}
		b.versions[slot{"action", a.ID}] = sha256.Sum256(raw)
		b.actions[a.ID] = &a
	}
	if err := b.checkClaims(); err != nil {
		return err
	}
	if err := b.loadTransfers(); err != nil {
		return err
	}
	for _, a := range b.actions {
		if err := b.recoverAction(a); err != nil {
			return err
		}
		if a.State == StatePending || a.State == StateBlocked {
			if !b.current(&a.Effective) || a.Effective.Digest != a.Effective.ComputeDigest() ||
				(a.State == StatePending && a.Decision != nil) || a.Outcome != nil {
				a.State = StateStale
				a.AllowedChoices = nil
				a.Reasons = append(a.Reasons, "Invalid or outdated consent binding; a fresh proposal is required.")
			}
		}
	}
	return nil
}

// SetClock overrides time (tests).
func (b *Broker) SetClock(now func() time.Time) { b.now = now }

// --- read and transfer policy -------------------------------------------------

// ReadAllowed is the collector read policy.
func (b *Broker) ReadAllowed(d source.Descriptor) (bool, string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	c, ok := b.conns[d.ConnectionID]
	if !ok {
		return false, "no registered connection"
	}
	if c.Mode == ModeDisabled {
		return false, "connection disabled"
	}
	if !c.CanRead() {
		return false, "connection is write-only"
	}
	return true, ""
}

// --- proposals ---------------------------------------------------------------

// ProposeApprove is for the paired control plane. Never give a runner *Broker.
func (b *Broker) ProposeApprove(ctx context.Context, in *ApproveIntent) (*Action, error) {
	return b.proposeApprove(ctx, b.operator, in)
}

func (b *Broker) proposeApprove(ctx context.Context, binding Binding, in *ApproveIntent) (*Action, error) {
	if !b.sim {
		return nil, ErrReadOnly
	}
	if err := in.Validate(); err != nil {
		return nil, err
	}
	return b.propose(ctx, binding, "github.review.approve", in, in.Common)
}

// ProposePublish is for the paired control plane.
func (b *Broker) ProposePublish(ctx context.Context, in *PublishIntent) (*Action, error) {
	return b.proposePublish(ctx, b.operator, in)
}

func (b *Broker) proposePublish(ctx context.Context, binding Binding, in *PublishIntent) (*Action, error) {
	if !b.sim {
		return nil, ErrReadOnly
	}
	if err := in.Validate(); err != nil {
		return nil, err
	}
	return b.propose(ctx, binding, "discord.message.publish", in, in.Common)
}

func (b *Broker) handlerFor(op, connID string) (Handler, Connection, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	h, ok := b.handlers[op]
	if !ok {
		return nil, Connection{}, schema.Errf("operation", "operation %q is not registered", op)
	}
	c, ok := b.conns[connID]
	if !ok {
		return nil, Connection{}, schema.Errf("connectionId", "connection %q is not registered", connID)
	}
	if c.Provider != h.Spec().Provider {
		return nil, Connection{}, schema.Errf("connectionId", "connection %q does not serve %s", connID, op)
	}
	if !c.Simulated || c.Account == "" || c.Tenant == "" || c.CredentialRef == "" {
		return nil, Connection{}, errors.New("missing simulated target identity")
	}
	return h, c.clone(), nil
}

func (b *Broker) resolve(ctx context.Context, h Handler, conn Connection, intent any, common Common, binding Binding) (*Resolution, error) {
	if common.ConnectionID != conn.ID {
		return nil, schema.Errf("connectionId", "intent does not match the reviewed connection")
	}
	res, err := h.Resolve(ctx, conn, intent)
	if err != nil {
		return nil, err
	}
	e := &res.Effective
	spec := h.Spec()
	e.Operation, e.Family, e.Title, e.Provider = spec.ID, spec.Family, spec.Title, spec.Provider
	e.ConnectionID, e.Account, e.Tenant = conn.ID, conn.Account, conn.Tenant
	e.Irreversible = spec.Irreversible
	e.Binding, e.Proposer = binding, b.operator.Principal
	if binding.Origin == agentOrigin {
		e.Proposer = fakeAgent
	}
	e.PolicyVersion = b.org.Version
	e.Rationale = common.Rationale
	e.Simulated = b.sim || conn.Simulated
	if !b.current(e) {
		return nil, errIdentity
	}
	e.Facts = slices.Clone(e.Facts)
	e.ProvenanceKnown = true
	e.MaxClassification = source.Public
	e.Data = nil
	for _, ref := range common.DataRefs {
		use := DataUse{SourceID: ref.SourceID, ItemID: ref.ItemID}
		if it, ok := b.items.Item(ref.SourceID, ref.ItemID); ok {
			d, found := b.items.Descriptor(ref.SourceID)
			p := it.Provenance
			if !found || d.ID != ref.SourceID || it.ID != ref.ItemID || it.SourceID != d.ID || p.SourceID != d.ID ||
				p.ConnectionID != d.ConnectionID || p.Classification != d.Classification || p.Simulated != d.Simulated ||
				p.Method == "" || p.Collector == "" || p.ContentDigest != it.Digest() || source.ClassificationRank(p.Classification) > source.ClassificationRank(source.Restricted) {
				return nil, schema.Errf("dataRefs", "inconsistent source provenance")
			}
			// A poll of unchanged content is not a new revision. Bind the full
			// normalised item (including UpdatedAt), not the cache's short digest.
			it.Provenance.FetchedAt = time.Time{}
			raw, err := json.Marshal(it)
			if err != nil {
				return nil, schema.Errf("dataRefs", "invalid observation")
			}
			b.mu.Lock()
			c := b.conns[d.ConnectionID]
			if c != nil {
				use.Observation = digest("observation", []any{string(raw), d, d.LinkOrigins, c, c.CredentialRef})
			}
			b.mu.Unlock()
			if c == nil {
				return nil, schema.Errf("dataRefs", "unregistered source connection")
			}
			use.ConnectionID, use.Method = p.ConnectionID, p.Method
			use.Known = true
			use.Classification = it.Provenance.Classification
			use.Simulated = it.Provenance.Simulated
			use.Collector = it.Provenance.Collector
		} else {
			use.Classification = "unknown"
			e.ProvenanceKnown = false
		}
		if source.ClassificationRank(use.Classification) > source.ClassificationRank(e.MaxClassification) {
			e.MaxClassification = use.Classification
		}
		e.Data = append(e.Data, use)
	}
	e.RequiredHooks = b.hooks.RequiredFor(spec.ID, b.org.RequireHooks[spec.ID])
	e.ContextDigest = b.contextDigest(spec, conn, e.RequiredHooks)
	e.Digest = e.ComputeDigest()
	return res, nil
}

func (b *Broker) contextDigest(spec OpSpec, conn Connection, required []string) string {
	var controls []hooks.Hook
	for _, h := range b.hooks.List() {
		if contains(required, h.ID) {
			// Last run and transient fixture failures are not policy.
			h.Last, h.Observed, h.Mode = nil, "", ""
			controls = append(controls, h)
		}
	}
	return digest("execution-context", []any{b.org, spec, spec.MaxSavedTTL, conn, conn.CredentialRef, controls})
}

// policyCheck evaluates current organisation policy and connection capability.
func (b *Broker) policyCheck(e *Effective) []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.policyCheckLocked(e)
}

func (b *Broker) policyCheckLocked(e *Effective) []string {
	var reasons []string
	c, ok := b.conns[e.ConnectionID]
	switch {
	case !ok:
		reasons = append(reasons, "Connection no longer registered.")
	case c.Mode == ModeDisabled:
		reasons = append(reasons, fmt.Sprintf("Connection %s is disabled.", c.Title))
	case !c.CanWrite():
		reasons = append(reasons, fmt.Sprintf("Connection %s is %s; it cannot perform write operations.", c.Title, c.Mode))
	case !contains(c.WriteOps, e.Operation):
		reasons = append(reasons, "Operation is not in the connection's write allowlist.")
	case !contains(c.Targets, e.DestinationID):
		reasons = append(reasons, "Destination is not registered for this connection.")
	case c.Account != e.Account:
		reasons = append(reasons, "Acting account changed.")
	}
	if contains(b.org.DenyOperations, e.Operation) {
		reasons = append(reasons, "Organisation policy denies this operation.")
	}
	if e.Family == FamilyPublish && b.org.MaxPublishAudience > 0 && e.AudienceSize > b.org.MaxPublishAudience {
		reasons = append(reasons, fmt.Sprintf("Audience of %d exceeds the organisation publish limit of %d.", e.AudienceSize, b.org.MaxPublishAudience))
	}
	for _, use := range e.Data {
		if e.Family == FamilyPublish && use.Classification == source.Restricted {
			reasons = append(reasons, "Restricted data cannot be published.")
		}
		if c := b.conns[use.ConnectionID]; use.Known && (c == nil || !c.CanRead()) {
			reasons = append(reasons, "Referenced source is no longer readable.")
		}
	}
	return reasons
}

func newID(prefix string) string { return prefix + crypt.RandomToken(6) }

func (b *Broker) propose(ctx context.Context, binding Binding, op string, intent any, common Common) (*Action, error) {
	h, conn, err := b.handlerFor(op, common.ConnectionID)
	if err != nil {
		return nil, err
	}
	res, err := b.resolve(ctx, h, conn, intent, common, binding)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(intent)
	if err != nil {
		return nil, err
	}
	now := b.now().UTC()
	a := &Action{ID: newID("act-"), CreatedAt: now, UpdatedAt: now, Effective: res.Effective, Intent: raw}
	spec := h.Spec()
	switch {
	case len(res.Mismatches) > 0:
		a.State = StateStale
		a.Reasons = res.Mismatches
	default:
		if reasons := b.policyCheck(&a.Effective); len(reasons) > 0 {
			a.State = StateDenied
			a.Reasons = reasons
		} else {
			a.State = StatePending
		}
	}
	if a.State == StatePending {
		for _, g := range spec.AllowedGrants {
			if g != GrantOnce && !a.Effective.allowsSaved() {
				continue
			}
			a.AllowedChoices = append(a.AllowedChoices, g)
		}
		a.AllowedChoices = append(a.AllowedChoices, "deny")
		if !a.Effective.ProvenanceKnown {
			a.Reasons = append(a.Reasons, "Some referenced data has unknown provenance; saved grants cannot apply.")
		}
	}
	b.mu.Lock()
	// Claim under the same lock as insertion. No other decision or cancellation
	// may slip between grant selection and the transition out of pending.
	if b.actions[a.ID] != nil {
		b.mu.Unlock()
		return nil, errors.New("broker: duplicate action identity")
	}
	var autoID string
	w := actionWrite(a)
	if binding == b.operator && a.State == StatePending {
		if g := b.findSavedGrantLocked(&a.Effective, a.ID); g != nil {
			autoID = g.ID
			a.State = StateExecuting
			a.Decision = &Decision{By: "saved-grant", At: b.now().UTC(), Choice: g.Kind, GrantID: g.ID, GrantDigest: g.termsDigest(), Auto: true,
				ActionID: a.ID, EffectiveDigest: a.Effective.Digest}
			w = reservation(a)
		}
	}
	r := b.evidence("proposed", a.Effective.Proposer, a, nil)
	if a.State == StateDenied || a.State == StateStale {
		r = b.evidence(a.State, "broker", a, a.Reasons)
	}
	notify, err := b.commitLocked(r, w)
	if err != nil {
		b.mu.Unlock()
		return nil, err
	}
	b.actions[a.ID] = a
	b.mu.Unlock()
	notifyAudit(notify)
	b.publish(a)
	if autoID != "" {
		return b.executeClaimed(ctx, a, autoID)
	}
	return b.Action(a.ID)
}

func (b *Broker) findSavedGrantLocked(e *Effective, actionID string) *Grant {
	now := b.now()
	ids := make([]string, 0, len(b.grants))
	for id := range b.grants {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		g := b.grants[id]
		if g.Kind == GrantOnce {
			continue
		}
		if ok, _ := b.matchesLocked(g, e, actionID, now); ok {
			return g
		}
	}
	return nil
}

func (b *Broker) matchesLocked(g *Grant, e *Effective, actionID string, now time.Time) (bool, string) {
	if ok, why := g.Matches(e, actionID, now); !ok {
		return false, why
	}
	h := b.handlers[e.Operation]
	if h == nil || !b.current(e) || !contains(h.Spec().AllowedGrants, g.Kind) {
		return false, "operation or identity no longer authorised"
	}
	spec := h.Spec()
	ttl := g.ExpiresAt.Sub(g.CreatedAt)
	if g.CreatedAt.IsZero() || ttl <= 0 || (g.Kind == GrantOnce && ttl != 15*time.Minute) ||
		(g.Kind != GrantOnce && (g.MaxUses > spec.MaxSavedUses || ttl > spec.MaxSavedTTL)) {
		return false, "invalid grant limits"
	}
	issuer := b.actions[g.ActionID]
	if issuer == nil || issuer.Decision == nil || issuer.Decision.Auto || issuer.Decision.By != g.CreatedBy ||
		issuer.Decision.ActionID != issuer.ID || issuer.Decision.GrantID != g.ID || issuer.Decision.Choice != g.Kind ||
		issuer.Decision.GrantDigest != g.termsDigest() || !issuer.Decision.At.Equal(g.CreatedAt) ||
		issuer.Decision.EffectiveDigest != issuer.Effective.Digest || issuer.Effective.Digest != issuer.Effective.ComputeDigest() ||
		issuer.Effective.Binding != g.Binding || issuer.State == StateUnknown {
		return false, "missing or inconsistent issuing decision"
	}
	return true, ""
}

func (b *Broker) authorisedLocked(a *Action, g *Grant) (bool, string) {
	d := a.Decision
	if d == nil || d.ActionID != a.ID || d.EffectiveDigest != a.Effective.Digest || d.GrantID != g.ID || d.Choice != g.Kind ||
		d.GrantDigest != g.termsDigest() || d.At.Before(g.CreatedAt) || !d.At.Before(g.ExpiresAt) || a.Outcome != nil {
		return false, "missing or inconsistent action decision"
	}
	if d.Auto {
		if d.By != "saved-grant" || a.Effective.Binding != b.operator || g.Kind == GrantOnce {
			return false, "automatic execution not permitted"
		}
	} else if d.By != b.operator.Principal || !d.At.Equal(g.CreatedAt) || g.ActionID != a.ID {
		return false, "missing operator authorisation for this action"
	}
	return b.matchesLocked(g, &a.Effective, a.ID, b.now())
}

// --- decisions -----------------------------------------------------------------

// DecideRequest is the trusted operator decision.
type DecideRequest struct {
	Choice          string `json:"choice"`
	MaxUses         int    `json:"maxUses,omitempty"`
	TTL             string `json:"ttl,omitempty"`
	EffectiveDigest string `json:"effectiveDigest"`
}

var ttls = map[string]time.Duration{"1h": time.Hour, "8h": 8 * time.Hour, "24h": 24 * time.Hour}

// Decide applies an operator decision. Only the trusted control API calls this.
func (b *Broker) Decide(ctx context.Context, actionID string, req DecideRequest) (*Action, error) {
	if !b.sim {
		return nil, ErrReadOnly
	}
	operator := b.operator.Principal
	b.mu.Lock()
	a, ok := b.actions[actionID]
	if !ok {
		b.mu.Unlock()
		return nil, ErrNotFound
	}
	if a.State != StatePending {
		b.mu.Unlock()
		return nil, ErrNotPending
	}
	if !b.current(&a.Effective) || req.EffectiveDigest != a.Effective.Digest || req.EffectiveDigest != a.Effective.ComputeDigest() {
		b.mu.Unlock()
		return nil, ErrDigestChanged
	}
	if !contains(a.AllowedChoices, req.Choice) {
		b.mu.Unlock()
		return nil, ErrChoice
	}
	if req.Choice == "deny" {
		next := a.clone()
		next.State = StateDenied
		next.Decision = &Decision{By: operator, At: b.now().UTC(), Choice: "deny", ActionID: a.ID, EffectiveDigest: req.EffectiveDigest}
		next.Reasons = append(next.Reasons, "Denied by operator.")
		next.UpdatedAt = b.now().UTC()
		notify, err := b.commitLocked(b.evidence("denied", operator, &next, nil), actionWrite(&next))
		if err == nil {
			a.State, a.Decision, a.Reasons, a.UpdatedAt = next.State, next.Decision, next.Reasons, next.UpdatedAt
		}
		b.mu.Unlock()
		if err != nil {
			return nil, err
		}
		notifyAudit(notify)
		b.publish(a)
		return b.Action(actionID)
	}
	h := b.handlers[a.Effective.Operation]
	if h == nil || !contains(h.Spec().AllowedGrants, req.Choice) ||
		(req.Choice != GrantOnce && (!a.Effective.allowsSaved() || (req.Choice != GrantExact && req.Choice != GrantScoped))) {
		b.mu.Unlock()
		return nil, ErrChoice
	}
	spec := h.Spec()
	if req.Choice != GrantOnce {
		ttl, ok := ttls[req.TTL]
		if !ok || ttl > spec.MaxSavedTTL || req.MaxUses < 1 || req.MaxUses > spec.MaxSavedUses {
			b.mu.Unlock()
			return nil, schema.Errf("scope", "choose 1-%d uses and a ttl of 1h, 8h or 24h", spec.MaxSavedUses)
		}
	}
	// Mark as executing-in-progress (claimed) to prevent concurrent double decisions.
	a.State = StateExecuting
	b.mu.Unlock()

	// Re-resolve now: the target may have changed while the request waited.
	h, conn, err := b.handlerFor(a.Effective.Operation, a.Effective.ConnectionID)
	if err != nil {
		return b.finish(a, StateBlocked, []string{err.Error()})
	}
	intent, common, err := decodeIntent(a.Effective.Operation, a.Intent)
	if err != nil {
		return b.finish(a, StateBlocked, []string{"stored intent unreadable"})
	}
	res, err := b.resolve(ctx, h, conn, intent, common, a.Effective.Binding)
	if err != nil {
		return b.finish(a, StateBlocked, []string{"target could not be revalidated: " + err.Error()})
	}
	if len(res.Mismatches) > 0 || res.Effective.Digest != a.Effective.Digest {
		reasons := append([]string{"Target changed since the request was proposed; a fresh proposal and review are required."}, res.Mismatches...)
		return b.finish(a, StateStale, reasons)
	}

	now := b.now().UTC()
	g := &Grant{ID: newID("grt-"), Kind: req.Choice, CreatedAt: now, CreatedBy: operator, ActionID: a.ID, Binding: a.Effective.Binding, Operation: a.Effective.Operation, ConnectionID: a.Effective.ConnectionID,
		Account: a.Effective.Account, DestinationID: a.Effective.DestinationID, Destination: a.Effective.Destination, AudienceSize: a.Effective.AudienceSize,
		MaxClassification: a.Effective.MaxClassification, PolicyVersion: b.org.Version, Simulated: a.Effective.Simulated}
	switch req.Choice {
	case GrantOnce:
		g.MaxUses, g.ExpiresAt = 1, now.Add(15*time.Minute)
		g.EffectiveDigest = a.Effective.Digest
	case GrantExact, GrantScoped:
		g.MaxUses, g.ExpiresAt = req.MaxUses, now.Add(ttls[req.TTL])
		if req.Choice == GrantExact {
			g.PayloadDigest, g.TargetRevision, g.EffectiveDigest = a.Effective.PayloadDigest(), a.Effective.TargetRevision, a.Effective.Digest
		} else {
			g.ScopeDigest = a.Effective.scopeDigest()
		}
	}
	b.mu.Lock()
	if b.grants[g.ID] != nil {
		a.State = StatePending
		b.mu.Unlock()
		return nil, errors.New("broker: duplicate grant identity")
	}
	a.Decision = &Decision{By: operator, At: now, Choice: req.Choice, GrantID: g.ID, GrantDigest: g.termsDigest(), ActionID: a.ID, EffectiveDigest: req.EffectiveDigest}
	r := b.evidence("granted", operator, a, []string{fmt.Sprintf("%s grant, %d use(s), expires %s", g.Kind, g.MaxUses, g.ExpiresAt.Format(time.RFC3339))})
	notify, err := b.commitLocked(r, reservation(a), grantWrite(g))
	if err != nil {
		a.State, a.Decision = StatePending, nil
		b.mu.Unlock()
		return nil, err
	}
	b.grants[g.ID] = g
	b.mu.Unlock()
	notifyAudit(notify)
	b.publishGrant(g)
	return b.executeClaimed(ctx, a, g.ID)
}

// Retry rechecks and executes a blocked action with its existing grant.
func (b *Broker) Retry(ctx context.Context, actionID string) (*Action, error) {
	if !b.sim {
		return nil, ErrReadOnly
	}
	b.mu.Lock()
	a, ok := b.actions[actionID]
	if !ok {
		b.mu.Unlock()
		return nil, ErrNotFound
	}
	if a.State != StateBlocked || a.Decision == nil || a.Decision.GrantID == "" {
		b.mu.Unlock()
		return nil, ErrNotRetryable
	}
	grantID := a.Decision.GrantID
	a.State = StateExecuting
	notify, err := b.commitLocked(b.evidence("recheck-requested", b.operator.Principal, a, nil), reservation(a))
	if err != nil {
		a.State = StateBlocked
		b.mu.Unlock()
		return nil, err
	}
	b.mu.Unlock()
	notifyAudit(notify)
	return b.executeClaimed(ctx, a, grantID)
}

// Cancel withdraws a pending action.
func (b *Broker) Cancel(actionID string) (*Action, error) {
	if !b.sim {
		return nil, ErrReadOnly
	}
	b.mu.Lock()
	a, ok := b.actions[actionID]
	if !ok {
		b.mu.Unlock()
		return nil, ErrNotFound
	}
	if a.State != StatePending && a.State != StateBlocked {
		b.mu.Unlock()
		return nil, ErrNotPending
	}
	next := *a
	next.State = StateCancelled
	next.UpdatedAt = b.now().UTC()
	notify, err := b.commitLocked(b.evidence("cancelled", b.operator.Principal, &next, nil), actionWrite(&next))
	if err == nil {
		a.State, a.UpdatedAt = next.State, next.UpdatedAt
	}
	b.mu.Unlock()
	if err != nil {
		return nil, err
	}
	notifyAudit(notify)
	b.publish(a)
	return b.Action(actionID)
}

// executeClaimed runs checks and serialises consumption within this broker.
// The action must already be in StateExecuting (claimed).
func (b *Broker) executeClaimed(ctx context.Context, a *Action, grantID string) (*Action, error) {
	if !b.sim {
		return nil, ErrReadOnly
	}
	b.mu.Lock()
	a.Attempts++
	b.mu.Unlock()
	var checks []Check
	fail := func(state, name, detail string) (*Action, error) {
		checks = append(checks, Check{Name: name, Status: "fail", Detail: detail})
		b.mu.Lock()
		a.Checks = checks
		b.mu.Unlock()
		return b.finish(a, state, []string{detail})
	}

	// 1. Current policy.
	if reasons := b.policyCheck(&a.Effective); len(reasons) > 0 {
		return fail(StateBlocked, "policy", reasons[0])
	}
	checks = append(checks, Check{Name: "policy", Status: "pass", Detail: "Organisation policy and connection capability allow this operation."})

	// 2. Grant still valid and matching.
	b.mu.Lock()
	g, ok := b.grants[grantID]
	var gok bool
	var uses int
	var why string
	if ok {
		gok, why = b.authorisedLocked(a, g)
		uses = g.Uses
	}
	b.mu.Unlock()
	if !ok {
		return fail(StateBlocked, "consent", "Grant not found.")
	}
	if !gok {
		return fail(StateBlocked, "consent", "Consent no longer valid: "+why+".")
	}
	checks = append(checks, Check{Name: "consent", Status: "pass", Detail: fmt.Sprintf("%s grant %s (%d/%d used).", g.Kind, g.ID, uses, g.MaxUses)})

	// 3. Target revalidation.
	h, conn, err := b.handlerFor(a.Effective.Operation, a.Effective.ConnectionID)
	if err != nil {
		return fail(StateBlocked, "target", err.Error())
	}
	intent, common, err := decodeIntent(a.Effective.Operation, a.Intent)
	if err != nil {
		return fail(StateBlocked, "target", "Stored intent unreadable.")
	}
	res, err := b.resolve(ctx, h, conn, intent, common, a.Effective.Binding)
	if err != nil {
		return fail(StateBlocked, "target", "Target could not be revalidated: "+err.Error())
	}
	if len(res.Mismatches) > 0 || res.Effective.Digest != a.Effective.Digest {
		detail := "Target changed after authorisation; fresh review required."
		if len(res.Mismatches) > 0 {
			detail += " " + res.Mismatches[0]
		}
		return fail(StateStale, "target", detail)
	}
	checks = append(checks, Check{Name: "target", Status: "pass", Detail: joinNonEmpty("Destination, account and audience unchanged", revisionNote(a.Effective.TargetRevision))})

	// 4. Required hooks (fail closed).
	hreq := hooks.Request{Operation: a.Effective.Operation, Family: string(a.Effective.Family), Destination: a.Effective.Destination, TargetRevision: a.Effective.TargetRevision, Payload: a.Effective.Payload}
	hok, outs := b.hooks.EvaluateRequired(ctx, a.Effective.RequiredHooks, hreq)
	b.publishHooks()
	for _, o := range outs {
		st := "pass"
		if o.Result != hooks.Pass {
			st = "fail"
		}
		checks = append(checks, Check{Name: "hook:" + o.HookID, Status: st, Detail: o.Name + ": " + o.Result + " — " + o.Detail})
	}
	if !hok {
		b.mu.Lock()
		a.Checks = checks
		b.mu.Unlock()
		return b.finish(a, StateBlocked, []string{"A required hook did not pass; the operation is blocked."})
	}

	// 5. Credential custody.
	cred, err := b.vault.Get(ctx, conn.CredentialRef)
	if err != nil {
		st := b.vault.Status(ctx)
		return fail(StateBlocked, "credential", fmt.Sprintf("Credential unavailable from %s (%s); failing closed.", st.Backend, st.State))
	}
	defer clear(cred)
	checks = append(checks, Check{Name: "credential", Status: "pass", Detail: "Credential resolved from vault handle (value never leaves the broker)."})

	// 6. Checks can block. Revocation and mode changes can win until the
	// dispatch boundary; neither can return between a claim and provider entry.
	b.mu.Lock()
	epoch := b.modeEpoch
	b.mu.Unlock()
	res, err = b.resolve(ctx, h, conn, intent, common, a.Effective.Binding)
	if err != nil || len(res.Mismatches) != 0 || res.Effective.Digest != a.Effective.Digest {
		return fail(StateStale, "target", "Request could not be revalidated after checks; fresh review required.")
	}
	b.dispatch.RLock()
	b.mu.Lock()
	if reasons := b.policyCheckLocked(&a.Effective); len(reasons) != 0 {
		b.mu.Unlock()
		b.dispatch.RUnlock()
		return fail(StateBlocked, "policy", reasons[0])
	}
	if ctx.Err() != nil || b.modeEpoch != epoch || b.conns[conn.ID].Mode != conn.Mode || !b.hooksCurrent(&a.Effective) {
		b.mu.Unlock()
		b.dispatch.RUnlock()
		return fail(StateBlocked, "policy", "Request cancelled or policy changed during checks.")
	}
	if ok, why := b.authorisedLocked(a, g); !ok {
		b.mu.Unlock()
		b.dispatch.RUnlock()
		return fail(StateBlocked, "consent", "Consent was consumed or revoked concurrently: "+why+".")
	}
	notify, err := b.claimLocked(a, g, checks)
	b.mu.Unlock()
	if err != nil {
		b.dispatch.RUnlock()
		return nil, err
	}

	// 7. Execute once. Never auto-retry.
	out := func() Outcome {
		defer b.dispatch.RUnlock()
		// Storage can block too. A confirmed claim is never refunded or
		// retried, even if we must now stop before entering the handler.
		if ctx.Err() != nil || !b.now().Before(g.ExpiresAt) || !b.hooksCurrent(&a.Effective) {
			return Outcome{Result: "failed", Detail: "Not sent: cancellation, expiry or changed hook after claim."}
		}
		cctx, cancel := context.WithTimeout(ctx, b.ExecTimeout)
		defer cancel()
		return h.Execute(cctx, conn, res.Effective, cred)
	}()
	notifyAudit(notify)
	b.publishGrant(g)
	out.At = b.now().UTC()
	out.Simulated = a.Effective.Simulated
	state := map[string]string{"succeeded": StateSucceeded, "failed": StateFailed}[out.Result]
	if state == "" {
		state, out.Result = StateUnknown, "unknown"
	}
	return b.complete(a, state, nil, &out)
}

func (b *Broker) hooksCurrent(e *Effective) bool {
	if !slices.Equal(e.RequiredHooks, b.hooks.RequiredFor(e.Operation, b.org.RequireHooks[e.Operation])) {
		return false
	}
	for _, h := range b.hooks.List() {
		if contains(e.RequiredHooks, h.ID) && (!h.Approved || (h.Simulated && h.Mode != "" && h.Mode != hooks.Pass)) {
			return false
		}
	}
	return true
}

func revisionNote(rev string) string {
	if rev == "" {
		return ""
	}
	return "reviewed head " + shortSHA(rev) + " is current"
}

func (b *Broker) finish(a *Action, state string, reasons []string) (*Action, error) {
	return b.complete(a, state, reasons, nil)
}

func (b *Broker) complete(a *Action, state string, reasons []string, out *Outcome) (*Action, error) {
	b.mu.Lock()
	a.State = state
	a.Outcome = out
	a.Reasons = append(a.Reasons, reasons...)
	a.UpdatedAt = b.now().UTC()
	kind := state
	if a.Outcome != nil {
		kind = "dispatch.outcome"
	}
	notify, err := b.commitLocked(b.evidence(kind, "broker", a, reasons), actionWrite(a))
	if err != nil {
		if out != nil {
			b.unknown(a)
		} else {
			a.State = StateBlocked
		}
	}
	snapshot := a.clone()
	b.mu.Unlock()
	notifyAudit(notify)
	b.publish(a)
	return &snapshot, err
}

func decodeIntent(op string, raw []byte) (any, Common, error) {
	switch op {
	case "github.review.approve":
		var in ApproveIntent
		if err := schema.UnmarshalStrict(raw, schema.DefaultLimits, &in); err != nil {
			return nil, Common{}, err
		}
		return &in, in.Common, in.Validate()
	case "discord.message.publish":
		var in PublishIntent
		if err := schema.UnmarshalStrict(raw, schema.DefaultLimits, &in); err != nil {
			return nil, Common{}, err
		}
		return &in, in.Common, in.Validate()
	}
	return nil, Common{}, errors.New("unknown operation")
}

// --- grants and admin ------------------------------------------------------------

// Revoke revokes a grant. Pending actions are unaffected (they hold no grant);
// blocked actions bound to it can no longer be retried.
func (b *Broker) Revoke(grantID string) (*Grant, error) {
	if !b.sim {
		return nil, ErrReadOnly
	}
	b.dispatch.Lock()
	b.mu.Lock()
	g, ok := b.grants[grantID]
	if !ok {
		b.mu.Unlock()
		b.dispatch.Unlock()
		return nil, ErrNotFound
	}
	cp := *g
	if !cp.Revoked {
		cp.Revoked, cp.RevokedAt = true, b.now().UTC()
	}
	r := audit.Record{Kind: "revoked", Actor: b.operator.Principal, GrantID: g.ID, Operation: g.Operation, ConnectionID: g.ConnectionID, Destination: g.Destination, Simulated: g.Simulated}
	notify, err := b.commitLocked(r, grantWrite(&cp))
	if err == nil {
		g.Revoked, g.RevokedAt = cp.Revoked, cp.RevokedAt
	}
	b.mu.Unlock()
	b.dispatch.Unlock()
	if err != nil {
		return nil, err
	}
	notifyAudit(notify)
	b.publishGrant(&cp)
	return &cp, nil
}

func (b *Broker) validMode(mode string) bool {
	switch mode {
	case ModeReadOnly, ModeDisabled:
		return true
	case ModeWriteOnly, ModeReadWrite:
		return b.sim
	}
	return false
}

// SetConnectionMode is an administrative change.
func (b *Broker) SetConnectionMode(connID, mode string) (*Connection, error) {
	if !b.validMode(mode) {
		return nil, schema.Errf("mode", "unsupported connection mode for this profile")
	}
	b.dispatch.Lock()
	b.mu.Lock()
	c, ok := b.conns[connID]
	if !ok {
		b.mu.Unlock()
		b.dispatch.Unlock()
		return nil, ErrNotFound
	}
	if !c.SupportsMode(mode) {
		b.mu.Unlock()
		b.dispatch.Unlock()
		return nil, schema.Errf("mode", "connection does not support the requested operations")
	}
	old := c.Mode
	r := audit.Record{Kind: "admin.connection-mode", Actor: b.operator.Principal, ConnectionID: connID, ConnectionMode: mode, Reasons: []string{old + " → " + mode}, Simulated: c.Simulated}
	notify, err := b.commitLocked(r, write{slot{"connection-mode", c.ID}, map[string]string{"ID": c.ID, "Mode": mode}})
	if err != nil {
		c.Mode = ModeDisabled
		b.mu.Unlock()
		b.dispatch.Unlock()
		return nil, err
	}
	c.Mode = mode
	b.modeEpoch++
	cp := c.clone()
	b.mu.Unlock()
	b.dispatch.Unlock()
	notifyAudit(notify)
	b.hub.Publish("connections", b.Connections())
	return &cp, err
}

// --- queries -----------------------------------------------------------------------

// Action returns a copy of an action.
func (b *Broker) Action(id string) (*Action, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	a, ok := b.actions[id]
	if !ok {
		return nil, ErrNotFound
	}
	cp := a.clone()
	return &cp, nil
}

// Actions returns all actions newest first.
func (b *Broker) Actions() []Action {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]Action, 0, len(b.actions))
	for _, a := range b.actions {
		out = append(out, a.clone())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out
}

// Grants returns all grants newest first.
func (b *Broker) Grants() []Grant {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]Grant, 0, len(b.grants))
	for _, g := range b.grants {
		out = append(out, *g)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out
}

// Connections returns connection profiles.
func (b *Broker) Connections() []Connection {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]Connection, 0, len(b.connIDs))
	for _, id := range b.connIDs {
		out = append(out, b.conns[id].clone())
	}
	return out
}

// Org returns the organisation policy.
func (b *Broker) Org() OrgPolicy {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.org.clone()
}

// --- persistence & events -----------------------------------------------------------

func (b *Broker) publish(a *Action) {
	if cp, err := b.Action(a.ID); err == nil {
		b.hub.Publish("action", cp)
	}
}

func (b *Broker) publishGrant(g *Grant) {
	b.mu.Lock()
	cp := *g
	b.mu.Unlock()
	b.hub.Publish("grant", cp)
}

func (b *Broker) publishHooks() {
	b.hub.Publish("hooks", b.hooks.List())
}
