package broker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/audit"
	"github.com/ctrlaltdek/ctrlaltdek/internal/crypt"
	"github.com/ctrlaltdek/ctrlaltdek/internal/events"
	"github.com/ctrlaltdek/ctrlaltdek/internal/hooks"
	"github.com/ctrlaltdek/ctrlaltdek/internal/schema"
	"github.com/ctrlaltdek/ctrlaltdek/internal/source"
	"github.com/ctrlaltdek/ctrlaltdek/internal/vault"
)

// Errors.
var (
	ErrNotFound      = errors.New("not found")
	ErrNotPending    = errors.New("action is not awaiting a decision")
	ErrNotRetryable  = errors.New("only blocked actions can be rechecked")
	ErrDigestChanged = errors.New("the request changed since it was displayed; review it again")
	ErrChoice        = errors.New("consent scope not available for this action")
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
}

// Persister stores policy-partition records.
type Persister interface {
	PutPolicy(kind, id string, v any) error
	LoadPolicy(kind string) ([]json.RawMessage, error)
}

// Config wires a Broker.
type Config struct {
	Connections []Connection
	Org         OrgPolicy
	Handlers    []Handler
	Hooks       *hooks.Registry
	Vault       vault.Vault
	Items       ItemLookup
	Audit       *audit.Log
	Persist     Persister
	Hub         *events.Hub
	Simulated   bool
}

// Broker is the trusted policy and execution component.
type Broker struct {
	mu       sync.Mutex
	handlers map[string]Handler
	conns    map[string]*Connection
	connIDs  []string
	org      OrgPolicy
	actions  map[string]*Action
	grants   map[string]*Grant
	hooks    *hooks.Registry
	vault    vault.Vault
	items    ItemLookup
	audit    *audit.Log
	persist  Persister
	hub      *events.Hub
	now      func() time.Time
	sim      bool
	// ExecTimeout bounds a provider call.
	ExecTimeout time.Duration
}

// New creates a broker and loads persisted state.
func New(cfg Config) (*Broker, error) {
	b := &Broker{handlers: map[string]Handler{}, conns: map[string]*Connection{}, org: cfg.Org, actions: map[string]*Action{}, grants: map[string]*Grant{},
		hooks: cfg.Hooks, vault: cfg.Vault, items: cfg.Items, audit: cfg.Audit, persist: cfg.Persist, hub: cfg.Hub, now: time.Now, sim: cfg.Simulated, ExecTimeout: 10 * time.Second}
	for _, h := range cfg.Handlers {
		b.handlers[h.Spec().ID] = h
	}
	for i := range cfg.Connections {
		c := cfg.Connections[i]
		b.conns[c.ID] = &c
		b.connIDs = append(b.connIDs, c.ID)
	}
	if err := b.load(); err != nil {
		return nil, err
	}
	return b, nil
}

func (b *Broker) load() error {
	raws, err := b.persist.LoadPolicy("connection-mode")
	if err != nil {
		return err
	}
	for _, raw := range raws {
		var m struct{ ID, Mode string }
		if json.Unmarshal(raw, &m) == nil {
			if c, ok := b.conns[m.ID]; ok {
				c.Mode = m.Mode
			}
		}
	}
	if raws, err = b.persist.LoadPolicy("grant"); err != nil {
		return err
	}
	for _, raw := range raws {
		var g Grant
		if err := json.Unmarshal(raw, &g); err != nil {
			return err
		}
		b.grants[g.ID] = &g
	}
	if raws, err = b.persist.LoadPolicy("action"); err != nil {
		return err
	}
	for _, raw := range raws {
		var a Action
		if err := json.Unmarshal(raw, &a); err != nil {
			return err
		}
		if a.State == StateExecuting {
			// Interrupted mid-execution: the remote effect is unknown. Never retry automatically.
			a.State = StateUnknown
			a.Outcome = &Outcome{At: b.now().UTC(), Result: "unknown", Detail: "Broker stopped during execution; remote outcome unknown. Not retried.", Simulated: a.Effective.Simulated}
		}
		b.actions[a.ID] = &a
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

// TransferAllowed reports whether a processor may receive data of a classification.
func (b *Broker) TransferAllowed(processor string, c source.Classification) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	max, ok := b.org.Processors[processor]
	if !ok {
		return false
	}
	return source.ClassificationRank(c) <= source.ClassificationRank(max)
}

// --- proposals ---------------------------------------------------------------

// ProposeApprove submits an approval proposal.
func (b *Broker) ProposeApprove(ctx context.Context, proposer string, in *ApproveIntent) (*Action, error) {
	if err := in.Validate(); err != nil {
		return nil, err
	}
	return b.propose(ctx, proposer, "github.review.approve", in, in.Common)
}

// ProposePublish submits a publish proposal.
func (b *Broker) ProposePublish(ctx context.Context, proposer string, in *PublishIntent) (*Action, error) {
	if err := in.Validate(); err != nil {
		return nil, err
	}
	return b.propose(ctx, proposer, "discord.message.publish", in, in.Common)
}

func validProposer(p string) bool {
	return p == "operator" || (len(p) > 6 && p[:6] == "agent:" && schema.Ident("p", p[6:]) == nil)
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
	return h, *c, nil
}

func (b *Broker) resolve(ctx context.Context, h Handler, conn Connection, intent any, common Common, proposer string) (*Resolution, error) {
	res, err := h.Resolve(ctx, conn, intent)
	if err != nil {
		return nil, err
	}
	e := &res.Effective
	spec := h.Spec()
	e.Operation, e.Family, e.Title, e.Provider = spec.ID, spec.Family, spec.Title, spec.Provider
	e.ConnectionID, e.Account, e.Tenant = conn.ID, conn.Account, conn.Tenant
	e.Irreversible = spec.Irreversible
	e.Proposer = proposer
	e.Rationale = common.Rationale
	e.Simulated = b.sim || conn.Simulated
	e.ProvenanceKnown = true
	e.MaxClassification = source.Public
	e.Data = nil
	for _, ref := range common.DataRefs {
		use := DataUse{SourceID: ref.SourceID, ItemID: ref.ItemID}
		if it, ok := b.items.Item(ref.SourceID, ref.ItemID); ok {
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
	b.mu.Lock()
	e.RequiredHooks = b.hooks.RequiredFor(spec.ID, b.org.RequireHooks[spec.ID])
	b.mu.Unlock()
	e.Digest = e.ComputeDigest()
	return res, nil
}

// policyCheck evaluates current organisation policy and connection capability.
func (b *Broker) policyCheck(e *Effective) []string {
	b.mu.Lock()
	defer b.mu.Unlock()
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
	if e.Family == FamilyPublish && e.MaxClassification == source.Restricted {
		reasons = append(reasons, "Restricted data cannot be published.")
	}
	return reasons
}

func newID(prefix string) string { return prefix + crypt.RandomToken(6) }

func (b *Broker) propose(ctx context.Context, proposer, op string, intent any, common Common) (*Action, error) {
	if !validProposer(proposer) {
		return nil, schema.Errf("proposer", "invalid proposer")
	}
	h, conn, err := b.handlerFor(op, common.ConnectionID)
	if err != nil {
		return nil, err
	}
	res, err := b.resolve(ctx, h, conn, intent, common, proposer)
	if err != nil {
		return nil, err
	}
	raw, _ := json.Marshal(intent)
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
			if g != GrantOnce && (!a.Effective.ProvenanceKnown || a.Effective.MaxClassification == source.Restricted) {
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
	b.actions[a.ID] = a
	b.saveActionLocked(a)
	var auto *Grant
	if a.State == StatePending {
		auto = b.findSavedGrantLocked(&a.Effective, a.ID)
	}
	b.mu.Unlock()
	b.record("proposed", proposer, a, "", nil)
	if a.State != StatePending {
		b.record(a.State, "broker", a, "", a.Reasons)
	}
	b.publish(a)
	if auto != nil {
		b.mu.Lock()
		a.Decision = &Decision{By: "saved-grant", At: b.now().UTC(), Choice: auto.Kind, GrantID: auto.ID, Auto: true}
		b.mu.Unlock()
		return b.execute(ctx, a.ID, auto.ID)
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
		if ok, _ := g.Matches(e, actionID, now); ok {
			return g
		}
	}
	return nil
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
func (b *Broker) Decide(ctx context.Context, actionID, operator string, req DecideRequest) (*Action, error) {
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
	if req.EffectiveDigest != a.Effective.Digest {
		b.mu.Unlock()
		return nil, ErrDigestChanged
	}
	if !contains(a.AllowedChoices, req.Choice) {
		b.mu.Unlock()
		return nil, ErrChoice
	}
	spec := b.handlers[a.Effective.Operation].Spec()
	if req.Choice == "deny" {
		a.State = StateDenied
		a.Decision = &Decision{By: operator, At: b.now().UTC(), Choice: "deny"}
		a.Reasons = append(a.Reasons, "Denied by operator.")
		a.UpdatedAt = b.now().UTC()
		b.saveActionLocked(a)
		b.mu.Unlock()
		b.record("denied", operator, a, "", nil)
		b.publish(a)
		return b.Action(actionID)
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
	res, err := b.resolve(ctx, h, conn, intent, common, a.Effective.Proposer)
	if err != nil {
		return b.finish(a, StateBlocked, []string{"target could not be revalidated: " + err.Error()})
	}
	if len(res.Mismatches) > 0 || res.Effective.Digest != a.Effective.Digest {
		reasons := append([]string{"Target changed since the request was proposed; a fresh proposal and review are required."}, res.Mismatches...)
		return b.finish(a, StateStale, reasons)
	}

	now := b.now().UTC()
	g := &Grant{ID: newID("grt-"), Kind: req.Choice, CreatedAt: now, CreatedBy: operator, Operation: a.Effective.Operation, ConnectionID: a.Effective.ConnectionID,
		Account: a.Effective.Account, DestinationID: a.Effective.DestinationID, Destination: a.Effective.Destination, AudienceSize: a.Effective.AudienceSize,
		MaxClassification: a.Effective.MaxClassification, PolicyVersion: b.org.Version, Simulated: a.Effective.Simulated}
	switch req.Choice {
	case GrantOnce:
		g.MaxUses, g.ExpiresAt = 1, now.Add(15*time.Minute)
		g.ActionID, g.EffectiveDigest = a.ID, a.Effective.Digest
	case GrantExact, GrantScoped:
		ttl, ok := ttls[req.TTL]
		if !ok || ttl > spec.MaxSavedTTL || req.MaxUses < 1 || req.MaxUses > spec.MaxSavedUses {
			b.mu.Lock()
			a.State = StatePending
			b.mu.Unlock()
			return nil, schema.Errf("scope", "choose 1-%d uses and a ttl of 1h, 8h or 24h", spec.MaxSavedUses)
		}
		g.MaxUses, g.ExpiresAt = req.MaxUses, now.Add(ttl)
		if req.Choice == GrantExact {
			g.PayloadDigest, g.TargetRevision, g.EffectiveDigest = a.Effective.PayloadDigest(), a.Effective.TargetRevision, a.Effective.Digest
		}
	}
	b.mu.Lock()
	b.grants[g.ID] = g
	b.saveGrantLocked(g)
	a.Decision = &Decision{By: operator, At: now, Choice: req.Choice, GrantID: g.ID}
	b.mu.Unlock()
	b.record("granted", operator, a, g.ID, []string{fmt.Sprintf("%s grant, %d use(s), expires %s", g.Kind, g.MaxUses, g.ExpiresAt.Format(time.RFC3339))})
	b.publishGrant(g)
	return b.executeClaimed(ctx, a, g.ID)
}

// Retry rechecks and executes a blocked action with its existing grant.
func (b *Broker) Retry(ctx context.Context, actionID, operator string) (*Action, error) {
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
	b.mu.Unlock()
	b.record("recheck-requested", operator, a, grantID, nil)
	return b.executeClaimed(ctx, a, grantID)
}

// Cancel withdraws a pending action.
func (b *Broker) Cancel(actionID, operator string) (*Action, error) {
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
	a.State = StateCancelled
	a.UpdatedAt = b.now().UTC()
	b.saveActionLocked(a)
	b.mu.Unlock()
	b.record("cancelled", operator, a, "", nil)
	b.publish(a)
	return b.Action(actionID)
}

func (b *Broker) execute(ctx context.Context, actionID, grantID string) (*Action, error) {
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
	a.State = StateExecuting
	b.mu.Unlock()
	return b.executeClaimed(ctx, a, grantID)
}

// executeClaimed runs pre-execution checks, consumes the grant atomically and
// calls the provider. The action must already be in StateExecuting (claimed).
func (b *Broker) executeClaimed(ctx context.Context, a *Action, grantID string) (*Action, error) {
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
		gok, why = g.Matches(&a.Effective, a.ID, b.now())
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
	res, err := b.resolve(ctx, h, conn, intent, common, a.Effective.Proposer)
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
	checks = append(checks, Check{Name: "credential", Status: "pass", Detail: "Credential resolved from vault handle (value never leaves the broker)."})

	// 6. Atomically consume the grant.
	b.mu.Lock()
	if ok, why := g.Matches(&a.Effective, a.ID, b.now()); !ok {
		b.mu.Unlock()
		return fail(StateBlocked, "consent", "Consent was consumed or revoked concurrently: "+why+".")
	}
	g.Uses++
	b.saveGrantLocked(g)
	a.Checks = checks
	b.mu.Unlock()
	b.publishGrant(g)

	// 7. Execute once. Never auto-retry.
	cctx, cancel := context.WithTimeout(ctx, b.ExecTimeout)
	out := h.Execute(cctx, conn, a.Effective, cred)
	cancel()
	for i := range cred {
		cred[i] = 0
	}
	out.At = b.now().UTC()
	out.Simulated = a.Effective.Simulated
	b.mu.Lock()
	a.Outcome = &out
	b.mu.Unlock()
	state := map[string]string{"succeeded": StateSucceeded, "failed": StateFailed}[out.Result]
	if state == "" {
		state = StateUnknown
	}
	return b.finish(a, state, nil)
}

func revisionNote(rev string) string {
	if rev == "" {
		return ""
	}
	return "reviewed head " + shortSHA(rev) + " is current"
}

func (b *Broker) finish(a *Action, state string, reasons []string) (*Action, error) {
	b.mu.Lock()
	a.State = state
	a.Reasons = append(a.Reasons, reasons...)
	a.UpdatedAt = b.now().UTC()
	b.saveActionLocked(a)
	grantID := ""
	if a.Decision != nil {
		grantID = a.Decision.GrantID
	}
	b.mu.Unlock()
	kind := state
	if a.Outcome != nil && (state == StateSucceeded || state == StateFailed || state == StateUnknown) {
		kind = "executed"
	}
	b.record(kind, "broker", a, grantID, reasons)
	b.publish(a)
	return b.Action(a.ID)
}

func decodeIntent(op string, raw []byte) (any, Common, error) {
	switch op {
	case "github.review.approve":
		var in ApproveIntent
		err := json.Unmarshal(raw, &in)
		return &in, in.Common, err
	case "discord.message.publish":
		var in PublishIntent
		err := json.Unmarshal(raw, &in)
		return &in, in.Common, err
	}
	return nil, Common{}, errors.New("unknown operation")
}

// --- grants and admin ------------------------------------------------------------

// Revoke revokes a grant. Pending actions are unaffected (they hold no grant);
// blocked actions bound to it can no longer be retried.
func (b *Broker) Revoke(grantID, operator string) (*Grant, error) {
	b.mu.Lock()
	g, ok := b.grants[grantID]
	if !ok {
		b.mu.Unlock()
		return nil, ErrNotFound
	}
	if !g.Revoked {
		g.Revoked, g.RevokedAt = true, b.now().UTC()
		b.saveGrantLocked(g)
	}
	cp := *g
	b.mu.Unlock()
	b.audit.Append(audit.Record{Kind: "revoked", Actor: operator, GrantID: g.ID, Operation: g.Operation, ConnectionID: g.ConnectionID, Destination: g.Destination, Simulated: g.Simulated})
	b.publishGrant(&cp)
	return &cp, nil
}

// SetConnectionMode is an administrative change.
func (b *Broker) SetConnectionMode(connID, mode, operator string) (*Connection, error) {
	switch mode {
	case ModeReadOnly, ModeWriteOnly, ModeReadWrite, ModeDisabled:
	default:
		return nil, schema.Errf("mode", "unknown mode")
	}
	b.mu.Lock()
	c, ok := b.conns[connID]
	if !ok {
		b.mu.Unlock()
		return nil, ErrNotFound
	}
	old := c.Mode
	c.Mode = mode
	b.persist.PutPolicy("connection-mode", c.ID, map[string]string{"ID": c.ID, "Mode": mode})
	cp := *c
	b.mu.Unlock()
	b.audit.Append(audit.Record{Kind: "admin.connection-mode", Actor: operator, ConnectionID: connID, Reasons: []string{old + " → " + mode}, Simulated: cp.Simulated})
	b.hub.Publish("connections", b.Connections())
	return &cp, nil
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
	cp := *a
	return &cp, nil
}

// Actions returns all actions newest first.
func (b *Broker) Actions() []Action {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]Action, 0, len(b.actions))
	for _, a := range b.actions {
		out = append(out, *a)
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
		out = append(out, *b.conns[id])
	}
	return out
}

// Org returns the organisation policy.
func (b *Broker) Org() OrgPolicy {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.org
}

// --- persistence & events -----------------------------------------------------------

func (b *Broker) saveActionLocked(a *Action) {
	_ = b.persist.PutPolicy("action", a.ID, a)
}

func (b *Broker) saveGrantLocked(g *Grant) {
	_ = b.persist.PutPolicy("grant", g.ID, g)
}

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

func (b *Broker) record(kind, actor string, a *Action, grantID string, reasons []string) {
	r := audit.Record{Kind: kind, Actor: actor, ActionID: a.ID, GrantID: grantID, Operation: a.Effective.Operation, ConnectionID: a.Effective.ConnectionID,
		Account: a.Effective.Account, Destination: a.Effective.Destination, TargetRevision: a.Effective.TargetRevision, PayloadDigest: a.Effective.PayloadDigest(),
		PayloadLength: len(a.Effective.Payload), PolicyVersion: b.Org().Version, Reasons: append([]string(nil), reasons...), Simulated: a.Effective.Simulated}
	if a.Decision != nil {
		r.Decision = a.Decision.Choice
	}
	if a.Outcome != nil && kind == "executed" {
		r.Outcome, r.ProviderRequestID = a.Outcome.Result, a.Outcome.ProviderRequestID
	}
	_, _ = b.audit.Append(r)
}
