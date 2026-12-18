package broker

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"reflect"
	"slices"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/audit"
	"github.com/ctrlaltdek/ctrlaltdek/internal/hooks"
	"github.com/ctrlaltdek/ctrlaltdek/internal/schema"
	"github.com/ctrlaltdek/ctrlaltdek/internal/source"
	"github.com/ctrlaltdek/ctrlaltdek/internal/view"
)

const (
	processorSlot    = "processor-grant"
	ModelRequestOp   = "model.request"
	maxTransferBytes = 128 << 10
)

// ErrTransferDenied is the only error exposed at a processor boundary.
var ErrTransferDenied = errors.New("transfer denied")

// TransferScope is supplied only by trusted fixture wiring. Field names are
// exact JSON paths, including containers; no wildcard or implicit Public grant.
type TransferScope struct {
	ID, Operation               string
	Workspaces, Sources, Fields []string
	Ceiling                     source.Classification
	TTL                         time.Duration
	MaxItems, MaxFields         int
}

func (s TransferScope) clone() TransferScope {
	s.Workspaces = slices.Clone(s.Workspaces)
	s.Sources = slices.Clone(s.Sources)
	s.Fields = slices.Clone(s.Fields)
	return s
}

type FixtureRequestGrant struct {
	Principal, ControlClient string
	Processor                FixtureProcessor
	Scope                    TransferScope
}

type processorTerms struct {
	Scope               TransferScope
	Binding             Binding
	PolicyVersion       int
	PolicyDigest        string
	IssuedAt, ExpiresAt time.Time
}

// Only opaque fingerprints persist, not field values, search terms or prompts.
type processorGrant struct {
	Terms         processorTerms
	Revoked       bool
	Items, Fields []string
}

func (b *Broker) loadTransfers() error {
	b.transfers = make(map[string]*processorGrant)
	raws, err := b.persist.LoadPolicy(processorSlot)
	if err != nil {
		return err
	}
	if !b.sim && len(raws) != 0 {
		return ErrReadOnly
	}
	latest := map[string]string{}
	for _, r := range b.audit.List(math.MaxInt) {
		if r.TransferState != "" && latest[r.GrantID] == "" {
			latest[r.GrantID] = r.TransferState
		}
	}
	for _, raw := range raws {
		var g processorGrant
		if err := schema.UnmarshalStrict(raw, schema.Limits{MaxBytes: 1 << 20, MaxDepth: 6, MaxTokens: 12000}, &g); err != nil {
			return err
		}
		id := g.Terms.Scope.ID
		if id == "" || latest[id] != digest("processor-state", g) {
			return errors.New("broker: inconsistent processor ledger")
		}
		delete(latest, id)
		b.transfers[id] = &g
		b.versions[slot{processorSlot, id}] = sha256.Sum256(raw)
	}
	if len(latest) != 0 {
		return errors.New("broker: missing processor ledger")
	}
	return nil
}

func (b *Broker) bindFixtureRequest(id FixtureIdentity) error {
	f := b.org.FixtureRequest
	if f == nil || f.Processor != id.Processor || f.Principal != id.Principal || f.ControlClient != id.ControlClient ||
		f.Scope.Operation != ModelRequestOp || !b.permits(f.Scope) {
		b.org.FixtureRequest = nil
		return nil
	}
	if g := b.transfers[f.Scope.ID]; g != nil {
		// Never renew, reset counters or carry consent over to a new profile.
		if digest("scope", g.Terms.Scope) != digest("scope", f.Scope) {
			b.org.FixtureRequest = nil
		}
		return nil
	}
	return b.GrantFixtureTransfer(f.Scope)
}

func (b *Broker) permits(s TransferScope) bool {
	max, ok := b.org.Processors[fakeAgent]
	return b.sim && ok && source.ClassificationRank(max) <= source.ClassificationRank(source.Restricted) &&
		source.ClassificationRank(s.Ceiling) <= source.ClassificationRank(max) &&
		!contains(b.org.DenyOperations, "model.transfer") && !contains(b.org.DenyOperations, s.Operation)
}

func (b *Broker) transferPolicyDigest() string {
	// The fixture bootstrap is deliberately not serialized in OrgPolicy's
	// operator/API representation. Its removal must still invalidate consent.
	return digest("transfer-policy", []any{b.org, b.org.FixtureRequest})
}

// GrantFixtureTransfer is a trusted operator capability, never supplied to
// agents. A different scope, identity or expiry needs a fresh grant ID.
func (b *Broker) GrantFixtureTransfer(s TransferScope) error {
	if !b.permits(s) || schema.Ident("grant", s.ID) != nil || !transferOperation(s.Operation) ||
		s.TTL <= 0 || s.TTL > 24*time.Hour || s.MaxItems < 1 || s.MaxItems > 512 || s.MaxFields < 1 || s.MaxFields > 8192 ||
		len(s.Workspaces) == 0 || len(s.Workspaces) > 32 || len(s.Sources) > 64 || len(s.Fields) == 0 || len(s.Fields) > 128 {
		return ErrTransferDenied
	}
	for _, ws := range s.Workspaces {
		if !contains(b.workspaces, ws) {
			return ErrTransferDenied
		}
	}
	for _, id := range s.Sources {
		if schema.Ident("source", id) != nil {
			return ErrTransferDenied
		}
	}
	for _, field := range s.Fields {
		if schema.Text("field", field, 1, 80) != nil {
			return ErrTransferDenied
		}
	}
	b.mu.Lock()
	if b.transfers[s.ID] != nil {
		b.mu.Unlock()
		return ErrTransferDenied
	}
	now := b.now().UTC()
	g := processorGrant{Terms: processorTerms{Scope: s.clone(), Binding: b.agent, PolicyVersion: b.org.Version,
		PolicyDigest: b.transferPolicyDigest(), IssuedAt: now, ExpiresAt: now.Add(s.TTL)}}
	notify, err := b.saveTransferLocked(g, audit.Record{Kind: "processor.granted", Actor: b.operator.Principal}, nil)
	b.mu.Unlock()
	notifyAudit(notify)
	return err
}

func (b *Broker) RevokeProcessor(id string) error {
	b.dispatch.Lock()
	b.mu.Lock()
	g := b.transfers[id]
	if g == nil {
		b.mu.Unlock()
		b.dispatch.Unlock()
		return ErrNotFound
	}
	next := *g
	next.Revoked = true
	notify, err := b.saveTransferLocked(next, audit.Record{Kind: "processor.revoked", Actor: b.operator.Principal}, nil)
	b.mu.Unlock()
	b.dispatch.Unlock()
	notifyAudit(notify)
	return err
}

func (b *Broker) saveTransferLocked(g processorGrant, r audit.Record, checks []write) (func(), error) {
	t := g.Terms
	r.GrantID, r.Operation, r.Simulated = t.Scope.ID, t.Scope.Operation, true
	r.Registration, r.ProcessorDigest, r.PolicyVersion = t.Binding.Registration, t.Binding.ProcessorDigest, t.PolicyVersion
	r.GrantDigest, r.TransferState = digest("processor-terms", t), digest("processor-state", g)
	r.DistinctItems, r.DistinctFields = len(g.Items), len(g.Fields)
	notify, err := b.commitLocked(r, append(checks, write{slot{processorSlot, r.GrantID}, g})...)
	if err == nil {
		b.transfers[r.GrantID] = &g
	}
	return notify, err
}

// TransferSink is bound in trusted code, not from a wire processor or grant ID.
type TransferSink struct {
	b     *Broker
	id    string
	views *view.Service
}

func (b *Broker) TransferTo(id string, views *view.Service) TransferSink {
	return TransferSink{b, id, views}
}

func (s ProposalSink) FixtureRequests(views *view.Service, sched ItemLookup, log *audit.Log) TransferSink {
	b := s.broker
	v := reflect.ValueOf(sched)
	if b == nil || !b.sim || v.Kind() != reflect.Pointer || v.IsNil() || b.items != sched || b.audit != log {
		return TransferSink{}
	}
	if f := b.org.FixtureRequest; f != nil {
		return b.TransferTo(f.Scope.ID, views)
	}
	return b.TransferTo("", views)
}

func (s TransferSink) currentLocked(ws, op string) *processorGrant {
	b := s.b
	g := b.transfers[s.id]
	if g == nil || g.Revoked || b.fault != nil || b.items == nil || b.hooks == nil {
		return nil
	}
	t, now := g.Terms, b.now()
	if t.Binding != b.agent || t.PolicyVersion != b.org.Version || t.PolicyDigest != b.transferPolicyDigest() ||
		t.Scope.Operation != op || !b.permits(t.Scope) || !contains(t.Scope.Workspaces, ws) || !contains(b.workspaces, ws) ||
		now.Before(t.IssuedAt) || !now.Before(t.ExpiresAt) {
		return nil
	}
	return g
}

func (s TransferSink) deny() error {
	if s.b != nil {
		// Never echo a caller's selector, identifier or validation error.
		if _, err := s.b.audit.Append(audit.Record{Kind: "transfer.denied", Actor: "broker", Simulated: s.b.sim}); err != nil {
			s.b.mu.Lock()
			if s.b.fault == nil {
				s.b.fault = err
			}
			s.b.mu.Unlock()
		}
	}
	return ErrTransferDenied
}

func (s TransferSink) begin(ws, op string) *disclosure {
	if s.b == nil {
		return nil
	}
	s.b.mu.Lock()
	defer s.b.mu.Unlock()
	g := s.currentLocked(ws, op)
	if g == nil {
		return nil
	}
	return &disclosure{sink: s, workspace: ws, terms: g.Terms, class: source.Public, sources: map[string]source.Descriptor{},
		items: map[string]bool{}, fields: map[string]bool{}}
}

// release is the sole handoff. Projection and required checks can block; the
// final decision uses current consent and the latest ledger, not a reservation.
func (d *disclosure) release(ctx context.Context, payload any, deliver func([]byte)) error {
	s := d.sink
	b := s.b
	raw, err := json.Marshal(payload)
	if err != nil || ctx.Err() != nil || source.ClassificationRank(d.class) > source.ClassificationRank(d.terms.Scope.Ceiling) || !d.inspect(raw) {
		return s.deny()
	}
	op := d.terms.Scope.Operation
	required := b.transferHooks(op)
	if ok, _ := b.hooks.EvaluateRequired(ctx, required, hooks.Request{Operation: op, Family: string(FamilyInference), Destination: b.agent.Registration, Payload: string(raw)}); !ok {
		return s.deny()
	}
	// The scheduler can consult ReadAllowed while holding its own lock.
	// Revalidate provenance outside b.mu to preserve the lock order.
	for id, before := range d.sources {
		desc, ok := b.items.Descriptor(id)
		if !ok || digest("descriptor", before) != digest("descriptor", desc) {
			return s.deny()
		}
	}
	b.dispatch.RLock()
	b.mu.Lock()
	notify, err := d.commitReleaseLocked(ctx, raw, required)
	b.mu.Unlock()
	if err != nil {
		b.dispatch.RUnlock()
		return s.deny()
	}
	defer notifyAudit(notify)
	defer b.dispatch.RUnlock()
	deliver(raw)
	return nil
}

func (b *Broker) transferHooks(op string) []string {
	common := b.hooks.RequiredFor("model.transfer", b.org.RequireHooks["model.transfer"])
	return b.hooks.RequiredFor(op, append(common, b.org.RequireHooks[op]...))
}

func (d *disclosure) commitReleaseLocked(ctx context.Context, raw []byte, required []string) (func(), error) {
	b, op := d.sink.b, d.terms.Scope.Operation
	g := d.sink.currentLocked(d.workspace, op)
	if ctx.Err() != nil || g == nil || digest("processor-terms", g.Terms) != digest("processor-terms", d.terms) ||
		!slices.Equal(required, b.transferHooks(op)) || source.ClassificationRank(d.class) > source.ClassificationRank(g.Terms.Scope.Ceiling) {
		return nil, ErrTransferDenied
	}
	for _, h := range b.hooks.List() {
		if contains(required, h.ID) && (!h.Approved || (h.Mode != "" && h.Mode != hooks.Pass)) {
			return nil, ErrTransferDenied
		}
	}
	var checks []write
	for _, desc := range d.sources {
		c := b.conns[desc.ConnectionID]
		if c == nil || !c.CanRead() || !c.Simulated {
			return nil, ErrTransferDenied
		}
		checks = append(checks, write{slot{"connection-mode", c.ID}, nil})
	}
	next := *g
	next.Items = union(g.Items, d.items)
	next.Fields = union(g.Fields, d.fields)
	if len(next.Items) > g.Terms.Scope.MaxItems || len(next.Fields) > g.Terms.Scope.MaxFields {
		return nil, ErrTransferDenied
	}
	sum := sha256.Sum256(raw)
	r := audit.Record{Kind: "model.transfer", Actor: "broker", Destination: g.Terms.Binding.Registration, Outcome: "released", Classification: string(d.class),
		PayloadDigest: hex.EncodeToString(sum[:]), PayloadLength: len(raw)}
	r.EffectiveDigest = digest("transfer", []any{g.Terms, d.workspace, d.query, d.sources, d.contributors, d.class, required, r.PayloadDigest})
	return b.saveTransferLocked(next, r, checks)
}

func union(prior []string, added map[string]bool) []string {
	for _, v := range prior {
		added[v] = true
	}
	keys := make([]string, 0, len(added))
	for k := range added {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}
