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
	"github.com/ctrlaltdek/ctrlaltdek/internal/profile"
	"github.com/ctrlaltdek/ctrlaltdek/internal/schema"
	"github.com/ctrlaltdek/ctrlaltdek/internal/source"
	"github.com/ctrlaltdek/ctrlaltdek/internal/view"
)

const (
	processorSlot              = "processor-grant"
	ModelRequestOp             = "model.request"
	maxTransferBytes           = 128 << 10
	CopilotProvider            = "github-copilot"
	ModelPolicyAuto            = "auto"
	MaxCopilotPromptCharacters = 4000
)

// ErrTransferDenied is the only error exposed at a processor boundary.
var ErrTransferDenied = errors.New("transfer denied")

// ErrSelectedQueryUnauthorized identifies a denial before model handoff.
var ErrSelectedQueryUnauthorized = errors.New("selected view query is not authorized for transfer")

// ErrSelectedSourceUnauthorized identifies a source outside current public
// source metadata consent.
var ErrSelectedSourceUnauthorized = errors.New("selected source metadata is not authorized for transfer")

// TransferScope is supplied only by trusted fixture wiring. Field names are
// exact JSON paths, including containers; no wildcard or implicit Public grant.
type TransferScope struct {
	ID, Operation                string
	Workspaces, Sources, Fields  []string
	Ceiling                      source.Classification
	TTL                          time.Duration
	MaxItems, MaxFields          int
	SelectedViewOnly             bool `json:"SelectedViewOnly,omitempty"`
	SelectedViewData             bool `json:"SelectedViewData,omitempty"`
	SelectedViewSyntheticData    bool `json:"SelectedViewSyntheticData,omitempty"`
	IncludeSelectedViewQuery     bool `json:"IncludeSelectedViewQuery,omitempty"`
	SelectedPublicSourceMetadata bool `json:"SelectedPublicSourceMetadata,omitempty"`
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

// LiveProcessorIdentity and LiveTransferConsent are supplied only by trusted
// broker wiring. They are not request fields or an application/UI capability.
type LiveProcessorIdentity struct {
	Registration, Provider, Host, Client string
	Principal, Account, Workspace        string
	TrustProfile, HandlingPolicy         string
	Evidence                             string
}

type LiveTransferConsent struct {
	ID, ApprovedBy, Provider, ModelPolicy, Purpose string
	ApprovedAt                                     time.Time
	AllowUnknownDownstream                         bool
	AcceptOpaqueNativeTraffic                      bool
	AllowCredentialHandoff                         bool
}

// LiveTransferConfig is an explicit, trusted opt-in for one bounded Copilot
// Auto transfer. It does not enable a runner, provider invocation, or view
// mutation. A future adapter must receive only the projection returned by the
// broker and must satisfy the separate isolation and operational gates.
type LiveTransferConfig struct {
	Installation, ControlClient     string
	ProfileID, CredentialGeneration string
	Provider, ModelPolicy           string
	Processor                       LiveProcessorIdentity
	Scope                           TransferScope
	Consent                         LiveTransferConsent
	MaxOutputBytes                  int
	MaxReleases                     int
	MaxTotalReleases                int
	// LiveTrial requires the separately bound NewLiveTrial entrypoint.
	LiveTrial bool
	// UserRequested enables configured inference initiated by the trusted user
	// interface, without an expiring trial approval or mandatory usage budget.
	UserRequested bool
}

func (c LiveTransferConfig) clone() LiveTransferConfig {
	c.Scope = c.Scope.clone()
	return c
}

type processorTerms struct {
	Scope                  TransferScope
	Binding                Binding
	PolicyVersion          int
	PolicyDigest           string
	ConsentID              string `json:"ConsentID,omitempty"`
	Purpose                string `json:"Purpose,omitempty"`
	Provider               string `json:"Provider,omitempty"`
	ModelPolicy            string `json:"ModelPolicy,omitempty"`
	UnknownDownstream      bool   `json:"UnknownDownstream,omitempty"`
	OpaqueNativeTraffic    bool   `json:"OpaqueNativeTraffic,omitempty"`
	AllowCredentialHandoff bool   `json:"AllowCredentialHandoff,omitempty"`
	MaxOutputBytes         int    `json:"MaxOutputBytes,omitempty"`
	MaxReleases            int    `json:"MaxReleases,omitempty"`
	MaxTotalReleases       int    `json:"MaxTotalReleases,omitempty"`
	Live                   bool   `json:"Live,omitempty"`
	UserRequested          bool   `json:"UserRequested,omitempty"`
	IssuedAt, ExpiresAt    time.Time
}

func (t processorTerms) activeAt(now time.Time) bool {
	return !now.Before(t.IssuedAt) && (t.UserRequested || now.Before(t.ExpiresAt))
}

// The ledger keeps consent terms and opaque disclosure fingerprints, not
// disclosed field values, search terms or prompts.
type processorGrant struct {
	Terms         processorTerms
	Revoked       bool
	Releases      int `json:"Releases,omitempty"`
	Items, Fields []string
}

func (b *Broker) loadTransfers() error {
	b.transfers = make(map[string]*processorGrant)
	// The transactional store has a closed slot catalogue. Profiles already
	// isolate databases; the Live term additionally rejects cross-mode restore.
	raws, err := b.persist.LoadPolicy(processorSlot)
	if err != nil {
		return err
	}
	latest := map[string]string{}
	for _, r := range b.audit.List(math.MaxInt) {
		if r.Simulated == b.sim && r.TransferState != "" && latest[r.GrantID] == "" {
			latest[r.GrantID] = r.TransferState
		}
	}
	for _, raw := range raws {
		var g processorGrant
		if err := schema.UnmarshalStrict(raw, schema.Limits{MaxBytes: 1 << 20, MaxDepth: 6, MaxTokens: 12000}, &g); err != nil {
			return err
		}
		id := g.Terms.Scope.ID
		if g.Terms.Live == b.sim {
			return ErrReadOnly
		}
		if id == "" || b.transfers[id] != nil || g.Releases < 0 ||
			g.Terms.Live && g.Terms.Scope.Operation != ModelRequestOp ||
			!g.Terms.Live && !transferOperation(g.Terms.Scope.Operation) ||
			g.Terms.UserRequested && (!g.Terms.Live || g.Terms.MaxReleases != 0 || g.Terms.MaxTotalReleases != 0 ||
				g.Terms.Scope.TTL != 0 || g.Terms.ConsentID != "" || !g.Terms.IssuedAt.IsZero() || !g.Terms.ExpiresAt.IsZero()) ||
			g.Terms.Live && (!g.Terms.UserRequested && g.Terms.MaxReleases < 1 ||
				g.Terms.MaxReleases > 0 && g.Releases > g.Terms.MaxReleases) ||
			g.Terms.MaxTotalReleases < 0 || g.Terms.MaxTotalReleases > maxTrialSubmissions ||
			!g.Terms.Live && g.Releases != 0 || latest[id] != digest("processor-state", g) {
			return errors.New("broker: inconsistent processor ledger")
		}
		delete(latest, id)
		b.transfers[id] = &g
		b.versions[slot{processorSlot, id}] = sha256.Sum256(raw)
	}
	if len(latest) != 0 {
		return errors.New("broker: missing processor ledger")
	}
	if !b.sim && b.liveTransfer == nil {
		for _, g := range b.transfers {
			if g.Revoked {
				continue
			}
			next := *g
			next.Revoked = true
			notify, err := b.saveTransferLocked(next, audit.Record{
				Kind: "processor.invalidated", Actor: "broker",
				Reasons: []string{"trusted live-transfer configuration removed or rejected"},
			}, nil)
			if err != nil {
				return err
			}
			notifyAudit(notify)
		}
	}
	return nil
}

func (b *Broker) bindLiveTransfer(cfg *LiveTransferConfig) error {
	if b.sim || cfg == nil || b.org.Version <= 0 || cfg.Installation == "" || cfg.ControlClient == "" ||
		cfg.Provider != CopilotProvider || cfg.ModelPolicy != ModelPolicyAuto ||
		cfg.Consent.Provider != cfg.Provider || cfg.Consent.ModelPolicy != cfg.ModelPolicy ||
		!cfg.UserRequested && (cfg.Consent.ID == "" || cfg.Consent.ApprovedBy != b.operator.Principal ||
			cfg.Consent.ApprovedAt.IsZero() || cfg.Consent.ApprovedAt.After(b.now().UTC())) ||
		cfg.UserRequested && (cfg.LiveTrial || cfg.MaxReleases != 0 || cfg.MaxTotalReleases != 0 || cfg.Scope.TTL != 0) ||
		!cfg.Consent.AllowUnknownDownstream || !cfg.Consent.AcceptOpaqueNativeTraffic ||
		schema.Text("purpose", cfg.Consent.Purpose, 1, 200) != nil || hooks.ContainsSecret(cfg.Consent.Purpose) ||
		cfg.MaxOutputBytes < 1 || cfg.MaxOutputBytes > 32<<10 ||
		cfg.MaxReleases < 0 || !cfg.UserRequested && cfg.MaxReleases < 1 || cfg.MaxReleases > maxTrialSubmissions ||
		cfg.LiveTrial && (cfg.MaxTotalReleases < 1 || cfg.MaxTotalReleases > maxTrialSubmissions) {
		return ErrReadOnly
	}
	p := cfg.Processor
	if profile.InstallationID(cfg.Installation).Validate() != nil {
		return ErrReadOnly
	}
	identities := []string{cfg.ControlClient, p.Registration, p.Provider, p.Host, p.Client,
		p.Principal, p.Account, p.Workspace, p.TrustProfile, p.HandlingPolicy}
	if !cfg.UserRequested {
		identities = append(identities, cfg.Consent.ID)
	}
	for _, value := range identities {
		if value == "unknown" || schema.Ident("identity", value) != nil {
			return ErrReadOnly
		}
	}
	if p.Provider != cfg.Provider || p.Evidence != "verified" && p.Evidence != "operator-asserted" ||
		cfg.Scope.Operation != ModelRequestOp || schema.Ident("grant", cfg.Scope.ID) != nil ||
		cfg.Scope.SelectedViewOnly && (!cfg.LiveTrial && !cfg.UserRequested || len(cfg.Scope.Sources) != 0) ||
		cfg.Scope.SelectedViewData && (!cfg.LiveTrial && !cfg.UserRequested || !cfg.Scope.SelectedViewOnly) ||
		cfg.Scope.SelectedViewSyntheticData && (!cfg.LiveTrial && !cfg.UserRequested || !cfg.Scope.SelectedViewOnly || !cfg.Scope.SelectedViewData) ||
		cfg.Scope.IncludeSelectedViewQuery && (!cfg.LiveTrial && !cfg.UserRequested || !cfg.Scope.SelectedViewOnly) ||
		cfg.Scope.SelectedPublicSourceMetadata && (!cfg.LiveTrial && !cfg.UserRequested || !cfg.Scope.SelectedViewOnly) ||
		!cfg.UserRequested && cfg.Scope.TTL <= 0 || cfg.Scope.TTL > 24*time.Hour ||
		source.ClassificationRank(cfg.Scope.Ceiling) > source.ClassificationRank(source.Restricted) ||
		cfg.Scope.MaxItems < 1 || cfg.Scope.MaxItems > 200 || cfg.Scope.MaxFields < 1 || cfg.Scope.MaxFields > 8192 ||
		len(cfg.Scope.Workspaces) != 1 || cfg.Scope.Workspaces[0] != p.Workspace ||
		len(cfg.Scope.Sources) > 64 || len(cfg.Scope.Fields) == 0 || len(cfg.Scope.Fields) > 128 {
		return ErrReadOnly
	}
	ceiling, registered := b.org.Processors[p.Registration]
	if !registered || source.ClassificationRank(ceiling) > source.ClassificationRank(source.Restricted) ||
		source.ClassificationRank(cfg.Scope.Ceiling) > source.ClassificationRank(ceiling) {
		return ErrReadOnly
	}
	for _, id := range cfg.Scope.Sources {
		if schema.Ident("source", id) != nil {
			return ErrReadOnly
		}
	}
	seenFields := make(map[string]bool, len(cfg.Scope.Fields))
	for _, field := range cfg.Scope.Fields {
		if schema.Text("field", field, 1, 80) != nil {
			return ErrReadOnly
		}
		if seenFields[field] {
			return ErrReadOnly
		}
		seenFields[field] = true
	}
	selectedSourceFields := []string{"selectedSource", "selectedSource.id", "selectedSource.title", "selectedSource.kind"}
	for _, field := range selectedSourceFields {
		if contains(cfg.Scope.Fields, field) != cfg.Scope.SelectedPublicSourceMetadata {
			return ErrReadOnly
		}
	}
	seenSources := make(map[string]bool, len(cfg.Scope.Sources))
	if b.items == nil || b.hooks == nil || len(b.handlers) != 0 {
		return ErrReadOnly
	}
	for _, id := range b.connIDs {
		c := b.conns[id]
		if c == nil || c.Simulated || c.Mode != ModeReadOnly && c.Mode != ModeDisabled ||
			len(c.WriteOps) != 0 || c.HasCredential || c.CredentialRef != "" {
			return ErrReadOnly
		}
	}
	for _, id := range cfg.Scope.Sources {
		if seenSources[id] {
			return ErrReadOnly
		}
		seenSources[id] = true
		desc, ok := b.items.Descriptor(id)
		if !ok {
			return ErrReadOnly
		}
		conn := b.conns[desc.ConnectionID]
		if desc.ID != id || desc.Simulated || conn == nil || conn.Provider != desc.Provider ||
			schema.Ident("provider", desc.Provider) != nil ||
			source.ClassificationRank(desc.Classification) > source.ClassificationRank(cfg.Scope.Ceiling) {
			return ErrReadOnly
		}
		if ok, _ := b.ReadAllowed(desc); !ok {
			return ErrReadOnly
		}
	}
	cloned := cfg.clone()
	b.liveTransfer = &cloned
	b.workspaces = slices.Clone(cfg.Scope.Workspaces)
	principal := cfg.Consent.ApprovedBy
	if cfg.UserRequested {
		principal = b.operator.Principal
	}
	b.agent = Binding{
		Origin:          "live-copilot-adapter",
		Principal:       principal,
		ControlClient:   cfg.ControlClient,
		ProfileDigest:   digest("live-profile", cfg.Installation),
		Registration:    p.Registration,
		ProcessorDigest: digest("live-processor", p),
		Workspace:       p.Workspace,
	}
	return nil
}

func (b *Broker) liveTerms() processorTerms {
	cfg := b.liveTransfer
	terms := processorTerms{
		Scope: cfg.Scope.clone(), Binding: b.agent, PolicyVersion: b.org.Version,
		PolicyDigest: b.transferPolicyDigest(), ConsentID: cfg.Consent.ID, Purpose: cfg.Consent.Purpose,
		Provider: cfg.Provider, ModelPolicy: cfg.ModelPolicy,
		UnknownDownstream:      cfg.Consent.AllowUnknownDownstream,
		OpaqueNativeTraffic:    cfg.Consent.AcceptOpaqueNativeTraffic,
		AllowCredentialHandoff: cfg.Consent.AllowCredentialHandoff,
		MaxOutputBytes:         cfg.MaxOutputBytes, MaxReleases: cfg.MaxReleases, MaxTotalReleases: cfg.MaxTotalReleases,
		Live: true, UserRequested: cfg.UserRequested, IssuedAt: cfg.Consent.ApprovedAt.UTC(),
		ExpiresAt: cfg.Consent.ApprovedAt.UTC().Add(cfg.Scope.TTL),
	}
	if cfg.UserRequested {
		terms.ConsentID = ""
		terms.IssuedAt, terms.ExpiresAt = time.Time{}, time.Time{}
	}
	return terms
}

func (b *Broker) bindLiveTransferConsent() error {
	if b.liveTransfer == nil {
		return nil
	}
	terms := b.liveTerms()
	blocked := false
	for id, existing := range b.transfers {
		if digest("processor-terms", existing.Terms) != digest("processor-terms", terms) {
			if !existing.Revoked {
				next := *existing
				next.Revoked = true
				notify, err := b.saveTransferLocked(next, audit.Record{
					Kind: "processor.invalidated", Actor: "broker",
					Reasons: []string{"trusted identity, scope or policy changed"},
				}, nil)
				if err != nil {
					return err
				}
				notifyAudit(notify)
			}
			if id == terms.Scope.ID || existing.Terms.ConsentID == terms.ConsentID {
				blocked = true
			}
			continue
		}
	}
	if blocked {
		b.liveTransfer = nil
		b.agent = Binding{}
		return nil
	}
	if b.transfers[terms.Scope.ID] != nil {
		return nil
	}
	if !b.permitsLive(terms.Scope) || !terms.activeAt(b.now()) {
		return nil
	}
	return b.grantLiveTransfer(terms)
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

func (b *Broker) permitsLive(s TransferScope) bool {
	if b.sim || b.liveTransfer == nil || s.Operation != ModelRequestOp ||
		s.ID != b.liveTransfer.Scope.ID ||
		b.liveTransfer.Provider != CopilotProvider || b.liveTransfer.ModelPolicy != ModelPolicyAuto ||
		!b.liveTransfer.Consent.AllowUnknownDownstream || !b.liveTransfer.Consent.AcceptOpaqueNativeTraffic ||
		contains(b.org.DenyOperations, "model.transfer") || contains(b.org.DenyOperations, s.Operation) {
		return false
	}
	ceiling, registered := b.org.Processors[b.liveTransfer.Processor.Registration]
	if !registered || source.ClassificationRank(ceiling) > source.ClassificationRank(source.Restricted) ||
		source.ClassificationRank(s.Ceiling) > source.ClassificationRank(ceiling) {
		return false
	}
	for _, c := range b.conns {
		if c.Simulated || c.Mode != ModeReadOnly && c.Mode != ModeDisabled ||
			len(c.WriteOps) != 0 || c.HasCredential || c.CredentialRef != "" {
			return false
		}
	}
	return true
}

func (b *Broker) transferPolicyDigest() string {
	// Bootstrap consent is trusted wiring, not operator/API policy data. Its
	// removal or material change must still invalidate persisted authority.
	if b.sim {
		return digest("transfer-policy", []any{b.org, b.org.FixtureRequest})
	}
	return digest("transfer-policy", []any{b.org, b.liveTransfer})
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

func (b *Broker) grantLiveTransfer(t processorTerms) error {
	now := b.now().UTC()
	if !b.permitsLive(t.Scope) || !t.activeAt(now) || !t.Live ||
		t.Binding != b.agent || t.PolicyDigest != b.transferPolicyDigest() {
		return ErrTransferDenied
	}
	g := processorGrant{Terms: t}
	notify, err := b.saveTransferLocked(g, audit.Record{Kind: "processor.granted", Actor: b.operator.Principal}, nil)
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
	// A failed durable revocation faults the broker; cancellation must still
	// stop in-flight delivery rather than depend on successful persistence.
	for _, wait := range b.adapterWaits {
		if err != nil || wait.grant == id {
			wait.cancel()
		}
	}
	b.mu.Unlock()
	b.dispatch.Unlock()
	notifyAudit(notify)
	return err
}

func (b *Broker) saveTransferLocked(g processorGrant, r audit.Record, checks []write) (func(), error) {
	if b.initializing && g.Terms.Live {
		b.dispatch.Lock()
		defer b.dispatch.Unlock()
	}
	t := g.Terms
	r.GrantID, r.Operation, r.Simulated = t.Scope.ID, t.Scope.Operation, !t.Live
	r.Registration, r.ProcessorDigest, r.PolicyVersion = t.Binding.Registration, t.Binding.ProcessorDigest, t.PolicyVersion
	r.GrantDigest, r.TransferState = digest("processor-terms", t), digest("processor-state", g)
	r.DistinctItems, r.DistinctFields = len(g.Items), len(g.Fields)
	if t.Live {
		r.Destination = t.Provider
		r.Decision = t.ModelPolicy
		if len(r.Reasons) == 0 {
			r.Reasons = []string{"unknown downstream explicitly accepted", "opaque provider traffic explicitly accepted"}
		}
	}
	notify, err := b.commitLocked(r, append(checks, write{slot{processorSlot, r.GrantID}, g})...)
	if err == nil {
		b.transfers[r.GrantID] = &g
	}
	return notify, err
}

// TransferSink is bound in trusted code, not from a wire processor or grant ID.
type TransferSink struct {
	selected         *view.View
	selectedSourceID string
	b                *Broker
	id               string
	views            *view.Service
	validate         func([]byte) error
	correlation      *audit.Record
}

func (b *Broker) TransferTo(id string, views *view.Service) TransferSink {
	if !b.sim {
		return TransferSink{}
	}
	return TransferSink{b: b, id: id, views: views}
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
	allowed := b.permits(t.Scope)
	if t.Live {
		allowed = b.permitsLive(t.Scope)
	}
	if t.Binding != b.agent || t.PolicyVersion != b.org.Version || t.PolicyDigest != b.transferPolicyDigest() ||
		t.Scope.Operation != op || !allowed || !contains(t.Scope.Workspaces, ws) || !contains(b.workspaces, ws) ||
		!t.activeAt(now) {
		return nil
	}
	if t.Live && digest("processor-terms", t) != digest("processor-terms", b.liveTerms()) {
		return nil
	}
	if t.MaxReleases > 0 && g.Releases >= t.MaxReleases {
		return nil
	}
	if t.Live && b.trial != nil && t.MaxTotalReleases > 0 && b.trial.Submissions >= t.MaxTotalReleases {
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
	if err != nil || ctx.Err() != nil || source.ClassificationRank(d.class) > source.ClassificationRank(d.terms.Scope.Ceiling) {
		return s.deny()
	}
	if !d.inspect(raw) {
		err := s.deny()
		if d.deniedViewQuery {
			return errors.Join(err, ErrSelectedQueryUnauthorized)
		}
		return err
	}
	if s.validate != nil && s.validate(raw) != nil {
		return s.deny()
	}
	op := d.terms.Scope.Operation
	required := b.transferHooks(op)
	destination := b.agent.Registration
	if d.terms.Live {
		destination = d.terms.Provider
	}
	hookRequest := hooks.Request{Operation: op, Family: string(FamilyInference), Destination: destination, Payload: string(raw)}
	guarded := d.terms.Live && s.validate != nil
	var snapshot hooks.Snapshot
	if guarded {
		var err error
		snapshot, err = b.hooks.CheckSnapshot(ctx, required, hookRequest)
		if err != nil {
			return s.deny()
		}
	} else if ok, _ := b.hooks.EvaluateRequired(ctx, required, hookRequest); !ok {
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
	if guarded {
		if err := lockCredentialAuthority(ctx, b.dispatch.TryRLock); err != nil {
			return s.deny()
		}
		if err := lockCredentialAuthority(ctx, b.mu.TryLock); err != nil {
			b.dispatch.RUnlock()
			return s.deny()
		}
	} else {
		b.dispatch.RLock()
		b.mu.Lock()
	}
	if guarded {
		held := true
		var notify func()
		var err error
		if !slices.Equal(required, b.transferHooks(op)) {
			err = ErrTransferDenied
		} else {
			err = snapshot.GuardSend(ctx, hookRequest, func() error {
				var commitErr error
				notify, commitErr = d.commitReleaseLocked(ctx, raw, required, true)
				b.mu.Unlock()
				held = false
				if commitErr != nil {
					return commitErr
				}
				deliver(raw)
				return nil
			})
		}
		if held {
			b.mu.Unlock()
		}
		b.dispatch.RUnlock()
		notifyAudit(notify)
		if err != nil {
			return s.deny()
		}
		return nil
	}
	notify, err := d.commitReleaseLocked(ctx, raw, required, false)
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

func (d *disclosure) commitReleaseLocked(ctx context.Context, raw []byte, required []string, registryGuarded bool) (func(), error) {
	b, op := d.sink.b, d.terms.Scope.Operation
	if d.sink.validate != nil && d.sink.validate(raw) != nil {
		return nil, ErrTransferDenied
	}
	g := d.sink.currentLocked(d.workspace, op)
	if ctx.Err() != nil || g == nil || digest("processor-terms", g.Terms) != digest("processor-terms", d.terms) ||
		!registryGuarded && !slices.Equal(required, b.transferHooks(op)) || source.ClassificationRank(d.class) > source.ClassificationRank(g.Terms.Scope.Ceiling) {
		return nil, ErrTransferDenied
	}
	if !registryGuarded {
		for _, h := range b.hooks.List() {
			if contains(required, h.ID) && (!h.Approved || (h.Mode != "" && h.Mode != hooks.Pass)) {
				return nil, ErrTransferDenied
			}
		}
	}
	var checks []write
	for _, desc := range d.sources {
		c := b.conns[desc.ConnectionID]
		if c == nil || !c.CanRead() || c.Simulated != !g.Terms.Live ||
			g.Terms.Live && c.Mode != ModeReadOnly {
			return nil, ErrTransferDenied
		}
		checks = append(checks, write{slot{"connection-mode", c.ID}, nil})
	}
	next := *g
	if g.Terms.UserRequested {
		next.Items = union(nil, d.items)
		next.Fields = union(nil, d.fields)
	} else {
		next.Items = union(g.Items, d.items)
		next.Fields = union(g.Fields, d.fields)
	}
	if g.Terms.Live {
		next.Releases++
	}
	if len(next.Items) > g.Terms.Scope.MaxItems || len(next.Fields) > g.Terms.Scope.MaxFields {
		return nil, ErrTransferDenied
	}
	sum := sha256.Sum256(raw)
	r := audit.Record{Kind: "model.transfer", Actor: "broker", Destination: g.Terms.Binding.Registration, Outcome: "released", Classification: string(d.class),
		PayloadDigest: hex.EncodeToString(sum[:]), PayloadLength: len(raw), UserRequestedInference: g.Terms.UserRequested}
	if g.Terms.Live {
		r.Destination = g.Terms.Provider
		r.Decision = g.Terms.ModelPolicy
	}
	if correlation := d.sink.correlation; correlation != nil {
		// Debit and unconfirmed outcome are committed before any send. A
		// concurrently opened broker must not invent crash/completion evidence.
		r.Outcome = "unknown"
		r.AdapterOutcomeUnconfirmed = true
		r.AdapterRequestID = correlation.AdapterRequestID
		r.AdapterProfileID = correlation.AdapterProfileID
		r.CredentialGeneration = correlation.CredentialGeneration
		r.AdapterDeadlineMS = correlation.AdapterDeadlineMS
	}
	r.EffectiveDigest = digest("transfer", []any{g.Terms, d.workspace, d.query, d.sources, d.contributors, d.class, required, r.PayloadDigest})
	var trialNext *trialBudget
	if g.Terms.Live {
		if b.trial != nil && !g.Terms.UserRequested {
			if b.trial.Submissions >= g.Terms.MaxTotalReleases {
				return nil, ErrTransferDenied
			}
			t := *b.trial
			t.Submissions++
			trialNext = &t
			r.TrialState = digest("trial-budget", t)
			r.TrialSubmission = t.Submissions
			checks = append(checks, write{trialSlot, t})
		} else if b.trial == nil {
			checks = append(checks, write{trialSlot, nil})
		}
	}
	notify, err := b.saveTransferLocked(next, r, checks)
	if err == nil && trialNext != nil {
		b.trial = trialNext
	}
	return notify, err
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
