package broker

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"math"
	"slices"
	"sort"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/audit"
	"github.com/ctrlaltdek/ctrlaltdek/internal/hooks"
	"github.com/ctrlaltdek/ctrlaltdek/internal/modeloutput"
	"github.com/ctrlaltdek/ctrlaltdek/internal/profile"
	"github.com/ctrlaltdek/ctrlaltdek/internal/schema"
	"github.com/ctrlaltdek/ctrlaltdek/internal/source"
	"github.com/ctrlaltdek/ctrlaltdek/internal/view"
)

const ViewPatchOp = "view.patch"

var ErrViewOutcomeUnknown = errors.New("view mutation outcome unknown; consumed and never retried")

type modelReceipt struct {
	RequestID, GrantID, Workspace, Profile, Result, TermsDigest string
	SelectedSnapshot                                            *view.View
	SelectedSource                                              *SourceInfo
	ExpiresAt                                                   time.Time
}

type ViewPatchProposal struct {
	ID, ModelRequestID, GrantID, Digest, PolicyDigest, TermsDigest string
	SelectedSourceID                                               string `json:"selectedSourceId,omitempty"`
	SelectedSnapshotDigest                                         string
	Patch                                                          view.PatchRequest
	Operator                                                       Binding
	RequiredHooks                                                  []string
	ExpiresAt                                                      time.Time
}

type viewProposal struct {
	ViewPatchProposal
	snapshot hooks.Snapshot
}

type ViewPatchDecision struct {
	ProposalID, Digest string
	Approve            bool
}

type viewClaim struct {
	RequestID, ProposalID, AuthorizationDigest string
	Proposal                                   ViewPatchProposal
	Revision                                   view.Revision
}

// LiveViewOperator is trusted operator wiring only, never a model capability.
// It accepts no saved consent and cannot acquire a proposal after restart.
type LiveViewOperator struct{ b *Broker }

// UsesViews verifies the exact service and backing store bound to this
// trusted operator. Another service over the same store is not equivalent.
func (o LiveViewOperator) UsesViews(service *view.Service) bool {
	if o.b == nil || service == nil || o.b.liveViews != service {
		return false
	}
	_, ok := o.b.LiveViewChanges()
	return ok
}

// Pending returns independent snapshots for trusted operator presentation.
// Listing does not authorize or reserve a proposal; Decide rechecks authority.
func (o LiveViewOperator) Pending() []ViewPatchProposal {
	if o.b == nil {
		return nil
	}
	b := o.b
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.sim || b.fault != nil || b.liveViews == nil || b.liveTransfer == nil {
		return nil
	}
	var result []ViewPatchProposal
	for _, pending := range b.viewProposals {
		if pending == nil || !b.now().Before(pending.ExpiresAt) {
			continue
		}
		if _, consumed := b.viewClaims[pending.ModelRequestID]; consumed {
			continue
		}
		result = append(result, cloneViewProposal(pending.ViewPatchProposal))
	}
	sort.Slice(result, func(i, j int) bool { return result[i].ID < result[j].ID })
	return result
}

func (b *Broker) LiveViewChanges() (LiveViewOperator, bool) {
	if b == nil || b.sim || b.liveViews == nil {
		return LiveViewOperator{}, false
	}
	store, ok := b.persist.(interface {
		view.Store
		Profile() profile.Identity
	})
	if !ok || !b.liveViews.UsesStore(store) {
		return LiveViewOperator{}, false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	cfg := b.liveTransfer
	id := store.Profile()
	if b.fault != nil || cfg == nil || id.Mode != profile.Live || id.Operator != profile.LocalOperator ||
		string(id.Profile) != cfg.ProfileID || string(id.Installation) != cfg.Installation ||
		contains(b.org.DenyOperations, ViewPatchOp) {
		return LiveViewOperator{}, false
	}
	return LiveViewOperator{b}, true
}

func (b *Broker) loadViewClaims() error {
	b.viewClaims = make(map[string]viewClaim)
	raws, err := b.persist.LoadPolicy("view-claim")
	if err != nil {
		return err
	}
	intents := make(map[string]audit.Record)
	for _, r := range b.audit.List(math.MaxInt) {
		if r.Kind == "view.patch.intent" {
			if _, exists := intents[r.AdapterRequestID]; exists {
				return errors.New("duplicate view intent")
			}
			intents[r.AdapterRequestID] = r
		}
	}
	for _, raw := range raws {
		var claim viewClaim
		if schema.UnmarshalStrict(raw, schema.Limits{MaxBytes: 1 << 20, MaxDepth: 32, MaxTokens: 50000}, &claim) != nil ||
			claim.RequestID == "" || claim.Proposal.ModelRequestID != claim.RequestID ||
			claim.ProposalID != claim.Proposal.ID || claim.AuthorizationDigest != claim.Proposal.Digest {
			return errors.New("invalid consumed view claim")
		}
		r, ok := intents[claim.RequestID]
		if !ok || r.ActionID != claim.ProposalID || r.EffectiveDigest != claim.AuthorizationDigest ||
			r.Operation != ViewPatchOp || r.Decision != "once" || r.Outcome != "unknown" || r.Simulated ||
			claim.Proposal.Patch.WorkspaceID != claim.Revision.Workspace ||
			claim.Proposal.Patch.ViewID != claim.Revision.ViewID ||
			claim.Revision.Revision != claim.Proposal.Patch.BaseRevision+1 ||
			claim.Revision.Doc == nil || claim.Revision.Doc.ID != claim.Revision.ViewID ||
			claim.Revision.Doc.Revision != claim.Revision.Revision ||
			!slices.Equal(r.Reasons, []string{"claim:" + digest("view-claim", claim)}) {
			return errors.New("view claim lacks matching durable intent")
		}
		if _, exists := b.viewClaims[claim.RequestID]; exists {
			return errors.New("duplicate consumed view claim")
		}
		b.viewClaims[claim.RequestID] = claim
		b.versions[slot{"view-claim", claim.RequestID}] = sha256.Sum256(raw)
		delete(intents, claim.RequestID)
	}
	if len(intents) != 0 {
		return errors.New("view intent lacks consumed claim")
	}
	// Unresolved claims stay consumed. Never infer completion or replay.
	return nil
}

func (b *Broker) viewAuthorityLocked(p ViewPatchProposal) bool {
	cfg := b.liveTransfer
	g := b.transfers[p.GrantID]
	return !b.sim && b.fault == nil && cfg != nil && g != nil && !g.Revoked &&
		g.Terms.Live && g.Releases > 0 && b.permitsLive(g.Terms.Scope) &&
		!contains(b.org.DenyOperations, ViewPatchOp) && p.Operator == b.operator &&
		p.PolicyDigest == b.transferPolicyDigest() && p.TermsDigest == digest("processor-terms", b.liveTerms()) &&
		p.TermsDigest == digest("processor-terms", g.Terms) &&
		contains(g.Terms.Scope.Workspaces, p.Patch.WorkspaceID) &&
		!b.now().Before(g.Terms.IssuedAt) && b.now().Before(g.Terms.ExpiresAt) && b.now().Before(p.ExpiresAt) &&
		slices.Equal(p.RequiredHooks, b.hooks.RequiredFor(ViewPatchOp, b.org.RequireHooks[ViewPatchOp]))
}

func viewHookRequest(p ViewPatchProposal) hooks.Request {
	raw, _ := json.Marshal(p.Patch)
	return hooks.Request{Operation: ViewPatchOp, Family: string(FamilyWrite),
		Destination:    p.Patch.WorkspaceID + "/" + p.Patch.ViewID,
		TargetRevision: digest("view-authorization", p), Payload: string(raw)}
}

func (b *Broker) viewSourceDescriptors(selected *view.View) ([]source.Descriptor, error) {
	var descriptors []source.Descriptor
	for _, column := range selected.Columns {
		for _, id := range column.SourceIDs {
			desc, ok := b.items.Descriptor(id)
			allowed, _ := b.ReadAllowed(desc)
			if !ok || desc.ID != id || !allowed {
				return nil, ErrTransferDenied
			}
			descriptors = append(descriptors, desc)
		}
	}
	return descriptors, nil
}

func (b *Broker) viewSourceScopeLocked(descriptors []source.Descriptor, grantID, selectedSourceID string) bool {
	g := b.transfers[grantID]
	if g == nil {
		return false
	}
	if selectedSourceID != "" {
		if _, ok := b.selectedPublicSourceLocked(selectedSourceID); !ok {
			return false
		}
	}
	for _, desc := range descriptors {
		c := b.conns[desc.ConnectionID]
		if desc.Simulated || !g.Terms.Scope.SelectedViewOnly && !contains(g.Terms.Scope.Sources, desc.ID) ||
			source.ClassificationRank(desc.Classification) > source.ClassificationRank(g.Terms.Scope.Ceiling) ||
			c == nil || c.Simulated || c.Mode != ModeReadOnly || c.Provider != desc.Provider {
			return false
		}
	}
	return true
}

type scopedViewSources map[string]struct{}

func permittedViewSources(scope TransferScope, selected *view.View, selectedSourceID string) scopedViewSources {
	sources := make(scopedViewSources, len(scope.Sources))
	for _, id := range scope.Sources {
		sources[id] = struct{}{}
	}
	if scope.SelectedViewOnly && selected != nil {
		for _, column := range selected.Columns {
			for _, id := range column.SourceIDs {
				sources[id] = struct{}{}
			}
		}
	}
	if scope.SelectedPublicSourceMetadata && selectedSourceID != "" {
		sources[selectedSourceID] = struct{}{}
	}
	return sources
}

func (s scopedViewSources) Known(id string) bool {
	_, ok := s[id]
	return ok
}

// SelectedMessage reads only the broker-retained, audited response. The
// boolean reports whether it contains a patch; it does not authorize one.
func (o LiveViewOperator) SelectedMessage(ctx context.Context, requestID, workspace, viewID string, base int64) (string, bool, error) {
	if o.b == nil || ctx == nil || ctx.Err() != nil {
		return "", false, ErrTransferDenied
	}
	b := o.b
	b.mu.Lock()
	receipt, ok := b.modelReceipts[requestID]
	_, consumed := b.viewClaims[requestID]
	grant := b.transfers[receipt.GrantID]
	if !ok || consumed || grant == nil || !b.now().Before(receipt.ExpiresAt) ||
		receipt.Workspace != workspace || receipt.SelectedSnapshot == nil ||
		receipt.SelectedSnapshot.ID != viewID || receipt.SelectedSnapshot.Revision != base ||
		hooks.ContainsSecret(receipt.Result) {
		b.mu.Unlock()
		return "", false, ErrTransferDenied
	}
	selectedSourceID := ""
	if receipt.SelectedSource != nil {
		selectedSourceID = receipt.SelectedSource.ID
	}
	sources := permittedViewSources(grant.Terms.Scope, receipt.SelectedSnapshot, selectedSourceID)
	message, patch, err := modeloutput.Decode([]byte(receipt.Result), workspace, receipt.SelectedSnapshot, sources, b.now())
	p := ViewPatchProposal{GrantID: receipt.GrantID, Operator: b.operator, PolicyDigest: b.transferPolicyDigest(),
		TermsDigest: receipt.TermsDigest, ExpiresAt: receipt.ExpiresAt,
		SelectedSnapshotDigest: digest("selected-view", receipt.SelectedSnapshot),
		Patch:                  view.PatchRequest{WorkspaceID: workspace, ViewID: viewID, BaseRevision: base},
		RequiredHooks:          b.hooks.RequiredFor(ViewPatchOp, b.org.RequireHooks[ViewPatchOp])}
	allowed := err == nil && b.viewAuthorityLocked(p)
	b.mu.Unlock()
	if !allowed {
		return "", false, ErrTransferDenied
	}
	current, err := b.liveViews.Get(workspace, viewID)
	if err != nil || digest("selected-view", current) != p.SelectedSnapshotDigest {
		return "", false, ErrTransferDenied
	}
	descriptors, err := b.viewSourceDescriptors(current)
	if err != nil {
		return "", false, ErrTransferDenied
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	retained, ok := b.modelReceipts[requestID]
	_, consumed = b.viewClaims[requestID]
	if ctx.Err() != nil || !ok || consumed || retained != receipt ||
		!b.viewAuthorityLocked(p) || !b.viewSourceScopeLocked(descriptors, p.GrantID, selectedSourceID) {
		return "", false, ErrTransferDenied
	}
	return message, patch != nil, nil
}

// Propose binds a retained, successfully audited response to a trusted selected
// view. Operations are decoded from that response, never supplied by a caller.
func (o LiveViewOperator) Propose(ctx context.Context, requestID, workspace, viewID string, base int64) (ViewPatchProposal, error) {
	if o.b == nil || ctx == nil || ctx.Err() != nil {
		return ViewPatchProposal{}, ErrTransferDenied
	}
	b := o.b
	b.mu.Lock()
	receipt, ok := b.modelReceipts[requestID]
	_, consumed := b.viewClaims[requestID]
	if !ok || consumed || !b.now().Before(receipt.ExpiresAt) || receipt.Workspace != workspace || len(b.viewProposals) >= 32 ||
		receipt.SelectedSnapshot == nil || receipt.SelectedSnapshot.ID != viewID ||
		receipt.SelectedSnapshot.Revision != base {
		b.mu.Unlock()
		return ViewPatchProposal{}, ErrTransferDenied
	}
	for _, p := range b.viewProposals {
		if p.ModelRequestID == requestID {
			b.mu.Unlock()
			return ViewPatchProposal{}, ErrNotPending
		}
	}
	grant := b.transfers[receipt.GrantID]
	if grant == nil || hooks.ContainsSecret(receipt.Result) {
		b.mu.Unlock()
		return ViewPatchProposal{}, ErrTransferDenied
	}
	selectedSourceID := ""
	if receipt.SelectedSource != nil {
		if _, allowed := b.selectedPublicSourceLocked(receipt.SelectedSource.ID); !allowed {
			b.mu.Unlock()
			return ViewPatchProposal{}, ErrTransferDenied
		}
		selectedSourceID = receipt.SelectedSource.ID
	}
	sources := permittedViewSources(grant.Terms.Scope, receipt.SelectedSnapshot, selectedSourceID)
	_, patch, err := modeloutput.Decode([]byte(receipt.Result), workspace, receipt.SelectedSnapshot, sources, b.now())
	if err != nil || patch == nil {
		b.mu.Unlock()
		return ViewPatchProposal{}, ErrTransferDenied
	}
	if selectedSourceID != "" {
		if len(patch.Ops) != 1 || patch.Ops[0].Op != "addColumn" || patch.Ops[0].Column == nil ||
			len(patch.Ops[0].Column.SourceIDs) != 1 || patch.Ops[0].Column.SourceIDs[0] != selectedSourceID {
			b.mu.Unlock()
			return ViewPatchProposal{}, ErrTransferDenied
		}
	} else {
		for _, op := range patch.Ops {
			if op.Op != "setTitle" {
				b.mu.Unlock()
				return ViewPatchProposal{}, ErrTransferDenied
			}
		}
	}
	id, err := newAdapterRequestID(rand.Reader)
	if err != nil {
		b.mu.Unlock()
		return ViewPatchProposal{}, ErrTransferDenied
	}
	p := ViewPatchProposal{ID: id, ModelRequestID: requestID, GrantID: receipt.GrantID,
		Patch:            *patch,
		SelectedSourceID: selectedSourceID,
		Operator:         b.operator, PolicyDigest: b.transferPolicyDigest(), TermsDigest: receipt.TermsDigest,
		SelectedSnapshotDigest: digest("selected-view", receipt.SelectedSnapshot),
		RequiredHooks:          b.hooks.RequiredFor(ViewPatchOp, b.org.RequireHooks[ViewPatchOp]), ExpiresAt: receipt.ExpiresAt}
	allowed := b.viewAuthorityLocked(p)
	b.mu.Unlock()
	if !allowed {
		return ViewPatchProposal{}, ErrTransferDenied
	}
	current, err := b.liveViews.Get(workspace, viewID)
	if err != nil || digest("selected-view", current) != p.SelectedSnapshotDigest {
		return ViewPatchProposal{}, ErrTransferDenied
	}
	if err := b.liveViews.ValidatePatch(&p.Patch); err != nil {
		return ViewPatchProposal{}, err
	}
	descriptors, err := b.viewSourceDescriptors(current)
	if err != nil {
		return ViewPatchProposal{}, err
	}
	p.Digest = digest("view-proposal", p)
	snapshot, err := b.hooks.CheckSnapshot(ctx, p.RequiredHooks, viewHookRequest(p))
	if err != nil {
		return ViewPatchProposal{}, ErrTransferDenied
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if ctx.Err() != nil || !b.viewAuthorityLocked(p) || !b.viewSourceScopeLocked(descriptors, p.GrantID, p.SelectedSourceID) {
		return ViewPatchProposal{}, ErrTransferDenied
	}
	for _, existing := range b.viewProposals {
		if existing.ModelRequestID == requestID {
			return ViewPatchProposal{}, ErrNotPending
		}
	}
	b.viewProposals[p.ID] = &viewProposal{p, snapshot}
	return cloneViewProposal(p), nil
}

func cloneViewProposal(p ViewPatchProposal) ViewPatchProposal {
	raw, _ := json.Marshal(p)
	var copy ViewPatchProposal
	_ = json.Unmarshal(raw, &copy)
	return copy
}

// Decide consumes one fresh operator decision. A policy transaction records
// the exact claim and unknown intent before the runtime write. The databases
// do not commit atomically: any interrupted write/completion returns no view
// and an unknown error, and neither this broker nor restart retries the claim.
func (o LiveViewOperator) Decide(ctx context.Context, decision ViewPatchDecision) (*view.View, error) {
	if o.b == nil || ctx == nil || ctx.Err() != nil {
		return nil, ErrTransferDenied
	}
	b := o.b
	b.mu.Lock()
	proposal := b.viewProposals[decision.ProposalID]
	if proposal == nil || proposal.Digest != decision.Digest {
		b.mu.Unlock()
		return nil, ErrDigestChanged
	}
	p := proposal.ViewPatchProposal
	delete(b.viewProposals, p.ID)
	delete(b.modelReceipts, p.ModelRequestID)
	b.mu.Unlock()
	if !decision.Approve {
		b.mu.Lock()
		notify, err := b.commitLocked(audit.Record{Kind: "view.patch.rejected", Actor: b.operator.Principal,
			Operation: ViewPatchOp, ActionID: p.ID, AdapterRequestID: p.ModelRequestID,
			EffectiveDigest: p.Digest, PayloadDigest: digest("view-patch", p.Patch),
			Decision: "reject", Outcome: "not-applied"}, write{slot{processorSlot, p.GrantID}, nil})
		b.mu.Unlock()
		notifyAudit(notify)
		if err != nil {
			return nil, err
		}
		return nil, ErrChoice
	}
	req := viewHookRequest(p)
	if _, err := b.hooks.CheckSnapshot(ctx, p.RequiredHooks, req); err != nil {
		return nil, ErrTransferDenied
	}
	var notifications []func()
	result, viewNotify, err := b.liveViews.GuardedPatch(&p.Patch, func(base *view.View, revision view.Revision, mutate func() error) error {
		descriptors, err := b.viewSourceDescriptors(base)
		if err != nil {
			return err
		}
		// Source validation and hook callbacks have finished outside authority
		// locks. Lock order: view -> dispatch -> broker -> registry -> audit.
		if err := lockCredentialAuthority(ctx, b.dispatch.TryRLock); err != nil {
			return err
		}
		defer b.dispatch.RUnlock()
		if err := lockCredentialAuthority(ctx, b.mu.TryLock); err != nil {
			return err
		}
		defer b.mu.Unlock()
		if ctx.Err() != nil || !b.viewAuthorityLocked(p) || digest("selected-view", base) != p.SelectedSnapshotDigest ||
			!b.viewSourceScopeLocked(descriptors, p.GrantID, p.SelectedSourceID) {
			return ErrTransferDenied
		}
		if _, consumed := b.viewClaims[p.ModelRequestID]; consumed {
			return ErrNotPending
		}
		return proposal.snapshot.GuardSend(ctx, req, func() error {
			claim := viewClaim{RequestID: p.ModelRequestID, ProposalID: p.ID,
				AuthorizationDigest: p.Digest, Proposal: p, Revision: revision}
			r := audit.Record{Kind: "view.patch.intent", Actor: b.operator.Principal, Operation: ViewPatchOp,
				ActionID: p.ID, AdapterRequestID: p.ModelRequestID, GrantID: p.GrantID,
				Destination: req.Destination, TargetRevision: req.TargetRevision,
				PolicyVersion: b.org.Version, PayloadDigest: digest("view-patch", p.Patch),
				EffectiveDigest: p.Digest, Decision: "once", Outcome: "unknown",
				Reasons: []string{"claim:" + digest("view-claim", claim)}}
			checks := []write{{slot{"view-claim", p.ModelRequestID}, claim}, {slot{processorSlot, p.GrantID}, nil}}
			for _, desc := range descriptors {
				checks = append(checks, write{slot{"connection-mode", desc.ConnectionID}, nil})
			}
			notify, err := b.commitLocked(r, checks...)
			notifications = append(notifications, notify)
			if err != nil {
				return errors.Join(ErrViewOutcomeUnknown, err)
			}
			b.viewClaims[p.ModelRequestID] = claim
			if ctx.Err() != nil || !b.now().Before(p.ExpiresAt) ||
				!b.now().Before(b.transfers[p.GrantID].Terms.ExpiresAt) {
				return ErrViewOutcomeUnknown
			}
			mutationErr := mutate()
			r.Kind, r.Reasons = "view.patch.outcome", nil
			if mutationErr == nil && ctx.Err() == nil {
				r.Outcome = "applied"
			}
			notify, completionErr := b.commitLocked(r, write{slot{"view-claim", p.ModelRequestID}, nil})
			notifications = append(notifications, notify)
			if mutationErr != nil || completionErr != nil || ctx.Err() != nil {
				if mutationErr != nil && b.fault == nil {
					b.fault = mutationErr
				}
				return errors.Join(ErrViewOutcomeUnknown, mutationErr, completionErr, ctx.Err())
			}
			return nil
		})
	})
	for _, notify := range notifications {
		notifyAudit(notify)
	}
	notifyAudit(viewNotify)
	if err != nil {
		return nil, err
	}
	return result, nil
}
