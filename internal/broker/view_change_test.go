package broker_test

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/adapterprotocol"
	"github.com/ctrlaltdek/ctrlaltdek/internal/audit"
	"github.com/ctrlaltdek/ctrlaltdek/internal/broker"
	"github.com/ctrlaltdek/ctrlaltdek/internal/events"
	"github.com/ctrlaltdek/ctrlaltdek/internal/hooks"
	"github.com/ctrlaltdek/ctrlaltdek/internal/profile"
	"github.com/ctrlaltdek/ctrlaltdek/internal/store"
	"github.com/ctrlaltdek/ctrlaltdek/internal/vault"
	"github.com/ctrlaltdek/ctrlaltdek/internal/view"
)

type viewFaultStore struct {
	*store.Store
	policy      func(audit.Record) error
	afterPolicy func(audit.Record) error
	revision    func(view.Revision) error
}

type liveViewSources struct{}

func (liveViewSources) Known(id string) bool { return id == "live-issues" }

func (s *viewFaultStore) CommitPolicy(r audit.Record, changes []audit.Change) error {
	if s.policy != nil {
		if err := s.policy(r); err != nil {
			return err
		}
	}
	if err := s.Store.CommitPolicy(r, changes); err != nil {
		return err
	}
	if s.afterPolicy != nil {
		return s.afterPolicy(r)
	}
	return nil
}

func (s *viewFaultStore) AppendViewRevision(r view.Revision) error {
	if s.revision != nil {
		if err := s.revision(r); err != nil {
			return err
		}
	}
	return s.Store.AppendViewRevision(r)
}

func liveViewEnvironment(t *testing.T, bound bool, configure ...func(broker.Config, *broker.Broker)) (broker.Config, *viewFaultStore, *broker.Broker, broker.LiveViewOperator, broker.ViewPatchProposal) {
	return liveViewEnvironmentOutput(t, bound, `{"message":"A proposal","patch":{"summary":"Rename selected","ops":[{"op":"setTitle","title":"Approved title"}]}}`, false, configure...)
}

func liveViewEnvironmentOutput(t *testing.T, bound bool, output string, expectDenied bool, configure ...func(broker.Config, *broker.Broker)) (broker.Config, *viewFaultStore, *broker.Broker, broker.LiveViewOperator, broker.ViewPatchProposal) {
	t.Helper()
	cfg := adapterConfig()
	cfg.Hub = events.NewHub(64, 16)
	cfg.LiveTransfer.Scope.Fields = append(cfg.LiveTransfer.Scope.Fields,
		"selectedView", "selectedView.schemaVersion", "selectedView.id", "selectedView.title", "selectedView.revision",
		"selectedView.lifetime", "selectedView.expiresAt", "selectedView.columns", "selectedView.columns.id",
		"selectedView.columns.title", "selectedView.columns.renderer", "selectedView.columns.sourceIds",
		"selectedView.columns.query", "selectedView.columns.width")
	s, err := store.Open(t.Context(), store.Config{Mode: store.Memory, Vault: vault.NewFixture(),
		Profile: profile.Identity{Installation: profile.InstallationID(cfg.LiveTransfer.Installation),
			Profile: profile.ProfileID(cfg.LiveTransfer.ProfileID), Mode: profile.Live, Operator: profile.LocalOperator}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	storage := &viewFaultStore{Store: s}
	views, err := view.NewService(storage, liveViewSources{}, []string{"live-workspace"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = views.Create("live-workspace", "operator", &view.Input{ID: "selected", Title: "Original", Lifetime: "persistent",
		Columns: []view.Column{{ID: "news", Title: "News", Renderer: "feed", Width: "normal", SourceIDs: []string{"live-issues"}}}})
	if err != nil {
		t.Fatal(err)
	}
	cfg.Persist, cfg.LiveViews = storage, views
	cfg.Audit = liveAudit(t, cfg)
	b, err := broker.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, fn := range configure {
		if fn != nil {
			fn(cfg, b)
		}
	}
	a, ok := b.CopilotAutoTransfer()
	if !ok {
		t.Fatal("missing synthetic model transfer")
	}
	client, peer := net.Pipe()
	done := make(chan error, 1)
	var payload string
	go func() {
		done <- adapterprotocol.ServeOne(t.Context(), peer, func(_ context.Context, req adapterprotocol.Request) (adapterprotocol.Response, error) {
			payload = req.PayloadJSON
			var projection broker.CopilotAutoRequest
			if json.Unmarshal([]byte(payload), &projection) != nil || (projection.SelectedView != nil) != bound {
				t.Error("selected snapshot absent or attached to a nonselected request")
			}
			if bound && (projection.SelectedView.ID != "selected" || projection.SelectedView.Revision != 1 ||
				projection.SelectedView.Title != "Original" || !strings.Contains(projection.ResponseFormat, `"op":"setTitle"`)) {
				t.Error("selected metadata/closed operation example missing from exact request")
			}
			response := correlated(req)
			response.ResultJSON = output
			return response, nil
		})
	}()
	var response adapterprotocol.Response
	if bound {
		response, err = a.ExchangeSelected(t.Context(), "Suggest a selected-view change.", "live-workspace", "selected", 1, client)
	} else {
		response, err = a.Exchange(t.Context(), "Suggest a selected-view change.", client)
	}
	if err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	covered := false
	for _, r := range liveAudit(t, cfg).List(100) {
		if r.Kind == "model.transfer" && r.AdapterRequestID == response.RequestID {
			sum := sha256.Sum256([]byte(payload))
			covered = r.PayloadDigest == fmt.Sprintf("%x", sum)
		}
	}
	if !covered {
		t.Fatal("selected request bytes not covered by durable transfer audit")
	}
	operator, ok := b.LiveViewChanges()
	if !ok {
		t.Fatal("missing explicitly configured operator path")
	}
	proposal, err := operator.Propose(t.Context(), response.RequestID, "live-workspace", "selected", 1)
	if !bound || expectDenied {
		if !errors.Is(err, broker.ErrTransferDenied) {
			t.Fatalf("unbound or invalid model output authorized a selected view: %v", err)
		}
		return cfg, storage, b, operator, proposal
	}
	if err != nil {
		t.Fatal(err)
	}
	current, _ := views.Get("live-workspace", "selected")
	if current.Title != "Original" || current.Revision != 1 {
		t.Fatal("model/proposal automatically modified the view")
	}
	return cfg, storage, b, operator, proposal
}

func TestLiveViewProposeRejectsUnsupportedAndUntrustedOutput(t *testing.T) {
	for _, output := range []string{
		`{"message":"x","patch":{"ops":[{"op":"setLifetime","lifetime":"persistent"}]}}`,
		`{"message":"x","patch":{"ops":[{"op":"setTitle","title":"ok"}]},"tools":[]}`,
		`{"message":"x"}`,
		`{"message":"x","patch":{"ops":[{"op":"setTitle","title":""}]}}`,
	} {
		t.Run(output, func(t *testing.T) {
			_, _, _, operator, _ := liveViewEnvironmentOutput(t, true, output, true)
			if len(operator.Pending()) != 0 {
				t.Fatal("invalid output created a pending proposal")
			}
		})
	}
}

func TestLiveViewOperatorPendingAndExactService(t *testing.T) {
	cfg, storage, _, operator, proposal := liveViewEnvironment(t, true)
	if !operator.UsesViews(cfg.LiveViews) || operator.UsesViews(nil) || (broker.LiveViewOperator{}).UsesViews(cfg.LiveViews) {
		t.Fatal("operator did not verify its bound view service")
	}
	other, err := view.NewService(storage, liveViewSources{}, []string{"live-workspace"})
	if err != nil {
		t.Fatal(err)
	}
	if operator.UsesViews(other) {
		t.Fatal("different service over the same store was accepted")
	}
	otherStore, err := store.Open(t.Context(), store.Config{Mode: store.Memory, Vault: vault.NewFixture(),
		Profile: profile.Identity{Installation: profile.InstallationID(cfg.LiveTransfer.Installation),
			Profile: profile.ProfileID(cfg.LiveTransfer.ProfileID), Mode: profile.Live, Operator: profile.LocalOperator}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = otherStore.Close() })
	differentStore := &viewFaultStore{Store: otherStore}
	other, err = view.NewService(differentStore, liveViewSources{}, []string{"live-workspace"})
	if err != nil {
		t.Fatal(err)
	}
	if operator.UsesViews(other) {
		t.Fatal("service over a different store was accepted")
	}
	pending := operator.Pending()
	if len(pending) != 1 || pending[0].ID != proposal.ID || len(pending[0].Patch.Ops) != 1 ||
		pending[0].Patch.Ops[0].Title == nil {
		t.Fatal("expected broker-owned pending proposal")
	}
	*pending[0].Patch.Ops[0].Title = "untrusted mutation"
	pending[0].Patch.Ops[0].Op = "removeColumn"
	pending[0].ID = "untrusted"
	again := operator.Pending()
	if len(again) != 1 || again[0].ID != proposal.ID ||
		again[0].Patch.Ops[0].Op != "setTitle" || *again[0].Patch.Ops[0].Title != "Approved title" {
		t.Fatal("mutating a pending snapshot changed broker authority")
	}
	result, err := operator.Decide(t.Context(), broker.ViewPatchDecision{ProposalID: proposal.ID, Digest: proposal.Digest, Approve: true})
	if err != nil || result.Title != "Approved title" {
		t.Fatalf("snapshot mutation affected broker decision: %v", err)
	}
	if len(operator.Pending()) != 0 || len((broker.LiveViewOperator{}).Pending()) != 0 {
		t.Fatal("consumed or unbound proposal was listed")
	}
}

func TestLiveViewOperatorPendingExcludesExpired(t *testing.T) {
	_, _, b, operator, proposal := liveViewEnvironment(t, true)
	b.SetClock(func() time.Time { return proposal.ExpiresAt })
	if len(operator.Pending()) != 0 {
		t.Fatal("expired proposal was listed")
	}
}

func TestLiveViewOneShotIntentFailuresAndReinitialization(t *testing.T) {
	for _, failure := range []string{"none", "intent", "intent-ambiguous", "interrupted-intent", "runtime", "runtime-ambiguous", "completion"} {
		t.Run(failure, func(t *testing.T) {
			cfg, storage, _, operator, proposal := liveViewEnvironment(t, true)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			storage.afterPolicy = func(r audit.Record) error {
				if failure == "intent-ambiguous" && r.Kind == "view.patch.intent" {
					return audit.ErrUncertain
				}
				return nil
			}
			storage.policy = func(r audit.Record) error {
				if failure == "intent" && r.Kind == "view.patch.intent" ||
					failure == "completion" && r.Kind == "view.patch.outcome" {
					return errUnavailable
				}
				if failure == "interrupted-intent" && r.Kind == "view.patch.intent" {
					cancel()
				}
				return nil
			}
			storage.revision = func(r view.Revision) error {
				if failure == "runtime" {
					return errUnavailable
				}
				if failure == "runtime-ambiguous" {
					if err := storage.Store.AppendViewRevision(r); err != nil {
						return err
					}
					return errUnavailable
				}
				return nil
			}
			decision := broker.ViewPatchDecision{ProposalID: proposal.ID, Digest: proposal.Digest, Approve: true}
			result, err := operator.Decide(ctx, decision)
			if failure == "none" {
				if err != nil || result == nil || result.Revision != 2 || result.Title != "Approved title" {
					t.Fatalf("authorized mutation failed: %v", err)
				}
			} else if !errors.Is(err, broker.ErrViewOutcomeUnknown) || result != nil {
				t.Fatalf("uncertain mutation returned success-shaped result: %v, %+v", err, result)
			}
			if _, err := operator.Decide(t.Context(), decision); err == nil {
				t.Fatal("one-time decision was retried")
			}
			storage.policy, storage.revision = nil, nil
			storage.afterPolicy = nil
			// Actual SQLite reinitialization, not disk/process crash evidence.
			views, err := view.NewService(storage, liveViewSources{}, []string{"live-workspace"})
			if err != nil {
				t.Fatal(err)
			}
			cfg.LiveViews = views
			reloaded := newLiveBroker(t, cfg)
			authority, ok := reloaded.LiveViewChanges()
			if !ok {
				t.Fatal("reinitialized configuration unavailable")
			}
			if _, err := authority.Propose(t.Context(), proposal.ModelRequestID, "live-workspace", "selected", 1); err == nil {
				t.Fatal("restart inferred/replayed the old model request")
			}
			if _, err := authority.Decide(t.Context(), decision); err == nil {
				t.Fatal("restart revived a consumed decision")
			}
			current, _ := views.Get("live-workspace", "selected")
			changed := failure == "none" || failure == "completion" || failure == "runtime-ambiguous"
			if (current.Revision == 2) != changed {
				t.Fatalf("unexpected durable revision: %+v", current)
			}
			claims, err := storage.LoadPolicy("view-claim")
			if err != nil || len(claims) != map[bool]int{false: 1, true: 0}[failure == "intent"] {
				t.Fatalf("one-shot claim persistence: %v, %d", err, len(claims))
			}
			if len(claims) != 0 {
				var claim struct {
					Proposal broker.ViewPatchProposal
					Revision view.Revision
				}
				if err := json.Unmarshal(claims[0], &claim); err != nil || claim.Proposal.Digest != proposal.Digest ||
					claim.Proposal.Patch.BaseRevision != 1 || claim.Revision.Revision != 2 || claim.Revision.Doc.Title != "Approved title" {
					t.Fatal("write-ahead claim lost exact authorization/patch/result revision")
				}
			}
			for _, r := range liveAudit(t, cfg).List(100) {
				if r.Kind == "view.patch.outcome" && failure != "none" && r.Outcome != "unknown" {
					t.Fatal("reinitialization invented successful completion")
				}
			}
		})
	}
}

func TestLiveViewConsentConflictRevocationAndHookReplacement(t *testing.T) {
	for _, denial := range []string{"reject", "revocation", "source-revocation", "reentrant-revocation", "conflict", "hook-replacement", "policy-deny", "profile-mismatch"} {
		t.Run(denial, func(t *testing.T) {
			calls := 0
			var configure func(broker.Config, *broker.Broker)
			if denial == "reentrant-revocation" {
				configure = func(cfg broker.Config, b *broker.Broker) {
					cfg.Hooks.Add(hooks.Hook{ID: "view-revoke", Approved: true, Required: true, Operations: []string{broker.ViewPatchOp}},
						func(context.Context, hooks.Request) (string, string) {
							calls++
							if calls == 2 {
								if err := b.RevokeProcessor(cfg.LiveTransfer.Scope.ID); err != nil {
									t.Error(err)
								}
							}
							return hooks.Pass, ""
						})
				}
			}
			cfg, storage, b, operator, proposal := liveViewEnvironment(t, true, configure)
			if denial == "revocation" {
				if err := b.RevokeProcessor(proposal.GrantID); err != nil {
					t.Fatal(err)
				}
			}
			if denial == "source-revocation" {
				if _, err := b.SetConnectionMode("github-read", broker.ModeDisabled); err != nil {
					t.Fatal(err)
				}
			}
			if denial == "conflict" {
				title := "Concurrent operator"
				if _, err := cfg.LiveViews.Patch("operator", &view.PatchRequest{WorkspaceID: "live-workspace", ViewID: "selected",
					BaseRevision: 1, Ops: []view.Op{{Op: "setTitle", Title: &title}}}); err != nil {
					t.Fatal(err)
				}
			}
			if denial == "hook-replacement" {
				cfg.Hooks.Add(hooks.Hook{ID: "new-view-hook", Approved: true},
					func(context.Context, hooks.Request) (string, string) { return hooks.Pass, "" })
			}
			if denial == "policy-deny" || denial == "profile-mismatch" {
				if denial == "policy-deny" {
					cfg.Org.DenyOperations = append(cfg.Org.DenyOperations, broker.ViewPatchOp)
				} else {
					cfg.LiveViews, _ = view.NewService(&view.MemoryStore{}, liveViewSources{}, []string{"live-workspace"})
				}
				if _, ok := newLiveBroker(t, cfg).LiveViewChanges(); ok {
					t.Fatal("denied/mismatched live writer exposed authority")
				}
				return
			}
			if result, err := operator.Decide(t.Context(), broker.ViewPatchDecision{ProposalID: proposal.ID, Digest: proposal.Digest,
				Approve: denial != "reject"}); err == nil || result != nil {
				t.Fatal("denied decision applied a patch")
			}
			claims, _ := storage.LoadPolicy("view-claim")
			if len(claims) != 0 {
				t.Fatal("denied decision dispatched")
			}
			if denial == "reentrant-revocation" && calls != 2 {
				t.Fatal("current hook was not rechecked outside authority locks")
			}
		})
	}
}

func TestLiveViewConcurrentDecisionsHaveOneWinnerAndImmutablePatch(t *testing.T) {
	cfg, storage, _, operator, proposal := liveViewEnvironment(t, true)
	*proposal.Patch.Ops[0].Title = "Caller changed displayed copy"
	decision := broker.ViewPatchDecision{ProposalID: proposal.ID, Digest: proposal.Digest, Approve: true}
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for range 2 {
		wg.Go(func() { _, err := operator.Decide(t.Context(), decision); results <- err })
	}
	wg.Wait()
	close(results)
	winners := 0
	for err := range results {
		if err == nil {
			winners++
		}
	}
	current, _ := cfg.LiveViews.Get("live-workspace", "selected")
	claims, _ := storage.LoadPolicy("view-claim")
	if winners != 1 || len(claims) != 1 || current.Revision != 2 || current.Title != "Approved title" {
		t.Fatal("concurrent/rebound decisions violated exact one-shot mutation")
	}
}
