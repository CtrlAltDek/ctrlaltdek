package broker_test

import (
	"errors"
	"testing"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/broker"
	"github.com/ctrlaltdek/ctrlaltdek/internal/view"
)

func TestLiveViewOtherBrokerCurrentRevocationAndSourcePolicy(t *testing.T) {
	for _, sourcePolicy := range []bool{false, true} {
		cfg, storage, _, operator, proposal := liveViewEnvironment(t, true)
		other, err := broker.New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if sourcePolicy {
			_, err = other.SetConnectionMode("github-read", broker.ModeDisabled)
		} else {
			err = other.RevokeProcessor(proposal.GrantID)
		}
		if err != nil {
			t.Fatal(err)
		}
		result, err := operator.Decide(t.Context(), broker.ViewPatchDecision{ProposalID: proposal.ID, Digest: proposal.Digest, Approve: true})
		if !errors.Is(err, broker.ErrViewOutcomeUnknown) || result != nil {
			t.Fatalf("stale broker bypassed persisted revocation/current mode: %v", err)
		}
		current, _ := cfg.LiveViews.Get("live-workspace", "selected")
		claims, _ := storage.LoadPolicy("view-claim")
		if current.Revision != 1 || len(claims) != 0 {
			t.Fatal("stale authority dispatched")
		}
	}
}

func TestLiveViewMutationSerializesOtherBrokerRevocation(t *testing.T) {
	cfg, storage, _, operator, proposal := liveViewEnvironment(t, true)
	other, err := broker.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	entered, finish := make(chan struct{}), make(chan struct{})
	storage.revision = func(view.Revision) error { close(entered); <-finish; return nil }
	result := make(chan error, 1)
	go func() {
		_, err := operator.Decide(t.Context(), broker.ViewPatchDecision{ProposalID: proposal.ID, Digest: proposal.Digest, Approve: true})
		result <- err
	}()
	<-entered
	revoked := make(chan error, 1)
	started := make(chan struct{})
	go func() { close(started); revoked <- other.RevokeProcessor(proposal.GrantID) }()
	<-started
	select {
	case err := <-revoked:
		close(finish)
		<-result
		t.Fatalf("revocation escaped serialized runtime mutation: %v", err)
	case <-time.After(20 * time.Millisecond):
	}
	close(finish)
	if err := <-result; err != nil {
		t.Fatal(err)
	}
	if err := <-revoked; err != nil {
		t.Fatal(err)
	}
}
