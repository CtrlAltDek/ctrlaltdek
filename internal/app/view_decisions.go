package app

import (
	"context"
	"errors"

	"github.com/ctrlaltdek/ctrlaltdek/internal/broker"
	"github.com/ctrlaltdek/ctrlaltdek/internal/profile"
	"github.com/ctrlaltdek/ctrlaltdek/internal/view"
)

var ErrLiveViewUnavailable = errors.New("live view decisions are unavailable for the current application binding")

type LiveViewDecisionState struct {
	Available bool                       `json:"available"`
	Reason    string                     `json:"reason,omitempty"`
	Proposals []broker.ViewPatchProposal `json:"proposals"`
}

func (a *App) liveViewOperator() (broker.LiveViewOperator, bool) {
	if a == nil || a.Profile.Mode != profile.Live || a.Broker == nil || a.Views == nil ||
		a.Store == nil || a.Store.Profile() != a.Profile || !a.Views.UsesStore(a.Store) {
		return broker.LiveViewOperator{}, false
	}
	operator, ok := a.Broker.LiveViewChanges()
	return operator, ok && operator.UsesViews(a.Views)
}

// LiveViewDecisions exposes only broker-owned proposals, never a browser queue.
func (a *App) LiveViewDecisions() LiveViewDecisionState {
	state := LiveViewDecisionState{Proposals: []broker.ViewPatchProposal{}}
	operator, ok := a.liveViewOperator()
	if !ok {
		state.Reason = ErrLiveViewUnavailable.Error()
		return state
	}
	state.Available = true
	if pending := operator.Pending(); len(pending) > 0 {
		state.Proposals = pending
	}
	return state
}

// DecideLiveView accepts no patch bytes and does not enable a live runner.
func (a *App) DecideLiveView(ctx context.Context, decision broker.ViewPatchDecision) (*view.View, error) {
	operator, ok := a.liveViewOperator()
	if !ok {
		return nil, ErrLiveViewUnavailable
	}
	return operator.Decide(ctx, decision)
}
