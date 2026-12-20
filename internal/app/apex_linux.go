//go:build linux

package app

import (
	"context"
	"errors"
	"reflect"

	"github.com/ctrlaltdek/ctrlaltdek/internal/adapterprotocol"
	"github.com/ctrlaltdek/ctrlaltdek/internal/apexruntime"
	"github.com/ctrlaltdek/ctrlaltdek/internal/broker"
	"github.com/ctrlaltdek/ctrlaltdek/internal/copilotauth"
	"github.com/ctrlaltdek/ctrlaltdek/internal/providerproxy"
)

var ErrApexLaunchUnavailable = errors.New("trusted Apex launch is unavailable")

type ApexSelectedResult struct {
	Message  string
	Proposal *broker.ViewPatchProposal
}

// TrustedApexLaunch contains process-local trusted components, never request
// or view data. It is not a configuration-file or network input.
type TrustedApexLaunch struct {
	lifecycle   apexruntime.Lifecycle
	credentials *copilotauth.Manager
	proxy       *providerproxy.Broker
}

func NewTrustedApexLaunch(lifecycle apexruntime.Lifecycle, credentials *copilotauth.Manager, proxy *providerproxy.Broker) (TrustedApexLaunch, error) {
	if lifecycle == nil || credentials == nil || proxy == nil {
		return TrustedApexLaunch{}, ErrApexLaunchUnavailable
	}
	value := reflect.ValueOf(lifecycle)
	switch value.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		if value.IsNil() {
			return TrustedApexLaunch{}, ErrApexLaunchUnavailable
		}
	}
	return TrustedApexLaunch{lifecycle: lifecycle, credentials: credentials, proxy: proxy}, nil
}

// ApexSelectedAvailability is advisory; RunApexSelected rechecks the launch,
// application binding and broker authorization when a request is submitted.
func (a *App) ApexSelectedAvailability(launch TrustedApexLaunch) (bool, string) {
	return a.apexSelectedAvailability(launch, apexruntime.Enabled())
}

func (a *App) apexSelectedAvailability(launch TrustedApexLaunch, runtimeEnabled bool) (bool, string) {
	if !runtimeEnabled {
		return false, "Copilot Auto runtime is disabled"
	}
	if _, ok := a.liveViewOperator(); !ok {
		return false, "live view binding is unavailable"
	}
	if _, err := NewTrustedApexLaunch(launch.lifecycle, launch.credentials, launch.proxy); err != nil {
		return false, "trusted Apex launch is unavailable"
	}
	if _, ok := a.Broker.CopilotAutoTransfer(); !ok {
		return false, "Copilot Auto transfer is unavailable"
	}
	return true, ""
}

// RunApexSelected is trusted in-process wiring only. It never accepts a model
// response or patch from the caller, and it cannot enable the disabled runtime.
func (a *App) RunApexSelected(ctx context.Context, launch TrustedApexLaunch, prompt, workspace, viewID string, revision int64) (ApexSelectedResult, error) {
	if ctx == nil || ctx.Err() != nil || launch.lifecycle == nil || launch.credentials == nil || launch.proxy == nil {
		return ApexSelectedResult{}, ErrApexLaunchUnavailable
	}
	if _, ok := a.liveViewOperator(); !ok {
		return ApexSelectedResult{}, ErrLiveViewUnavailable
	}
	boundBroker, boundViews, boundStore, boundProfile := a.Broker, a.Views, a.Store, a.Profile
	adapter, ok := boundBroker.CopilotAutoTransfer()
	if !ok {
		return ApexSelectedResult{}, broker.ErrTransferDenied
	}
	response, err := apexruntime.New(launch.lifecycle, adapter, launch.credentials, launch.proxy).
		RunSelected(ctx, prompt, workspace, viewID, revision)
	if err != nil {
		return ApexSelectedResult{}, err
	}
	if a.Broker != boundBroker || a.Views != boundViews || a.Store != boundStore || a.Profile != boundProfile {
		return ApexSelectedResult{}, ErrLiveViewUnavailable
	}
	return a.completeApexResponse(ctx, response, workspace, viewID, revision)
}

// The broker validates the retained response and exact selected snapshot; the
// response's patch bytes are never accepted as proposal input here.
func (a *App) completeApexResponse(ctx context.Context, response adapterprotocol.Response, workspace, viewID string, revision int64) (ApexSelectedResult, error) {
	if ctx == nil || ctx.Err() != nil || response.Outcome != adapterprotocol.OutcomeCompleted || response.RequestID == "" {
		return ApexSelectedResult{}, broker.ErrTransferDenied
	}
	operator, ok := a.liveViewOperator()
	if !ok {
		return ApexSelectedResult{}, ErrLiveViewUnavailable
	}
	message, hasPatch, err := operator.SelectedMessage(ctx, response.RequestID, workspace, viewID, revision)
	if err != nil {
		return ApexSelectedResult{}, err
	}
	result := ApexSelectedResult{Message: message}
	if hasPatch {
		proposal, err := operator.Propose(ctx, response.RequestID, workspace, viewID, revision)
		if err != nil {
			return ApexSelectedResult{}, err
		}
		result.Proposal = &proposal
	}
	return result, nil
}
