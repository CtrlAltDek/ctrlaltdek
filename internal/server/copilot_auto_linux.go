//go:build linux

package server

import (
	"context"
	"io/fs"

	"github.com/ctrlaltdek/ctrlaltdek/internal/app"
)

type copilotAutoBinding struct {
	launch *app.TrustedApexLaunch
}

// NewWithTrustedApexLaunch binds process-local components only. It does not
// enable the disabled runtime or authorize a transfer.
func NewWithTrustedApexLaunch(a *app.App, static fs.FS, opts Options, launch app.TrustedApexLaunch) *Server {
	s := New(a, static, opts)
	s.apex.launch = &launch
	return s
}

func (b copilotAutoBinding) availability(a *app.App) copilotAutoAvailability {
	var launch app.TrustedApexLaunch
	if b.launch != nil {
		launch = *b.launch
	}
	available, reason := a.ApexSelectedAvailability(launch)
	return copilotAutoAvailability{Available: available, Reason: reason}
}

func (b copilotAutoBinding) run(ctx context.Context, a *app.App, req copilotAutoRequest) (copilotAutoResult, error) {
	if b.launch == nil {
		return copilotAutoResult{}, app.ErrApexLaunchUnavailable
	}
	result, err := a.RunApexSelected(ctx, *b.launch, req.Prompt, req.Workspace, req.ViewID, req.Revision)
	if err != nil {
		return copilotAutoResult{}, err
	}
	return copilotAutoResult{Message: result.Message, Proposal: result.Proposal}, nil
}
