//go:build !linux

package server

import (
	"context"
	"errors"

	"github.com/ctrlaltdek/ctrlaltdek/internal/app"
)

type copilotAutoBinding struct{}

func (copilotAutoBinding) availability(*app.App) copilotAutoAvailability {
	return copilotAutoAvailability{Reason: "Copilot Auto runtime is unavailable on this platform"}
}

func (copilotAutoBinding) run(context.Context, *app.App, copilotAutoRequest) (copilotAutoResult, error) {
	return copilotAutoResult{}, errors.New("trusted Apex launch unavailable")
}
