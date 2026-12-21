//go:build !linux

package main

import (
	"errors"

	"github.com/ctrlaltdek/ctrlaltdek/internal/app"
	"github.com/ctrlaltdek/ctrlaltdek/internal/server"
)

func setupCopilotCredentials(_ *app.App, enabled, _ bool) (server.CopilotCredentials, error) {
	if enabled {
		return nil, errors.New("Copilot credential setup is available only on Linux")
	}
	return nil, nil
}
