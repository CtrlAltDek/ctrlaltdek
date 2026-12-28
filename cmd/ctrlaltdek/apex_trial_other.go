//go:build !linux

package main

import (
	"context"
	"errors"
	"io/fs"

	"github.com/ctrlaltdek/ctrlaltdek/internal/app"
	"github.com/ctrlaltdek/ctrlaltdek/internal/audit"
	"github.com/ctrlaltdek/ctrlaltdek/internal/profile"
	"github.com/ctrlaltdek/ctrlaltdek/internal/server"
	"github.com/ctrlaltdek/ctrlaltdek/internal/store"
)

type apexTrialStartup struct{}

func (*apexTrialStartup) production() bool { return false }

func newApexTrialStartup(path string) (*apexTrialStartup, error) {
	if path != "" {
		return nil, errors.New("the Apex trial requires Linux")
	}
	return nil, nil
}

func (*apexTrialStartup) bind(context.Context, profile.Identity, *store.Store, *audit.Log) (*app.ApexTrialConfig, error) {
	return nil, errors.New("the Apex trial requires Linux")
}

func (*apexTrialStartup) server(a *app.App, static fs.FS, opts server.Options) (*server.Server, error) {
	return server.New(a, static, opts), nil
}
