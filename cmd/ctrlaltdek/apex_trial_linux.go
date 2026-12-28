//go:build linux

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/apexruntime"
	"github.com/ctrlaltdek/ctrlaltdek/internal/app"
	"github.com/ctrlaltdek/ctrlaltdek/internal/audit"
	"github.com/ctrlaltdek/ctrlaltdek/internal/broker"
	"github.com/ctrlaltdek/ctrlaltdek/internal/copilotauth"
	"github.com/ctrlaltdek/ctrlaltdek/internal/profile"
	"github.com/ctrlaltdek/ctrlaltdek/internal/providerproxy"
	"github.com/ctrlaltdek/ctrlaltdek/internal/schema"
	"github.com/ctrlaltdek/ctrlaltdek/internal/server"
	"github.com/ctrlaltdek/ctrlaltdek/internal/source"
	"github.com/ctrlaltdek/ctrlaltdek/internal/store"
	"github.com/ctrlaltdek/ctrlaltdek/research/copilot-adapter/launcher"
)

type apexTrialFile struct {
	Version                             int       `json:"version"`
	Production                          bool      `json:"production,omitempty"`
	Root                                string    `json:"root"`
	Manifest                            string    `json:"manifest"`
	ManifestSHA256                      string    `json:"manifestSha256"`
	SocketDir                           string    `json:"socketDir"`
	ManagerSocket                       string    `json:"managerSocket"`
	Destinations                        []string  `json:"destinations"`
	ConsentID                           string    `json:"consentId"`
	ApprovedAt                          time.Time `json:"approvedAt"`
	TTLSeconds                          int       `json:"ttlSeconds"`
	AcceptOpaqueNativeTraffic           bool      `json:"acceptOpaqueNativeTraffic"`
	AllowUnknownDownstream              bool      `json:"allowUnknownDownstream"`
	AllowCredentialHandoff              bool      `json:"allowCredentialHandoff"`
	SelectedViewOnly                    bool      `json:"selectedViewOnly,omitempty"`
	IncludeSelectedViewData             bool      `json:"includeSelectedViewData,omitempty"`
	IncludeSyntheticViewData            bool      `json:"includeSyntheticViewData,omitempty"`
	IncludeSelectedViewQuery            bool      `json:"includeSelectedViewQuery,omitempty"`
	IncludeSelectedPublicSourceMetadata bool      `json:"includeSelectedPublicSourceMetadata,omitempty"`
	MaxTotalSubmissions                 int       `json:"maxTotalSubmissions,omitempty"`
	MaxConsentSubmissions               int       `json:"maxConsentSubmissions,omitempty"`
}

type apexTrialStartup struct {
	config    apexTrialFile
	path      string
	digest    [32]byte
	lifecycle *launcher.ApexManagedLifecycle
	proxy     *providerproxy.Broker
	launch    app.TrustedApexLaunch
	bound     bool
}

func (s *apexTrialStartup) production() bool { return s != nil && s.config.Production }

func decodeApexTrialFile(raw []byte, now time.Time) (apexTrialFile, error) {
	var config apexTrialFile
	if err := schema.UnmarshalStrict(raw, schema.Limits{MaxBytes: 64 << 10, MaxDepth: 6, MaxTokens: 512}, &config); err != nil {
		return config, err
	}
	if config.Production {
		if config.Version != 1 || config.ConsentID != "" || !config.ApprovedAt.IsZero() ||
			config.TTLSeconds != 0 || config.MaxTotalSubmissions != 0 || config.MaxConsentSubmissions != 0 ||
			!config.SelectedViewOnly || !config.AcceptOpaqueNativeTraffic ||
			!config.AllowUnknownDownstream || !config.AllowCredentialHandoff ||
			config.IncludeSyntheticViewData && !config.IncludeSelectedViewData {
			return config, errors.New("invalid production inference configuration; trial approval and budgets must be omitted")
		}
		return config, nil
	}
	if config.Version != 1 || schema.Ident("consentId", config.ConsentID) != nil ||
		config.ApprovedAt.IsZero() || config.ApprovedAt.After(now) ||
		config.TTLSeconds < 1 || config.TTLSeconds > 86400 ||
		config.MaxTotalSubmissions < 0 || config.MaxTotalSubmissions > 10000 ||
		config.MaxConsentSubmissions < 0 || config.MaxConsentSubmissions > 10000 ||
		config.IncludeSelectedViewData && !config.SelectedViewOnly ||
		config.IncludeSyntheticViewData && (!config.SelectedViewOnly || !config.IncludeSelectedViewData) ||
		config.IncludeSelectedViewQuery && !config.SelectedViewOnly ||
		config.IncludeSelectedPublicSourceMetadata && !config.SelectedViewOnly ||
		!now.Before(config.ApprovedAt.Add(time.Duration(config.TTLSeconds)*time.Second)) ||
		!config.AcceptOpaqueNativeTraffic || !config.AllowUnknownDownstream || !config.AllowCredentialHandoff {
		return config, errors.New("invalid or expired Apex trial approval")
	}
	return config, nil
}

func newApexTrialStartup(path string) (*apexTrialStartup, error) {
	if path == "" {
		return nil, nil
	}
	raw, err := launcher.ReadApexTrustedFile(path, 64<<10)
	if err != nil {
		return nil, fmt.Errorf("read Apex trial configuration: %w", err)
	}
	config, err := decodeApexTrialFile(raw, time.Now())
	if err != nil {
		return nil, err
	}
	manifest, err := launcher.ReadApexManifest(config.Manifest, config.ManifestSHA256)
	if err != nil {
		return nil, fmt.Errorf("read Apex trial manifest: %w", err)
	}
	lifecycle, err := launcher.NewApexManagedLifecycle(launcher.ApexSystemdConfig{
		Root: config.Root, Manifest: manifest, SocketDir: config.SocketDir,
		SystemdRun: "/usr/bin/systemd-run", Systemctl: "/usr/bin/systemctl",
		Limits:  launcher.Limits{MemoryBytes: 2 << 30, CPUQuotaUS: 100000, CPUPeriodUS: 100000, PIDs: 128},
		Runtime: 55 * time.Second, ManagedLoopback: true, InProcess: true,
	}, config.ManagerSocket)
	if err != nil {
		return nil, fmt.Errorf("configure Apex trial manager: %w", err)
	}
	proxy, err := providerproxy.New(providerproxy.Config{Direct: true, AllowedDestinations: config.Destinations})
	if err != nil {
		return nil, fmt.Errorf("configure Apex trial egress: %w", err)
	}
	return &apexTrialStartup{config: config, path: path, digest: sha256.Sum256(raw), lifecycle: lifecycle, proxy: proxy}, nil
}

func validateApexTrialCurrent(raw []byte, digest [32]byte, now time.Time) error {
	if sha256.Sum256(raw) != digest {
		return errors.New("the Apex trial configuration changed")
	}
	_, err := decodeApexTrialFile(raw, now)
	return err
}

func (s *apexTrialStartup) validateCurrent() error {
	raw, err := launcher.ReadApexTrustedFile(s.path, 64<<10)
	if err != nil {
		return fmt.Errorf("read current Apex trial configuration: %w", err)
	}
	if err := validateApexTrialCurrent(raw, s.digest, time.Now()); err != nil {
		return err
	}
	if _, err := launcher.ReadApexManifest(s.config.Manifest, s.config.ManifestSHA256); err != nil {
		return fmt.Errorf("read current Apex trial manifest: %w", err)
	}
	return nil
}

type apexTrialLifecycle struct {
	lifecycle apexruntime.Lifecycle
	validate  func() error
}

func (l apexTrialLifecycle) RunWithSupervisor(ctx context.Context, action func(context.Context, *net.UnixConn) error) error {
	if ctx == nil || ctx.Err() != nil || l.lifecycle == nil || l.validate == nil || action == nil {
		return errors.New("the Apex trial lifecycle is unavailable")
	}
	if err := l.validate(); err != nil {
		return err
	}
	return l.lifecycle.RunWithSupervisor(ctx, func(ctx context.Context, conn *net.UnixConn) error {
		if ctx == nil || ctx.Err() != nil {
			return errors.New("the Apex trial lifecycle was cancelled")
		}
		if err := l.validate(); err != nil {
			return err
		}
		return action(ctx, conn)
	})
}

func (s *apexTrialStartup) bind(ctx context.Context, id profile.Identity, storage *store.Store, log *audit.Log) (*app.ApexTrialConfig, error) {
	if s == nil || s.bound {
		return nil, errors.New("the Apex trial setup is unavailable")
	}
	credentials, err := copilotauth.NewOperatorCredentials(id, storage, log)
	if err != nil {
		return nil, err
	}
	manager, generation, subject, _, err := credentials.ReadySelection(ctx)
	if err != nil {
		return nil, fmt.Errorf("the Apex trial credential is not ready: %w", err)
	}
	launch, err := app.NewTrustedApexLaunch(apexTrialLifecycle{lifecycle: s.lifecycle, validate: s.validateCurrent}, manager, s.proxy)
	if err != nil {
		return nil, err
	}
	trial := s.trial(id, generation, subject)
	s.launch, s.bound = launch, true
	return trial, nil
}

func (s *apexTrialStartup) trial(id profile.Identity, generation, subject string) *app.ApexTrialConfig {
	config := s.config
	totalLimit := config.MaxTotalSubmissions
	if totalLimit == 0 {
		totalLimit = 5
	}
	consentLimit := config.MaxConsentSubmissions
	if consentLimit == 0 {
		consentLimit = 5
	}
	sources := []string{app.ApexSyntheticSourceID}
	purpose := "synthetic non-sensitive Apex Copilot trial"
	maxFields := 512
	maxItems := 1
	if config.SelectedViewOnly {
		sources = nil
		purpose = "selected-view metadata only"
		if config.IncludeSelectedPublicSourceMetadata {
			purpose = "selected-view metadata and explicitly selected public source metadata"
		}
		if config.IncludeSelectedViewData {
			purpose = "public data from the selected view"
			if config.IncludeSyntheticViewData {
				purpose = "public and synthetic data from the selected view"
			}
			if config.IncludeSelectedPublicSourceMetadata {
				purpose += " plus explicitly selected public source metadata"
			}
			maxItems = 25
		}
	}
	account := "gh-" + subject
	const registration = "apex-copilot"
	fields := []string{
		"protocolVersion", "provider", "modelPolicy", "parameters", "parameters.maxOutputBytes",
		"prompt", "responseFormat", "workspaceId", "sources", "sources.id", "sources.title", "sources.kind", "items", "count",
		"selectedView", "selectedView.schemaVersion", "selectedView.id", "selectedView.title",
		"selectedView.revision", "selectedView.lifetime", "selectedView.expiresAt",
		"selectedView.columns", "selectedView.columns.id", "selectedView.columns.title",
		"selectedView.columns.renderer", "selectedView.columns.sourceIds", "selectedView.columns.query",
		"selectedView.columns.width",
	}
	if config.IncludeSelectedViewQuery {
		fields = append(fields,
			"selectedView.columns.query.kinds", "selectedView.columns.query.status",
			"selectedView.columns.query.severity", "selectedView.columns.query.text",
			"selectedView.columns.query.since", "selectedView.columns.query.limit",
			"selectedView.columns.query.sort")
	}
	if config.IncludeSelectedPublicSourceMetadata {
		fields = append(fields, "selectedSource", "selectedSource.id", "selectedSource.title", "selectedSource.kind")
	}
	if config.SelectedViewOnly && config.IncludeSelectedViewData {
		fields = append(fields,
			"items.sourceId", "items.itemId", "items.kind", "items.title",
			"items.status", "items.severity", "items.repo", "items.number", "items.ref")
	}
	trial := &app.ApexTrialConfig{
		Policy: broker.OrgPolicy{Version: 1, Processors: map[string]source.Classification{registration: source.Internal}},
		Transfer: broker.LiveTransferConfig{
			Installation: string(id.Installation), ProfileID: string(id.Profile), ControlClient: "operator-browser",
			CredentialGeneration: generation, Provider: broker.CopilotProvider, ModelPolicy: broker.ModelPolicyAuto,
			Processor: broker.LiveProcessorIdentity{Registration: registration, Provider: broker.CopilotProvider,
				Host: "apex", Client: "copilot-inprocess", Principal: account, Account: account, Workspace: "personal",
				TrustProfile:   "trial-" + hex.EncodeToString(s.digest[:16]),
				HandlingPolicy: "trial-" + hex.EncodeToString(s.digest[16:]), Evidence: "operator-asserted"},
			Scope: broker.TransferScope{ID: "apex-trial-" + hex.EncodeToString(s.digest[:16]), Operation: broker.ModelRequestOp,
				Workspaces: []string{"personal"}, Sources: sources, Ceiling: source.Internal,
				TTL: time.Duration(config.TTLSeconds) * time.Second, MaxItems: maxItems, MaxFields: maxFields, Fields: fields,
				SelectedViewOnly: config.SelectedViewOnly, SelectedViewData: config.IncludeSelectedViewData,
				SelectedViewSyntheticData:    config.IncludeSyntheticViewData,
				IncludeSelectedViewQuery:     config.IncludeSelectedViewQuery,
				SelectedPublicSourceMetadata: config.IncludeSelectedPublicSourceMetadata},
			Consent: broker.LiveTransferConsent{ID: config.ConsentID, ApprovedBy: string(id.Operator),
				Provider: broker.CopilotProvider, ModelPolicy: broker.ModelPolicyAuto,
				Purpose: purpose, ApprovedAt: config.ApprovedAt,
				AllowUnknownDownstream:    config.AllowUnknownDownstream,
				AcceptOpaqueNativeTraffic: config.AcceptOpaqueNativeTraffic,
				AllowCredentialHandoff:    config.AllowCredentialHandoff},
			MaxOutputBytes: 4096, MaxReleases: consentLimit, MaxTotalReleases: totalLimit, LiveTrial: true,
		},
	}
	if config.Production {
		trial.Transfer.UserRequested = true
		trial.Transfer.LiveTrial = false
		trial.Transfer.MaxReleases, trial.Transfer.MaxTotalReleases = 0, 0
		trial.Transfer.Scope.TTL = 0
		trial.Transfer.Scope.ID = "inference-" + hex.EncodeToString(s.digest[:16])
		trial.Transfer.Processor.Host = "linux"
		trial.Transfer.Processor.TrustProfile = "provider-" + hex.EncodeToString(s.digest[:16])
		trial.Transfer.Processor.HandlingPolicy = "provider-" + hex.EncodeToString(s.digest[16:])
		trial.Transfer.Consent.Purpose = "user-requested Copilot inference"
	}
	return trial
}

func (s *apexTrialStartup) server(a *app.App, static fs.FS, opts server.Options) (*server.Server, error) {
	if s == nil {
		return server.New(a, static, opts), nil
	}
	if !s.bound {
		return nil, errors.New("the Apex trial launch is not bound")
	}
	return server.NewWithTrustedApexLaunch(a, static, opts, s.launch), nil
}
