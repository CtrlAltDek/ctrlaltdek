//go:build linux

package launcher

import (
	"context"
	"errors"
	"net"
	"time"
)

var ErrApexLiveDisabled = errors.New("Apex live capability handoff is not independently verified")

const verifiedApexCapabilityHandoff = false

// RunWithSupervisor connects the product runtime to the existing transient
// unit lifecycle. Live capability handoff remains unconditionally disabled.
func (u *ApexSystemdUnit) RunWithSupervisor(ctx context.Context, action func(context.Context, *net.UnixConn) error) error {
	if !verifiedApexCapabilityHandoff {
		return ErrApexLiveDisabled
	}
	if u == nil || action == nil {
		return errors.New("Apex unit and action are required")
	}
	return runApexLifecycleAction(ctx, u, ApexLifecycleConfig{
		Root: u.cfg.Root, Manifest: u.cfg.Manifest, Limits: u.cfg.Limits,
		StartupTimeout: 50 * time.Second, CleanupTimeout: 10 * time.Second,
	}, defaultApexChecks(), func(ctx context.Context, process ApexUnitProcess) error {
		return action(ctx, process.Control)
	})
}
