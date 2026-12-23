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
	cfg := ApexLifecycleConfig{
		Root: u.cfg.Root, Manifest: u.cfg.Manifest, Limits: u.cfg.Limits,
		InProcess:      u.cfg.InProcess,
		StartupTimeout: 50 * time.Second, CleanupTimeout: 10 * time.Second,
	}
	checks := defaultApexChecks()
	return runApexLifecycleAction(ctx, u, cfg, checks, func(ctx context.Context, process ApexUnitProcess) error {
		return runApexVerifiedAction(ctx, process, cfg, checks, action)
	})
}

func runApexVerifiedAction(ctx context.Context, process ApexUnitProcess, cfg ApexLifecycleConfig, checks apexLifecycleChecks, action func(context.Context, *net.UnixConn) error) (result error) {
	if ctx == nil || ctx.Err() != nil || checks.inspect == nil || checks.peer == nil || action == nil {
		return errors.New("supervisor handoff checks unavailable")
	}
	inspection, err := checks.inspect(process, cfg)
	if err != nil {
		if inspection != nil {
			err = errors.Join(err, inspection.Close())
		}
		return err
	}
	if inspection == nil {
		return errors.New("supervisor inspection unavailable")
	}
	defer func() { result = errors.Join(result, inspection.Close()) }()
	if err := checks.peer(process.Control, inspection); err != nil {
		return err
	}
	if err := inspection.Check(); err != nil {
		return err
	}
	if err := checks.peer(process.Control, inspection); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return action(ctx, process.Control)
}
