//go:build linux && cad_apex_experimental_trial

package apexruntime

import (
	"errors"
	"testing"

	"github.com/ctrlaltdek/ctrlaltdek/internal/broker"
)

func TestExperimentalTrialBuildStillRequiresTrustedComponents(t *testing.T) {
	if !Enabled() {
		t.Fatal("experimental trial build not enabled")
	}
	if _, err := (*Runner)(nil).Run(t.Context(), "synthetic"); !errors.Is(err, broker.ErrTransferDenied) {
		t.Fatalf("missing trusted components accepted: %v", err)
	}
}
