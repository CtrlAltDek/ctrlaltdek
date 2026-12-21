//go:build linux && cad_synthetic_apex

package launcher

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestSyntheticManagerErrorReportsBoundedOutput(t *testing.T) {
	failure := errors.New("exit status 1")
	output := []byte("transient unit rejected\n" + strings.Repeat("x", 5000))
	err := syntheticManagerError("run", failure, output)
	if !errors.Is(err, failure) || !strings.Contains(err.Error(), "transient unit rejected") ||
		strings.Contains(err.Error(), "\n") || len(err.Error()) > 4200 {
		t.Fatalf("unexpected manager diagnostic: %v", err)
	}
}

type apexSudoInfo struct {
	mode os.FileMode
	uid  uint32
}

func (i apexSudoInfo) Name() string       { return "sudo" }
func (i apexSudoInfo) Size() int64        { return 1 }
func (i apexSudoInfo) Mode() os.FileMode  { return i.mode }
func (i apexSudoInfo) ModTime() time.Time { return time.Time{} }
func (i apexSudoInfo) IsDir() bool        { return i.mode.IsDir() }
func (i apexSudoInfo) Sys() any           { return &syscall.Stat_t{Uid: i.uid} }

func TestApexSyntheticSudoMetadata(t *testing.T) {
	valid := apexSudoInfo{mode: os.ModeSetuid | 0755}
	if err := validateApexSudoMetadata(valid); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []apexSudoInfo{
		{mode: 0755}, {mode: os.ModeSetuid | 0775}, {mode: os.ModeSetuid | 0644},
		{mode: os.ModeSetuid | os.ModeSetgid | 0755}, {mode: os.ModeSetuid | 0755, uid: 1000},
		{mode: os.ModeDir | os.ModeSetuid | 0755},
	} {
		if err := validateApexSudoMetadata(invalid); err == nil {
			t.Fatalf("unsafe sudo metadata accepted: %#v", invalid)
		}
	}
}

func TestApexSyntheticSudoCommandsAreExactAndUnitBound(t *testing.T) {
	u := testApexSystemdUnit()
	u.cfg.syntheticLoopback = true
	file, err := os.Open(".")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	ctlFile, err := os.Open(".")
	if err != nil {
		t.Fatal(err)
	}
	defer ctlFile.Close()
	u.runFile, u.ctlFile = file, ctlFile
	for _, tc := range []struct {
		which string
		args  []string
	}{
		{"run", u.startArgs()},
		{"ctl", []string{"--system", "--no-ask-password", "--no-pager", "show", "--property=Version", "--value"}},
		{"ctl", []string{"--system", "--no-ask-password", "--no-pager", "--all", "show", u.name,
			"--property=LoadState,ActiveState,Job,ControlGroup,InvocationID"}},
		{"ctl", []string{"--system", "--no-ask-password", "--no-pager", "--all", "show", u.name,
			"--property=LoadState,ActiveState,MainPID,ControlGroup,RuntimeMaxUSec,RuntimeRandomizedExtraUSec,Description,Type,DynamicUser,Job,InvocationID,Restart,PrivateNetwork,RestrictAddressFamilies"}},
		{"ctl", []string{"--system", "--no-ask-password", "--no-pager", "--all", "show", u.name, apexPolicyProperties}},
		{"ctl", []string{"--system", "--no-ask-password", "--no-pager", "--all", "show", u.name, apexCollectedProperties}},
		{"ctl", []string{"--system", "--no-ask-password", "--no-pager", "--all", "show", u.name,
			"--property=LoadState,Description,ControlGroup,InvocationID"}},
		{"ctl", []string{"--system", "--no-ask-password", "--no-pager", "--all", "show", u.name,
			"--property=LoadState,ActiveState,MainPID,ControlGroup,Restart,Job,Description,InvocationID"}},
		{"ctl", []string{"--system", "--no-ask-password", "--no-pager", "kill", "--kill-whom=all", "--signal=KILL", u.name}},
		{"ctl", []string{"--system", "--no-ask-password", "--no-pager", "stop", u.name}},
	} {
		argv, err := apexSyntheticSudoArgs(u, tc.which, tc.args)
		target := ctlFile
		if tc.which == "run" {
			target = file
		}
		if err != nil || len(argv) != len(tc.args)+3 || argv[0] != "-n" || argv[1] != "--" ||
			argv[2] != fmt.Sprintf("/proc/%d/fd/%d", os.Getpid(), target.Fd()) || !slices.Equal(argv[3:], tc.args) {
			t.Fatalf("unexpected synthetic sudo command %q: %v", tc.which, err)
		}
	}
	for _, tc := range []struct {
		which string
		args  []string
	}{
		{"other", u.startArgs()},
		{"run", append(slices.Clone(u.startArgs()), "--extra")},
		{"ctl", []string{"--system", "--no-ask-password", "--no-pager", "stop", "other.service"}},
		{"ctl", []string{"--system", "--no-ask-password", "--no-pager", "restart", u.name}},
		{"ctl", []string{"--system", "--no-ask-password", "--no-pager", "kill", "--signal=KILL", u.name}},
	} {
		if _, err := apexSyntheticSudoArgs(u, tc.which, tc.args); err == nil {
			t.Fatalf("unsafe synthetic sudo command accepted: %q", tc.which)
		}
	}
	u.name = "other.service"
	if _, err := apexSyntheticSudoArgs(u, "run", u.startArgs()); err == nil {
		t.Fatal("foreign unit accepted")
	}
	u = testApexSystemdUnit()
	if _, err := apexSyntheticSudoArgs(u, "run", u.startArgs()); err == nil {
		t.Fatal("non-synthetic unit accepted")
	}
	u.cfg.syntheticLoopback = true
	if _, err := apexSyntheticSudoArgs(u, "run", u.startArgs()); err == nil {
		t.Fatal("missing verified executable accepted")
	}
	if err := recheckApexSudoTarget(file); err == nil {
		t.Fatal("directory accepted as manager executable")
	}
}

func TestApexSyntheticSudoRequiresExplicitOptIn(t *testing.T) {
	u := testApexSystemdUnit()
	called := false
	u.ops.run = func(context.Context, string, ...string) (string, error) {
		called = true
		return "", nil
	}
	closeSudo, err := configureApexSyntheticSudo(u, "")
	if err != nil {
		t.Fatal(err)
	}
	defer closeSudo()
	if _, err := u.ops.run(t.Context(), "ctl"); err != nil || !called {
		t.Fatal("default manager was replaced")
	}
	for _, value := range []string{"0", "true", "1"} {
		if _, err := configureApexSyntheticSudo(u, value); err == nil {
			t.Fatalf("invalid sudo opt-in %q accepted", value)
		}
	}
}
