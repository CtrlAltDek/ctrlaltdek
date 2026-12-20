//go:build linux && amd64

package launcher

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestApexGuardSynthetic(t *testing.T) {
	if os.Getenv("CAD_APEX_GUARD_TEST") != "1" {
		t.Skip("requires Apex x64 and a C compiler")
	}
	compile := func(output, source string, args ...string) {
		t.Helper()
		base := []string{"-x", "c", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-static"}
		base = append(base, args...)
		base = append(base, "-o", output, source)
		if out, err := exec.Command("gcc", base...).CombinedOutput(); err != nil {
			t.Fatalf("compile guard probe: %v: %s", err, out)
		}
	}
	for _, mode := range []struct {
		name string
		args []string
	}{
		{name: "offline"},
		{name: "private-loopback", args: []string{"-DCAD_PRIVATE_LOOPBACK_PROXY"}},
	} {
		t.Run(mode.name, func(t *testing.T) {
			dir := t.TempDir()
			target, guard := filepath.Join(dir, "target"), filepath.Join(dir, "guard")
			compile(target, "apex-exec-guard-test.c.txt", mode.args...)
			guardArgs := append([]string{`-DCAD_RUNTIME_PATH="` + target + `"`}, mode.args...)
			compile(guard, "apex-exec-guard.c.txt", guardArgs...)
			cmd := exec.Command("/bin/sh", "-c", `ulimit -n 2048 && exec "$1"`, "guard-test", guard)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("execution restriction probe failed: %v: %s", err, out)
			}
		})
	}
}
