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
	dir := t.TempDir()
	target, guard := filepath.Join(dir, "target"), filepath.Join(dir, "guard")
	compile := func(output, source string, args ...string) {
		t.Helper()
		base := []string{"-x", "c", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-static"}
		base = append(base, args...)
		base = append(base, "-o", output, source)
		if out, err := exec.Command("gcc", base...).CombinedOutput(); err != nil {
			t.Fatalf("compile guard probe: %v: %s", err, out)
		}
	}
	compile(target, "apex-exec-guard-test.c.txt")
	compile(guard, "apex-exec-guard.c.txt", `-DCAD_RUNTIME_PATH="`+target+`"`)
	cmd := exec.Command("/bin/sh", "-c", `ulimit -n 2048 && exec "$1"`, "guard-test", guard)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("execution restriction probe failed: %v: %s", err, out)
	}
}
