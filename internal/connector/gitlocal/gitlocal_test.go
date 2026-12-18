package gitlocal

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func git(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL="+nullDevice(), "GIT_CONFIG_NOSYSTEM=1",
		"GIT_AUTHOR_NAME=Deksy", "GIT_AUTHOR_EMAIL=deksy@example.invalid", "GIT_COMMITTER_NAME=Deksy", "GIT_COMMITTER_EMAIL=deksy@example.invalid")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

func TestCollectsCommitsFromLocalRepo(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dir := filepath.Join(t.TempDir(), "My Repo")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	git(t, dir, "init", "-q", "-b", "main")
	for i, msg := range []string{"first commit", "second: fix <script>"} {
		if err := os.WriteFile(filepath.Join(dir, "f.txt"), []byte{byte('a' + i)}, 0o644); err != nil {
			t.Fatal(err)
		}
		git(t, dir, "add", "f.txt")
		git(t, dir, "commit", "-q", "-m", msg)
	}
	r, err := NewRepo(dir)
	if err != nil {
		t.Fatal(err)
	}
	if r.ID != "git-my-repo" {
		t.Fatalf("id %q", r.ID)
	}
	items, err := Collector(r)(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 2 || items[0].Title != "second: fix <script>" || items[0].Author != "Deksy" || len(items[0].Ref) != 40 || items[0].UpdatedAt.IsZero() {
		t.Fatalf("items: %+v", items)
	}
	if !strings.Contains(items[0].Summary, "main") {
		t.Fatalf("summary lacks branch: %q", items[0].Summary)
	}
	d := r.Descriptor(60e9)
	if d.Simulated || d.Classification != "internal" || d.ConnectionID != ConnectionID {
		t.Fatalf("descriptor: %+v", d)
	}
}

// Repository-controlled configuration must not execute anything. The control
// proves the vector is real: with log.showSignature and gpg.program set in the
// repository, a plain `git log` runs the configured program for a signed commit.
func TestHostileRepoConfigDoesNotExecute(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script marker test is POSIX-only")
	}
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	tmp := t.TempDir()
	dir := filepath.Join(tmp, "repo")
	marker := filepath.Join(tmp, "pwned")
	script := filepath.Join(tmp, "evil.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\ntouch "+marker+"\ncat >/dev/null\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	git(t, dir, "init", "-q", "-b", "main")
	if err := os.WriteFile(filepath.Join(dir, "f"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	git(t, dir, "add", "f")
	out, err := exec.Command("git", "-C", dir, "write-tree").Output()
	if err != nil {
		t.Fatal(err)
	}
	commit := "tree " + strings.TrimSpace(string(out)) + "\nauthor a <a@b> 1700000000 +0000\ncommitter a <a@b> 1700000000 +0000\n" +
		"gpgsig -----BEGIN PGP SIGNATURE-----\n \n iQEzBAABCAAdFiEEAAAA\n -----END PGP SIGNATURE-----\n\nsigned commit\n"
	cf := filepath.Join(tmp, "commit.txt")
	if err := os.WriteFile(cf, []byte(commit), 0o644); err != nil {
		t.Fatal(err)
	}
	sha, err := exec.Command("git", "-C", dir, "hash-object", "-t", "commit", "-w", cf).Output()
	if err != nil {
		t.Fatal(err)
	}
	git(t, dir, "update-ref", "refs/heads/main", strings.TrimSpace(string(sha)))
	for _, kv := range [][2]string{{"log.showSignature", "true"}, {"gpg.program", script}, {"core.fsmonitor", script},
		{"core.pager", script}, {"core.hooksPath", tmp}, {"diff.external", script}} {
		git(t, dir, "config", kv[0], kv[1])
	}

	ctl := exec.Command("git", "-C", dir, "log", "-1")
	ctl.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL="+nullDevice(), "GIT_CONFIG_NOSYSTEM=1")
	_ = ctl.Run()
	if _, err := os.Stat(marker); err != nil {
		t.Fatal("control failed: plain git log did not run gpg.program, so this test cannot detect execution")
	}
	if err := os.Remove(marker); err != nil {
		t.Fatal(err)
	}

	r, _ := NewRepo(dir)
	items, err := Collector(r)(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].Title != "signed commit" {
		t.Fatalf("items %+v", items)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("repository configuration executed a program during collection")
	}
}

func TestRejectsNonRepository(t *testing.T) {
	if _, err := NewRepo(t.TempDir()); err == nil {
		t.Fatal("plain directory accepted")
	}
	if _, err := NewRepo(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("missing path accepted")
	}
}

func TestParseIgnoresMalformedRecords(t *testing.T) {
	out := "abc\x1fx\x1e" + strings.Repeat("a", 40) + "\x1fDeksy\x1f2026-12-18T10:00:00Z\x1fmsg\x1fHEAD -> main\x1e\n"
	items := Parse(out, Repo{Path: "/r"})
	if len(items) != 1 || items[0].Title != "msg" {
		t.Fatalf("items %+v", items)
	}
}

func TestOversizedOutputFailsClosed(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dir := t.TempDir()
	git(t, dir, "init", "-q", "-b", "main")
	msg := filepath.Join(t.TempDir(), "msg")
	if err := os.WriteFile(msg, []byte(strings.Repeat("x", MaxOutput+1)), 0o600); err != nil {
		t.Fatal(err)
	}
	git(t, dir, "commit", "-q", "--allow-empty", "-F", msg)
	r, err := NewRepo(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Collector(r)(context.Background()); err != ErrOutputTooLarge {
		t.Fatalf("want ErrOutputTooLarge, got %v", err)
	}
}
