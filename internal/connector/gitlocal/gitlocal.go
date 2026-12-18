// Package gitlocal collects commit metadata from operator-selected local Git
// repositories. It never fetches or writes: it runs a fixed, read-only `git log`
// with repository-controlled executables disabled (hooks, fsmonitor, pager,
// signature verification, external helpers) and system/global config ignored.
package gitlocal

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/source"
)

// MaxCommits bounds each collection.
const MaxCommits = 50

// Repo is one registered repository.
type Repo struct {
	ID    string
	Title string
	Path  string // absolute path to the working tree or bare repository
}

var idClean = regexp.MustCompile(`[^a-z0-9-]+`)

// NewRepo validates an operator-supplied path and derives a stable source ID.
func NewRepo(path string) (Repo, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return Repo{}, err
	}
	fi, err := os.Stat(abs)
	if err != nil || !fi.IsDir() {
		return Repo{}, fmt.Errorf("git repo %q: not a directory", path)
	}
	gitDir := filepath.Join(abs, ".git")
	if _, err := os.Stat(gitDir); err != nil {
		if _, err := os.Stat(filepath.Join(abs, "HEAD")); err != nil {
			return Repo{}, fmt.Errorf("git repo %q: no .git directory or bare repository found", path)
		}
	}
	name := idClean.ReplaceAllString(strings.ToLower(filepath.Base(abs)), "-")
	name = strings.Trim(name, "-")
	if name == "" {
		name = "repo"
	}
	if len(name) > 40 {
		name = name[:40]
	}
	return Repo{ID: "git-" + name, Title: "Git: " + filepath.Base(abs), Path: abs}, nil
}

// ConnectionID is the shared read-only connection for local repositories.
const ConnectionID = "git-local"

// Descriptor returns the source descriptor. Local repository metadata is internal by default.
func (r Repo) Descriptor(every time.Duration) source.Descriptor {
	return source.Descriptor{ID: r.ID, Title: r.Title, Kind: source.KindGit, Provider: "git", ConnectionID: ConnectionID,
		Classification: source.Internal, Interval: every, IntervalSec: int(every / time.Second), Simulated: false}
}

// ErrGitMissing is returned when no git executable is available.
var ErrGitMissing = errors.New("git executable not found on PATH")

func nullDevice() string {
	if runtime.GOOS == "windows" {
		return "NUL"
	}
	return "/dev/null"
}

// Command builds the hardened read-only git invocation (exported for tests and review).
func Command(ctx context.Context, gitBin, repoPath string) *exec.Cmd {
	args := []string{
		"--no-pager", "--no-optional-locks",
		"-c", "core.fsmonitor=false", "-c", "core.hooksPath=" + nullDevice(), "-c", "core.pager=cat",
		"-c", "log.showSignature=false", "-c", "protocol.allow=never", "-c", "credential.helper=",
		"-c", "core.sshCommand=false", "-c", "diff.external=", "-c", "safe.directory=" + filepath.ToSlash(repoPath),
		"-C", repoPath,
		"log", "--no-color", "--no-show-signature", "--no-decorate", "--no-ext-diff", "--no-textconv",
		fmt.Sprintf("--max-count=%d", MaxCommits), "--format=%H%x1f%an%x1f%aI%x1f%s%x1f%D%x1e", "HEAD", "--",
	}
	cmd := exec.CommandContext(ctx, gitBin, args...)
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"), "HOME=" + os.TempDir(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + nullDevice(),
		"GIT_TERMINAL_PROMPT=0", "GIT_OPTIONAL_LOCKS=0", "GIT_NO_REPLACE_OBJECTS=1", "LC_ALL=C",
	}
	if runtime.GOOS == "windows" {
		cmd.Env = append(cmd.Env, "SystemRoot="+os.Getenv("SystemRoot"))
	}
	return cmd
}

// MaxOutput bounds the bytes read from git; larger output fails the collection.
const MaxOutput = 1 << 20

// ErrOutputTooLarge is returned when git output exceeds MaxOutput.
var ErrOutputTooLarge = errors.New("git log output exceeds 1 MiB")

// capWriter buffers up to max bytes and then fails writes, so a hostile
// repository cannot make the broker buffer unbounded output.
type capWriter struct {
	buf  bytes.Buffer
	max  int
	over bool
}

func (w *capWriter) Write(p []byte) (int, error) {
	if w.buf.Len()+len(p) > w.max {
		w.over = true
		return 0, ErrOutputTooLarge
	}
	return w.buf.Write(p)
}

// Collector returns a collect function for the repository.
func Collector(r Repo) func(ctx context.Context) ([]source.Item, error) {
	return func(ctx context.Context) ([]source.Item, error) {
		gitBin, err := exec.LookPath("git")
		if err != nil {
			return nil, ErrGitMissing
		}
		cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		stdout := &capWriter{max: MaxOutput}
		stderr := &capWriter{max: 4 << 10}
		cmd := Command(cctx, gitBin, r.Path)
		cmd.Stdout, cmd.Stderr = stdout, stderr
		if err := cmd.Run(); err != nil {
			if stdout.over {
				return nil, ErrOutputTooLarge
			}
			msg := strings.TrimSpace(stderr.buf.String())
			if len(msg) > 200 {
				msg = msg[:200]
			}
			return nil, fmt.Errorf("git log failed: %v: %s", err, msg)
		}
		if stdout.over {
			return nil, ErrOutputTooLarge
		}
		return Parse(stdout.buf.String(), r), nil
	}
}

// Parse converts `git log` records into items.
func Parse(out string, r Repo) []source.Item {
	now := time.Now().UTC()
	var items []source.Item
	for _, rec := range strings.Split(out, "\x1e") {
		rec = strings.TrimLeft(rec, "\r\n")
		if rec == "" {
			continue
		}
		f := strings.Split(rec, "\x1f")
		if len(f) < 5 || len(f[0]) < 7 {
			continue
		}
		at, _ := time.Parse(time.RFC3339, f[2])
		summary := filepath.Base(r.Path)
		if refs := strings.TrimSpace(f[4]); refs != "" {
			summary += " · " + refs
		}
		items = append(items, source.Item{ID: f[0], Kind: "commit", Title: f[3], Summary: summary, Author: f[1], Repo: filepath.Base(r.Path),
			Ref: f[0], UpdatedAt: at.UTC(), Provenance: source.Provenance{Collector: "git.log", Method: "git", FetchedAt: now}})
	}
	return items
}
