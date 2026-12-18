package agent

import (
	"context"
	"os/exec"
	"strings"
	"time"
)

// Harness describes a locally installed agent CLI that CtrlAltDek may support.
type Harness struct {
	ID, Name, Binary, Status string
}

// KnownHarnesses lists agent CLIs considered for adapters. Detection is a PATH
// lookup only; nothing is executed unless the operator explicitly probes.
var KnownHarnesses = []Harness{
	{ID: "copilot", Name: "GitHub Copilot CLI", Binary: "copilot", Status: "M1 target adapter (disabled pending approval)"},
	{ID: "claude", Name: "Claude Code", Binary: "claude", Status: "M2 adapter"},
	{ID: "codex", Name: "OpenAI Codex CLI", Binary: "codex", Status: "M2 adapter"},
	{ID: "gemini", Name: "Gemini CLI", Binary: "gemini", Status: "M2 evaluation"},
	{ID: "cursor", Name: "Cursor agent", Binary: "cursor-agent", Status: "M2 evaluation"},
	{ID: "antigravity", Name: "Antigravity", Binary: "antigravity", Status: "M2 adapter"},
}

// Copilot is the GitHub Copilot adapter. It is detected but disabled: enabling
// it requires an operator decision on credential custody (the SDK/CLI reads
// ambient tokens and may store OAuth tokens in plaintext when no keychain is
// available) and a verified isolated worker (see docs/adr/0003).
type Copilot struct {
	// Probe allows running `copilot --version` (with an empty environment).
	Probe bool
}

// NewDisabledRunner exposes adapter status without any broker or view capability.
func NewDisabledRunner() *Runner { return &Runner{adapter: Copilot{}} }

// Info implements Adapter.
func (c Copilot) Info(ctx context.Context) Info {
	info := Info{ID: "copilot", Name: "GitHub Copilot", Transport: "Copilot SDK v2 (Go) or `copilot --acp` — not enabled",
		Capabilities: []string{"documented: structured output (experimental)", "documented: session abort", "documented: empty tool allowlist (ModeEmpty)", "documented: usage events"},
		Limitations: []string{
			"Disabled: no operator-approved Copilot credential in the OS keychain.",
			"Disabled: isolated worker (no ambient env, no host filesystem, egress limited to Copilot endpoints) not yet proven.",
			"Ambient credentials (COPILOT_GITHUB_TOKEN, GH_TOKEN, GITHUB_TOKEN, gh login) must not be used.",
			"Structured output decoding is not schema validation; CtrlAltDek validates strictly.",
		}}
	path, err := exec.LookPath("copilot")
	if err != nil {
		info.Detail = "Copilot CLI not found on PATH."
		return info
	}
	info.Detected, info.Path = true, path
	info.Detail = "Copilot CLI detected. Adapter disabled until the operator approves credential custody and worker isolation."
	if c.Probe {
		pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		cmd := exec.CommandContext(pctx, path, "--version")
		cmd.Env = []string{}
		if out, err := cmd.Output(); err == nil {
			info.Version = strings.TrimSpace(strings.SplitN(string(out), "\n", 2)[0])
		}
	}
	return info
}

// Submit implements Adapter.
func (Copilot) Submit(context.Context, Request) ([]byte, error) { return nil, ErrDisabled }

// DetectHarnesses reports which known agent CLIs are on PATH.
func DetectHarnesses() []map[string]string {
	var out []map[string]string
	for _, h := range KnownHarnesses {
		m := map[string]string{"id": h.ID, "name": h.Name, "binary": h.Binary, "status": h.Status, "detected": "no"}
		if p, err := exec.LookPath(h.Binary); err == nil {
			m["detected"], m["path"] = "yes", p
		}
		out = append(out, m)
	}
	return out
}
