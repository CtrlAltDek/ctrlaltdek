# ADR 0003 — Agent transport and the Copilot adapter

Status: accepted (fake agent) / **Copilot adapter disabled pending operator decision**, December 2026.

## Context

M1 asks for a Copilot adapter using a verified, documented transport, with real capability checks and a fake-agent fallback. The agent must be able to edit views and propose actions, but must never hold provider credentials, execute tools, approve its own proposals or reach the network directly.

## Agent contract (implemented)

`internal/agent` defines a transport-independent contract:

- **Input:** operator prompt, the current view documents, source metadata, and items the policy allows the processor to see. Restricted items are withheld from processors whose ceiling is lower (`OrgPolicy.Processors`), and each transfer is audited (`model.transfer`).
- **Output:** a closed JSON schema (`message`, `createView`, `patch`, `proposals[]`, `usage`), decoded strictly (unknown fields, duplicate keys and case variants rejected). View changes go through the same typed, revisioned patch service as the operator. Proposals become broker actions that need trusted consent.
- **Fake adapter:** deterministic, offline, clearly labelled `SIMULATED`, with adversarial examples (schema injection, secret exfiltration).

## Copilot findings (verified against current documentation, December 2026)

- The official SDK is `github.com/microsoft/copilot-sdk/go/v2` (v2.0.15, GA). Transports: in-process JSON-RPC (default), spawned stdio/TCP, or an external runtime over TCP; it does not search `PATH`. `copilot --acp` serves ACP over stdio.
- Zero-tool sessions are possible (`ModeEmpty` with a non-nil empty allowlist; a nil list is rejected). Structured output (`SendAndWait[T]`) is experimental, and decoding is not schema validation, so CtrlAltDek's strict decoder stays authoritative.
- Cancelling a deadline stops waiting but does not stop the agent; `session.Abort` is required.
- **Authentication** is resolved from `COPILOT_GITHUB_TOKEN`, `GH_TOKEN`, `GITHUB_TOKEN`, then stored OAuth or `gh` credentials. The CLI stores credentials in the OS keychain but **falls back to plaintext under `~/.copilot`**. `UseLoggedInUser=false` disables ambient discovery. Fine-grained PATs need the Copilot Requests permission.
- Local CLI flags relevant to isolation include `--available-tools`, `--excluded-tools`, `--deny-tool`, `--disable-builtin-mcps`, `--no-custom-instructions`, `--no-ask-user`, `--output-format json`, `--sandbox` and `--usage-output-file`. There is no `--headless`.

## Decision

1. Ship the agent-independent contract and the fake adapter now.
2. Detect Copilot (and Codex, Claude Code, Cursor, Gemini, Antigravity) on `PATH` without executing them; `doctor --probe-agents` runs only `--version` with an empty environment.
3. **Keep the Copilot adapter disabled.** Enabling it needs two decisions by the operator, because both are security-material:
   - **Credential custody:** no ambient tokens (environment, `gh`, or the CLI's plaintext fallback). A dedicated token, held in the OS keychain under CtrlAltDek's control and passed only to the isolated worker.
   - **Isolation:** a worker started with an empty tool allowlist, built-in MCPs disabled, no custom instructions, no network except the model endpoint, a scrubbed environment, and enforced abort on timeout, proven by tests in which the agent attempts tool use, file access and egress.
4. When approved, implement via the SDK's spawned-stdio transport with `UseLoggedInUser=false`, keeping the strict output decoder and transfer policy unchanged.

## Consequences

The M1 exit criterion "live test proves … the chosen supported Copilot adapter" stays open until the operator approves custody and isolation and provides a test account. `doctor` reports `agent: Copilot — disabled (pending credential custody and isolation approval)`.
