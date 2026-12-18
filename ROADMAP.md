# Public roadmap

Status: in progress, December 2026. Phases describe outcomes; no launch date or price is committed. A ticked item has tests or recorded evidence; *Progress* notes say what remains. Details: [RUNNING](docs/RUNNING.md), [threat model status](docs/THREAT-MODEL.md#implementation-status-m0m1-december-2026), [ADRs](docs/adr/).

## M0 — foundations

- [ ] Establish the independent repository, CI, dependency management, security reporting and cross-platform build matrix.
  *Progress:* [Hosted fixture CI](https://github.com/CtrlAltDek/ctrlaltdek/pull/1/checks) runs on pull requests and pushes to `main`. See [SECURITY.md](SECURITY.md) for confidential reporting; do not assume private vulnerability reporting is enabled.
- [ ] Validate the runtime choice on Windows, macOS, Ubuntu and Debian; record architecture decisions and adapter capability tests.
  *Progress:* Debian 12 (host, aarch64) and Debian/Ubuntu keyring container evidence are recorded in [ADR 0002](docs/adr/0002-stack-validation.md). Hosted Go tests are distinct from native Windows and macOS keychain checks.
- [ ] Implement strict view, source, event, action and policy schemas. Establish controlled storage and a deterministic fake provider.
  *Progress:* strict view and intent inputs, registered sources, encrypted records and fake provider; the event hub accepts arbitrary internal payloads and organisation policy is compiled fixture data.
- [x] Complete a threat model and a minimal trusted control surface before allowing real secrets or writes.

**Exit:** runnable test/demo shell with no external effects, reviewed boundaries and reproducible tests.
*Status:* local fixture flow demonstrated (Go + web unit + browser e2e suites). Hosted checks are not an independent boundary review.

## M1 — free self-hosted MVP

- [x] A lightweight browser UI with named workspaces, horizontally arranged independently scrollable feed columns, responsive mobile layout and keyboard controls.
- [x] Versioned source bindings and view documents. Create, resize/reorder, filter, duplicate, save, expire and restore views; reject stale or invalid patches.
- [ ] Deterministic collectors for selected local Git repo metadata, GitHub PRs/checks, registered HTTP JSON/RSS and status feeds. Support a starter threat/news view and imported threat-model summaries.
  *Progress:* live opt-in local Git and HTTP JSON/RSS/Atom/status collectors; fixture GitHub PRs/checks, advisories and threat-model summary. Missing: live GitHub PR/check reads, which need an approved test repository and token.
- [x] A generic HTTP/API connector driven by operator-approved fixed endpoints, methods and field mappings. No arbitrary live URL execution from views or prompts. (Read-only GET; see [ADR 0005](docs/adr/0005-live-read-connectors.md).)
- [ ] Copilot adapter using a verified documented CLI/SDK transport, real provider capability checks, local fake-agent fallback for testing and agent-independent contracts.
  *Progress:* agent-independent contract, strict output decoding, transfer policy and fake agent are done; Copilot transport and credential behaviour researched ([ADR 0003](docs/adr/0003-agent-transport.md)). The adapter stays disabled pending approval of credential custody and isolation.
- [x] A visible action inbox with distinct source read and destination write grants. Propose a GitHub review or a message to an operator-selected Discord channel; require a reviewed and revalidated execution plan. Demonstrate read-only, write-only and disabled connectors. (Against the simulated provider.)
- [ ] Durable, bounded consents (once, exact repeat and scoped rules), revocation, rule inspection, trusted approval UI and redacted action history.
  *Progress:* fixture consent, revocation and in-process concurrency tests exist. Durable execution claims, atomic persistence and fail-closed handling of persistence errors remain outstanding.
- [ ] Keychain-backed secret references on supported systems and encrypted sensitive persistent state; browser sessions never hold connector/model tokens.
  *Progress:* encrypted state with the root key in the OS vault is done and verified with GNOME Keyring in containers. Missing: macOS/Windows verification, and connector secret references (fixture connectors use the simulated vault).
- [ ] Hook discovery/status and an enforceable required-check interface; show effective operation and explicit failures. A simulated hook must remain clearly labelled.
  *Progress:* the enforceable required-check interface and configured-vs-observed status are done, with simulated hooks labelled. Missing: discovery of real hooks.
- [x] Versioned activity policy and endpoint contract suitable for enterprise network and endpoint controls. (`ctrlaltdek routes`, `/v1/manifest`.)

**Exit:** the complete offline fixture flow passes end-to-end. A separately opted-in live test proves real GitHub reads and the chosen supported Copilot adapter. Real review/post execution is demonstrated only in explicitly approved test resources with appropriate scopes and after the enforcement tests pass. Document per-platform supported capabilities and any gaps; unsupported security-critical operations stay disabled.
*Status:* the offline fixture flow passes end to end. Live reads are proven for HTTP/feeds and local Git only. Live GitHub reads, the Copilot adapter and real review/post execution await operator-approved test resources, credentials and decisions.

## M2 — broader coverage and robustness

- [ ] Claude Code, Codex and Antigravity as supported by their documented interfaces. Evaluate Cursor independently (native support remains theoretical in cARL at the time of writing), as well as Gemini CLI. Match cARL’s supported harness coverage without making cARL a dependency.
- [ ] Broader connectors: Mastodon, Bluesky, X, Discord, additional Git forges and other registered API/HTTP/feeds; separate read and publish routes by provider.
- [ ] More report types, scheduled watches, event-driven investigations, encrypted history/export and migration/restore.
- [ ] Verified hook integrations for Headroom, JFrog Boost, available security tools and approved custom hooks. Provide version and coverage evidence.
- [ ] Managed browser/PWA install, signed native packaging, release integrity and policy templates for corporate deployments.
- [ ] Benchmark startup, update latency, inference cost and memory on low-power systems.
  *Progress:* `cmd/cadbench` measures startup, idle CPU/RSS, snapshot and SSE sizes and latency; first results are in [BENCHMARKS](docs/BENCHMARKS.md). Inference cost needs a real adapter.

## M3 — paid offerings, subject to demand

- [ ] Optional workflow/report packs, convenience features, support, multi-device coordination and team collaboration.
- [ ] Customer-managed team deployment and centrally governed multi-user capabilities, shared workspaces and approval routing.
- [ ] Evaluate hosted encrypted coordination with paired self-hosted brokers.
- [ ] Evaluate a full hosted service only after evidence of demand, sustainable economics and security design review.

All phases are subject to provider capabilities and security acceptance. Paid features are additive; the free self-hosted core and its security controls remain intact.
