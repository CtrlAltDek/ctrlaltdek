# Public roadmap

Status: proposed, December 2026. Phases describe outcomes; no launch date or price is committed.

## M0 — foundations

- [ ] Establish the independent repository, CI, dependency management, security reporting and cross-platform build matrix.
- [ ] Validate the runtime choice on Windows, macOS, Ubuntu and Debian; record architecture decisions and adapter capability tests.
- [ ] Implement strict view, source, event, action and policy schemas. Establish controlled storage and a deterministic fake provider.
- [ ] Complete a threat model and a minimal trusted control surface before allowing real secrets or writes.

**Exit:** runnable test/demo shell with no external effects, reviewed boundaries and reproducible tests.

## M1 — free self-hosted MVP

- [ ] A lightweight browser UI with named workspaces, horizontally arranged independently scrollable feed columns, responsive mobile layout and keyboard controls.
- [ ] Versioned source bindings and view documents. Create, resize/reorder, filter, duplicate, save, expire and restore views; reject stale or invalid patches.
- [ ] Deterministic collectors for selected local Git repo metadata, GitHub PRs/checks, registered HTTP JSON/RSS and status feeds. Support a starter threat/news view and imported threat-model summaries.
- [ ] A generic HTTP/API connector driven by operator-approved fixed endpoints, methods and field mappings. No arbitrary live URL execution from views or prompts.
- [ ] Copilot adapter using a verified documented CLI/SDK transport, real provider capability checks, local fake-agent fallback for testing and agent-independent contracts.
- [ ] A visible action inbox with distinct source read and destination write grants. Propose a GitHub review or a message to an operator-selected Discord channel; require a reviewed and revalidated execution plan. Demonstrate read-only, write-only and disabled connectors.
- [ ] Durable, bounded consents (once, exact repeat and scoped rules), revocation, rule inspection, trusted approval UI and redacted action history.
- [ ] Keychain-backed secret references on supported systems and encrypted sensitive persistent state; browser sessions never hold connector/model tokens.
- [ ] Hook discovery/status and an enforceable required-check interface; show effective operation and explicit failures. A simulated hook must remain clearly labelled.
- [ ] Versioned activity policy and endpoint contract suitable for enterprise network and endpoint controls.

**Exit:** the complete offline fixture flow passes end-to-end. A separately opted-in live test proves real GitHub reads and the chosen supported Copilot adapter. Real review/post execution is demonstrated only in explicitly approved test resources with appropriate scopes and after the enforcement tests pass. Document per-platform supported capabilities and any gaps; unsupported security-critical operations stay disabled.

## M2 — broader coverage and robustness

- [ ] Claude Code, Codex and Antigravity as supported by their documented interfaces. Evaluate Cursor independently (native support remains theoretical in cARL at the time of writing), as well as Gemini CLI. Match cARL’s supported harness coverage without making cARL a dependency.
- [ ] Broader connectors: Mastodon, Bluesky, X, Discord, additional Git forges and other registered API/HTTP/feeds; separate read and publish routes by provider.
- [ ] More report types, scheduled watches, event-driven investigations, encrypted history/export and migration/restore.
- [ ] Verified hook integrations for Headroom, JFrog Boost, available security tools and approved custom hooks. Provide version and coverage evidence.
- [ ] Managed browser/PWA install, signed native packaging, release integrity and policy templates for corporate deployments.
- [ ] Benchmark startup, update latency, inference cost and memory on low-power systems.

## M3 — paid offerings, subject to demand

- [ ] Optional workflow/report packs, convenience features, support, multi-device coordination and team collaboration.
- [ ] Customer-managed team deployment and centrally governed multi-user capabilities, shared workspaces and approval routing.
- [ ] Evaluate hosted encrypted coordination with paired self-hosted brokers.
- [ ] Evaluate a full hosted service only after evidence of demand, sustainable economics and security design review.

All phases are subject to provider capabilities and security acceptance. Paid features are additive; the free self-hosted core and its security controls remain intact.
