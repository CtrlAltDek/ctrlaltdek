# Public roadmap

**Proposed sequence, 18 December 2026.** Give your agents a screen of their
own without giving them control of yours. The first live milestone is a useful
personalised Dek, not a particular provider, subscription, write or hosting
model. This plan replaces the Copilot-first exit criterion. It authorises no
live connections, credentials, spending or account changes.

**Inference update, 22 December:** the managed Linux x64 profile is qualified.
Normal builds support configured user-requested Copilot inference without
expiring trial approvals or mandatory submission budgets, with separate view
decisions. See [current evidence](docs/THREAT-MODEL.md#22-december-2026-release-qualification);
the starting-point assessments below are historical. Other provider/runtime
profiles and the broader GitHub/write workflow retain their own scope.

## Starting point

- **Implemented at `75abfbc`, merged as `ad6562c` with an identical tree:** [offline fixtures](docs/RUNNING.md), browser columns, declarative revisions and restore, simulated agent, hooks and action inbox, encrypted disk option with private-root checks. Keep the labelled, zero-external-effect fixture experience permanently. [Opt-in HTTP/feed and local Git reads](docs/adr/0005-live-read-connectors.md) do not establish authenticated GitHub access.
- **Experimental:** the [inbound prototype](docs/adr/0007-inbound-mcp-interface.md) exercised fixture tools only. [Outbound testing](docs/adr/0003-agent-transport.md) blocked subscription inference for the evaluated Copilot pair under required isolation. An operator-reported [personal hosted test](docs/adr/0007-inbound-mcp-interface.md#personal-hosted-test-phase-1) invoked a synthetic ChatGPT tool without a broker. None demonstrates a supported live agent or broker connectivity.
- **Not yet established:** production broker enforcement, authenticated GitHub, processor grants, live personal edits, remote or hosted connectivity to a broker, or provider writes. See [implementation evidence](docs/THREAT-MODEL.md#implementation-status-m0m1-december-2026), not the diagrams, for current behaviour.

## Delivery and dependencies

Work in small reviewed increments, fixture contracts before implementation,
denials before live opt-in. Order below expresses priority; **edges, not row
order, are prerequisites**. Shared interfaces land once with the broker owner.
Use one integration branch per change; do not merge spike trees wholesale.

| Gate and owner | Requires | Exit evidence |
|---|---|---|
| G0 · baseline maintainers | [Fixture PR](https://github.com/CtrlAltDek/ctrlaltdek/pull/1) | **Met.** Merged as `ad6562c` with the same tree as PR head `75abfbc`, including the [Windows private-root correction](docs/THREAT-MODEL.md#windows-storage-evidence). All six hosted jobs passed on the [head](https://github.com/CtrlAltDek/ctrlaltdek/actions/runs/50350597899) and, at first attempt, [after merge](https://github.com/CtrlAltDek/ctrlaltdek/actions/runs/50352025864): macOS, Ubuntu, Windows, lint, reproducibility and keyring/browser. The corrected storage suite passed under both Windows parents. CI is neither an independent security review nor native vault sign-off. |
| F · broker and platform | G0 | Separate profiles and protected state; bind identities, decisions and effective requests; enforce complete transfers, durable claims, audit and revocation. Verify the applicable native vault, session, network and required-hook controls. |
| R · GitHub connector | F | Authenticate a selected account and repository IDs with read-only grants. Collect PRs, checks and workflow state with provenance, bounded pagination, rate-aware refresh and honest stale/partial status. Security findings, private data and other forge versions need their own scopes and evidence. |
| M · inbound gateway | F | Deliver provider-neutral MCP, independent authentication, processor registration and response enforcement. For use in U, prove the exact local client or other approved host profile against the broker. No outbound worker, BYOK or ChatGPT prerequisite. |
| V · view service and trusted UI | F | Implement scoped personal creation and editing through the shared service, with inspection, undo, delete, revocation and render-time checks. Prove independently with synthetic callers. Persistent/shared authority is separate. |
| U · product and independent reviewer | R **and** V **and** (M **or** A), on one compatible profile | Demonstrate the live workflow below with explicit source and processor approval. A verified outbound route can substitute for M; neither route inherits evidence from the other. |

```mermaid
flowchart TD
    G["G0 Baseline merged"] --> F["F Shared broker"]
    F --> R["R GitHub reads"]
    F --> V["V Personal edits"]
    F --> M["M Inbound MCP"]
    F --> A["A Outbound agent"]
    M --> O{"Either verified route"}
    A --> O
    R --> J{"All three"}
    V --> J
    O --> J
    J --> U["U Live personalised Dek"]
    M --> T["T Remote ChatGPT"]
    M --> S["S Personal hosted phase 2"]
    F --> W["W External actions"]
    F --> E["E Enterprise profiles"]
```

[Diagram source](docs/diagrams/delivery.mmd). F applies to each profile; M
includes the neutral gateway and the selected client checks. For a remote
ChatGPT demonstration, verify the gateway first and add T to that route only.
S is an optional personal hosted experiment, separate from T; nothing depends
on it.
Offline design and synthetic work can proceed in parallel without relaxing
release dependencies.

### U: the live demonstration

Ask an authorised agent for “my open PRs and failing builds, grouped by
repository”, then move the most urgent items up without repeated layout
approvals, code changes or a restart. Include security findings when separately
authorised. Compare results and omissions with the approved sources, show
freshness and keyboard access, reject a stale edit, undo, revoke and verify
deterministic refresh **without further inference**. Record the actual route,
released fields, request cost or unknown cost, latency and limits. No provider
write. Follow with time-zone-aware changes since yesterday, release readiness
and an attributed announcement draft, never automatic publication.

### Independently gated work

| Owner | Dependency and scope |
|---|---|
| T · remote integration | Neutral M controls plus independently reviewed reachability, actual host eligibility and OAuth interoperability. Custom MCP connectors are documented for Business and Enterprise/Edu only. Preserve free customer-managed remote access. The assessed Enterprise tunnel is blocked and is not a Plus route. |
| S · personal hosted, optional phase 2 | Neutral M controls plus the S [capability gate](docs/THREAT-MODEL.md#capability-gates) for one of two [candidate routes](docs/adr/0007-inbound-mcp-interface.md#optional-phase-2-personal-hosted-connectivity): Sites egress or direct plugin MCP. Separate from T; neither route is proven for personal Plus, and either fails without sound identity and custody. One request to an isolated fixture-only broker; the phase 1 plugin stays untouched. Nothing depends on S. |
| A · outbound adapter | F plus the [scoped inference release gates](docs/THREAT-MODEL.md#scoped-inference-release-gates-reviewed-22-december-2026) and the [accepted adapter boundary](docs/adr/0003-agent-transport.md#accepted-provider-neutral-target-boundary). [Linux x64 sandbox, failure and broker-negative qualification](docs/THREAT-MODEL.md#22-december-2026-release-qualification) now has deterministic evidence; provider trust/terms remain explicit operator choices. Qualify the actual route and supported deployment, not the historical general-sandbox checklist. Broker-mediated BYOK is a separate feasibility candidate, not a required purchase or fallback. Other documented agents can qualify separately. |
| W · action connectors | F plus destination-specific authority, target verification and independent review. Gate comments, reviews, approvals and Discord publishing separately. No worker requirement for paths that never launch one. |
| E · deployment owners | F plus the applicable managed network, federation, vault, hook or packaging evidence. A required control blocks that deployment until proven; optional extensions do not block others. |

Parallel feasibility research is neither a release dependency nor authority
to expose the broker. Broader connectors, history/export, signed clients and
multi-user operation follow
their own reviews. Optional [managed connectivity](docs/adr/0007-inbound-mcp-interface.md#reachability)
and directory distribution remain future possibilities, not a SaaS build.
The complete Apache-2.0 self-hosted core, including all security, remains free.

## Release rule

Apply the [positive and negative gates](docs/THREAT-MODEL.md#capability-gates)
for the advertised capability **and** deployment profile. Record exact revision,
OS/architecture, storage and vault, network path, mandatory controls, client
and provider versions, redacted outcomes, independent reviewer, limitations
and rollback. Compare startup, RSS/CPU, refresh and interaction latency with
[fixture measurements](docs/BENCHMARKS.md) on claimed hardware. A cross-build,
different OS, mock vault or provider success is not transferable evidence.
Disable unsupported combinations explicitly. No universal all-provider,
all-platform or enterprise launch gate.

## Operator decisions and blockers, in priority order

Only non-secret choices belong here. Provision secrets solely through an
approved trusted flow. Pending decisions stop the affected boundary, not
unrelated offline engineering.

1. **F — authority and custody:** name the supported profile, policy owner and reviewer; approve principal mapping, data migration/recovery, vault testing, origins, egress, required checks, classification and disclosure budgets, consent lifetime, audit retention and unknown-outcome reconciliation.
2. **R — collection:** choose host, disposable account, repository IDs, authentication method, read scopes, polling limits and test window. Approve the exact reads separately; no ambient developer credentials.
3. **M — client authentication:** for a same-machine client, decide whether to allow [local registration](docs/adr/0007-inbound-mcp-interface.md#local-registration-without-an-identity-service) after verifying endpoint and keychain support and reviewing bearer replay risk. No identity service is required for that profile. Remote HTTP requires an approved OAuth issuer and client mode.
4. **V/U — personal workflow:** review the proposed ADR and grants for the chosen M or A path. Select a distinguishable registration, handling policy, fields, purpose, expiry, view quotas and audience. Authorise a synthetic integration first, then the exact live transfer and demonstration independently. Private data is a separate decision.
5. **Conditional routes:** for T require network and workspace approval, exposure and teardown plan; for A approve provisioned artifacts, isolation, model, endpoint and spending ceiling. For S choose one route, then separately approve the isolated fixture broker, any exposure, registration, issuer and the single request. For W approve each operation, actor, target, payload, audience and cleanup separately. For E obtain the applicable control owners' sign-off. No implied consent across routes.
