# Architecture: one broker, two agent paths

**Give your agents a screen of their own without giving them control of yours.**

This is the proposed post-feasibility design, not live authorisation. The
[implementation record](THREAT-MODEL.md#implementation-status-m0m1-december-2026)
separates the fixture baseline and opt-in reads from experiments and release gates.
Keep the [lightweight Go service and browser](adr/0001-initial-runtime.md),
free Apache-2.0 self-hosted core, independent of other products and of hosted services.
Bring an agent and model, including an existing subscription where supported.
Custody, policy, consent and enforcement always belong to the free core.

## Overview

```mermaid
flowchart TD
    U["Operator browser"] --> C["Trusted control listener"]
    H["External agent host"] <--> M["MCP listener"]
    C --> B["Broker policy and consent"]
    M <-->|calls and gated replies| B
    W["Untrusted zero-egress outbound worker"] -->|job proposal| B
    B -->|broker-authorized projection| A["Trusted credential-bearing provider adapter"]
    B -->|broker authority, policy and token callback| A
    A -->|destination-only confined egress| P["Provider endpoint"]
    B <-->|scoped reads| R["Registered collectors"]
    B <--> V["View service"]
    B <--> L["Protected ledger"]
    B --> K["OS vault and required checks"]
    B -->|separate decision| D["Destination adapter"]
```

[Diagram source](diagrams/broker.mmd). Arrows show logical calls, not network permissions.
The control listener owns pairing, grants and decisions. The MCP node represents
separate [local registration](adr/0007-inbound-mcp-interface.md#local-registration-without-an-identity-service)
and remote OAuth listeners. Neither accepts the other's credentials or exposes
control operations. The broker checks every release
of data, including replies over an existing connection. Only broker adapters
resolve connector credentials and initiate external operations.

Keep an always-available, labelled `SIMULATED` profile with no external effects.
Separate live and fixture identities, roots, keys, grants, queues, caches and events;
reject mixed configurations and cross-profile restore. This is a target, not a
claim about today's [opt-in sources](adr/0005-live-read-connectors.md).

### Trusted provider-adapter decision

The provider-adapter form is a target architecture, not an implemented control:

- The **trusted broker** retains authority. It authorizes the complete transfer,
  resolves credentials from broker custody, issues the single-use session
  callback, applies policy and destination scope, validates results and records
  durable decisions and outcomes. A worker cannot substitute for this authority.
- The **untrusted, zero-egress agent worker** proposes bounded typed jobs to
  the broker, but receives no credentials or provider route. It cannot contact
  the provider or destination, and it does not forward or substitute an approved
  projection. The broker independently authorizes and delivers that projection
  to the trusted adapter.
- A **trusted credential-bearing provider adapter** is a separate, isolated
  process boundary for SDK/CLI authentication and inference. It may receive a
  raw short-lived token through the broker callback and is therefore trusted
  more than the worker, but it is not trusted to discover policy or custody.
  Its source, vault, policy, consent and arbitrary host filesystem access remain
  unavailable.
- The adapter's **destination-only egress** means a kernel/network policy permits
  only named provider destinations and broker-controlled routes. It is not
  operation-level semantic enforcement. Native authentication, refresh, model
  discovery, inference transport and telemetry can remain opaque to the broker;
  an inference callback or proxy log does not prove what all SDK/CLI traffic
  did. The accepted target uses destination-level controls plus explicit,
  informed trust disclosure for that opaque native traffic; it does not claim
  operation-level semantic mediation that destination controls do not provide.

This separation does not make adapter compromise harmless. A compromised adapter
can misuse a delivered token and an approved destination, disclose memory or
session state, route an opaque native operation, or send discovered/telemetry
traffic within its permitted reachability until expiry or revocation. It can
also observe the approved request and whole runtime state. The broker cannot
recall disclosed data or guarantee endpoint-visible processing; provider and
downstream Auto routing remain outside broker control after release. These
consequences must be disclosed in consent and never hidden behind “isolated”.

## Core and runtime separation

**Git-managed:** component registry, semantic renderers, schema/validators, provider adapters, broker/policy implementation, storage migrations, defaults, test fixtures, packaging and documentation. Changes ship through ordinary reviewed commits.

**Runtime:** per-workspace source descriptors, mappings, encrypted observations, view definitions, revisions, preferences, consent records and audit events. Keep runtime data outside the checkout under platform-appropriate application data directories. Partition protected policy/consent storage from agent-editable state and enforce separate write access. Profiles may export sanitised view configurations with no credentials or observations. No runtime modification of source/build assets.

## UI and data

- Use a small browser client with trusted, statically bundled components (list, table, status, feed, chart, text summary and link). Rapid updates should be low CPU and bandwidth.
- Desktop workspace contains full-height columns with independent scrolling and horizontal overflow. Mobile can switch between columns. The trusted shell owns sources, action inbox, grants, hook status, settings and history. Accessibility requires semantic labels, visible focus and text/status paired with colour.
- Collect periodically with configurable bounded intervals, backoff, conditional requests, rate-limit handling, dedupe, cancellation and refresh timestamps. Show freshness/error/stale state; never silently substitute sample data for live data.
- Collectors normalise bounded data with provenance, classification and observation timestamp. Agent receives only fields allowed for the chosen processor. Treat retrieved content and model output as untrusted data.
- Stream incremental events using server-sent events or a measured alternative. Support reconnect/resync, monotonic cursors, bounded queues and fallback snapshot. Do not invoke an agent for each ordinary refresh.
- New dashboard types should ordinarily require only configuration using supported renderer types and approved mappings. New privileged capability requires a core code review.

## Versioned view contract (illustrative)

```json
{
  "schemaVersion": 1,
  "id": "release-watch",
  "title": "Release watch",
  "revision": 3,
  "lifetime": "temporary",
  "expiresAt": 1800000000,
  "columns": [
    {
      "id": "reviews",
      "title": "Needs review",
      "renderer": "feed",
      "sourceIds": ["registered-github-prs"],
      "query": {"status": ["open"]},
      "width": "normal"
    }
  ]
}
```

Patch requests carry workspace and view IDs, expected base revision, proposed fields and limits. Server controls actor and new revision. Use a closed schema with strict field/size/depth limits, allowlisted renderer kinds, bounded queries and source IDs resolved against authorisation. Never interpret script, HTML, network URLs, arbitrary expressions, shell, action handlers or secret values as view configuration. Render all source/model text inertly. Reject stale updates, show conflict and preserve last valid view. Restore through a new revision. Patches cannot grant access, initiate privileged actions or obscure trusted notices.

### Who may change what

| Authority | Allowed effect | Boundary |
|---|---|---|
| Personal presentation | Direct create and edit of temporary private views under explicit, revocable operator grant | Bind agent registration, owner, workspace, allowed views or creation namespace, sources, fields, patch kinds, TTL, expiry, rate, storage and revision quotas. No prompt per covered edit. |
| Persistent or shared presentation | Save, extend lifetime, publish to viewers, change owner or audience | Separate trusted approval or justified narrow standing grant for that transition, retention, owner and exact audience. No implicit promotion from personal. |
| External operations | Submit a typed pending proposal only | No execution grant lookup, spending, approval, recheck or dispatch on an agent call. Only a separate trusted decision can advance it. |

Validate the entire proposed revision again at commit, attributing it to the
authenticated proposer and grant. Without edit authority, at most offer a
separately authorised draft for trusted review. The operator can inspect history,
restore, delete and revoke modification authority. Revocation stops pending and
future edits; it need not delete existing layouts. A layout cannot register or
refresh a source, widen access, change policy, consent or processor grants,
embed hidden actions, or cause network, model or provider calls.

Resolve each viewer's current permissions **before** rendering, querying, counting
or reusing a revision, including titles, history, cached snapshots and event
replay. Invalidate stale projections and stop affected streams on revocation.
Neither the author's rights nor a stored summary confer visibility.

For example, “Create a Dek covering my GitHub projects, prioritise outstanding
security findings, move failing builds to the top and group everything by
repository.” A single personal grant can cover successive layout changes over
already authorised data. Use bounded, reviewed grouping and sort options, not
generated expressions. Security alerts require their own read scope; absent
permission is not “zero findings”. Grouping is a design target, not a claim
about the [current query schema](../internal/view/view.go).

## Connector and adapter contracts

Define independent interfaces for collection and action execution. The provider advertises its concrete operations, authentication scheme, payload schema, required scopes, expected target identity and ability to check state/idempotency.

Operator selects a connection profile (provider, base origin, account/tenant, credential reference, operation allowlist and data scope). A Git collector operates on selected repos/refs only; forge reviews come from the forge API. A social channel/profile has an explicit audience and separate retrieval and publish operations. Generic API/HTTP support means validated registered endpoints, with read/write separate. A connector should never accept arbitrary request URLs or unrestricted methods from an agent.

## Agent and processor boundary

- [Inbound MCP](adr/0007-inbound-mcp-interface.md): a local or remote host calls a narrow gateway. No broker-launched model worker or BYOK dependency. Even a local host can send data elsewhere. Host-specific integrations, such as a ChatGPT plugin, are adapters to this gateway, never core dependencies.
- [Outbound](adr/0003-agent-transport.md): the broker initiates a bounded task. A worker, if used, is isolated from creation and cannot itself contact the model. No MCP gateway dependency.

Both use the same broker contracts. Separate source read, local processing,
model transfer, presentation, proposal, review, publish, other write, export,
tool and administration. Effective permission is the **intersection** of
authenticated subject and client, applicable token scopes, deployment and
network policy, organisation policy, source and destination permissions,
processor grant, specific operation grant and required checks. A missing
required input or any deny wins. A successful connection grants no data access.

An outbound **provider adapter** is a distinct trusted component, not the
agent worker. The worker remains zero-egress and credential-free. A provider
adapter, if implemented, receives only the broker-authorized inference
projection through a bounded provider-neutral interface. It is credential
bearing because some SDK token callbacks release raw access tokens to the
runtime. Its source, broker-policy, vault and tool access remain absent, and all
network reachability must be independently confined from process creation.
Destination-only confinement is not evidence that native auth, discovery,
inference or telemetry is operation-controlled or transparent.

This design is accepted as a target decision. Experimental protocol, launcher,
channel and OAuth pieces exist. A product-side Apex exchange coordinator now
connects the broker's managed-egress and credential exchange to the experimental
supervisor lifecycle interface. A trusted-only in-process app entrypoint binds
an exact selected view and returns the bounded message from the broker's
retained, validated response, with a broker-owned proposal only when a valid
patch is present; it does not apply the proposal. Both handoff entry points
remain hard-disabled, and the default app has no configured live broker or runner.
Trusted in-process setup can now bind a persistent live app to the existing
five-submission Apex trial broker and its own view service. This does not
configure a runner, collect credentials, or enable inference.
Trusted startup can also resolve that trial configuration after opening the
profile's store and audit, allowing credential readiness to be checked before
the broker is constructed. Missing credentials or invalid setup stop startup;
the broker is not replaced while requests are active.
The authenticated operator API accepts a selected-view prompt, but cannot configure
the runner: its launch binding is injected explicitly by trusted in-process code.
Fixture and unconfigured requests fail closed. Synthetic tests use a
fake supervisor, in-memory fixture credentials and a local rejecting proxy; they
do not establish runtime containment or actual inference. The concrete Apex
manager remains in the separate research module. The actual process boundary,
key lifecycle, network capture, proxy behavior, opaque native traffic and
independent containment gates remain outstanding; see
[ADR 0003](adr/0003-agent-transport.md#accepted-provider-neutral-target-boundary) and
its [architecture](diagrams/copilot-adapter-architecture.mmd) and
[trust-boundary](diagrams/copilot-adapter-trust-boundaries.mmd) diagrams.

The paired control API's `GET /v1/agent/copilot-auto` currently returns
`{"available":false,"reason":"Copilot Auto runtime is disabled"}`, including
when a launch binding is injected. `POST /v1/agent/copilot-auto` requires a
session, CSRF token and approved origin. Its strict JSON body is
`{"prompt":"...","workspace":"personal","viewId":"...","revision":1}`.
The prompt is 1–1000 characters and nonblank, identifiers use the standard
view identifier format, and revision is a positive integer. On confirmed
success it returns `{"message":"...","proposal":null}` or a broker-owned
proposal in place of `null`; it never applies a proposal. Invalid bodies
return 422. Unavailable or unconfirmed execution returns 503 without internal
error details and must not be automatically retried. The runtime remains
disabled even with the process-local launch binding.
Availability is advisory, not transfer authorization: the runtime gate, a valid
trusted launch, a matching live app/view binding and current broker transfer
consent are all required. The request path rechecks the binding and consent.

### Registration, not provider name

1. Derive origin, proposer and job/session from authenticated broker context, never request fields. Bind installation, mode, workspace, authorising principal, delegated subject, authenticated client registration and its generation. Keep the acting connector account separate.
2. Assign a distinct processor registration to that context, provider **and** agent host, route, model or permitted processing chain, and versioned trust profile (retention, training, onward use, residency). Record account, organisation and workspace attributes with issuer/evidence and `verified`, `operator-asserted` or `unknown` status. OAuth subject does not prove an external host account. Deny if a required distinction cannot be verified.
3. Personal ChatGPT, managed ChatGPT and another user's connection never inherit one another's trust through `openai:chatgpt`. Require distinguishable, separately enrolled bindings; if two contexts cannot be distinguished, do not grant the stronger access to either. Personal-only visibility, client labels, provider egress addresses and unsigned headers do not verify a principal or workspace; unknown stays unknown.
4. Issue a separately identified, inspectable processor grant in trusted control. Bind registration and generation, proposer, purpose, capabilities, source scope, classification ceiling, field projection, expiry, use and disclosure limits, catalogue, trust and security-policy versions. No default, even for public data. On revocation, re-registration, identity or material profile change invalidate old bindings, pending work and cached authorisations; require fresh consent, not an edit in place.

### Whole-message transfer

Authorise the complete, final serialisation before it crosses a boundary.
For outbound include prompt, templates, channels, views, IDs, titles, source
metadata, attachments and model options even with zero items. For inbound
include [every response surface](adr/0007-inbound-mcp-interface.md#response-boundary).
Check release to a worker and recheck the actual provider request independently.

Resolve trusted lineage and field classifications before selection, search,
aggregation and projection. Derived outputs, including model text and view
metadata, inherit at least the join of all contributing classifications and
restrictions. Withhold unknown lineage or incomparable flows. Minimise, project,
redact secrets and mark untrusted content; none of these lowers classification.
Constrain queries to approved shapes and account durably for cumulative
disclosure across tools, pages, sessions and related grants for the same subject,
workspace, processor and data scope. Track distinct records/fields and query
windows; bound or disable differencing-prone aggregates. Re-registration must
not reset the budget. Deny unaccountable queries. Byte and rate caps alone are
not an information budget.

## Action lifecycle

1. Accept an agent's typed operation only as a pending record through a proposal-only interface. Broker-assigned origin survives restart and cannot be relabelled by a client or scheduler.
2. Resolve effective actor, provider, tenant, destination, audience, source provenance, data fields, payload, target revision, processor, operation and risks in the trusted broker. Rewrites from approved hooks require re-evaluation.
3. Enforce organisation policy, source read grants, destination operation grants and source-to-destination/model transfer permission separately.
4. Trusted UI displays the effective request and material data. Agent-originated operations need an independent operator decision bound to this action and digest; a matching saved execution grant is insufficient. Default deny on ambiguous scope, unknown data flow, missing authentication or required controls.
5. Recheck current policy, grant validity, credential state, target identity, hooks and revision immediately before execution. For PR approval bind the reviewed head SHA; use provider-supported conditional operation where possible; otherwise document the race and deny if the required assurance is missing. If material facts change, require fresh authorisation.
6. Commit the dispatch claim below, then execute only the scoped operation with the matched account. Use bounded timeout, replay protection and provider idempotency where possible.
7. Record a redacted, access-controlled result, including who requested, approved and executed, policy/consent and operation identifiers, timing, outcome and available provider request ID. Distinguish denied, failed, succeeded and unknown.

### Durable decision and dispatch

Use a versioned canonical digest over the resolved identity and registration
context, operation, purpose, account and credential generation (never secret),
route, target ID/revision, audience identity and visibility, exact payload,
source references and versions, provenance, classifications, fields, risk,
policy versions and required hooks, versions and effective transformations.
Bind decisions, checks and claims to it. Reject unbound legacy grants. Bounded
repeats for eligible non-agent workflows enumerate allowed variations and still
need a fresh effective digest and current checks for each use.

For a dispatch or disclosure, serialise revocation and competing uses with a
single durable commit of the unique claim, consumed allowance, budget and
redacted audit intent **before** external I/O. For example, keep authoritative
evidence alongside policy in one transaction; independent writes to today's
[two databases](adr/0004-storage-encryption.md) are not atomic. Block on
policy, persistence, check or required audit failure. Recheck at handoff,
cancel unsent work on revocation, and never let a stale queue item confer
authority. Distinguish intent, local release and observed outcome. If a crash,
disconnect or failed outcome write leaves execution uncertain, preserve
`unknown`, stop further dispatch on inconsistent state and reconcile explicitly.
No automatic retry, release of reserved uses or claim of exactly-once delivery.

## Credential and data custody

The provider-neutral custody proposal, including headless unlock, container
boundaries, enterprise workload identity and recovery gates, is recorded in
[ADR 0009](adr/0009-headless-vault-and-provider-custody.md). Its diagram is
[vault-custody.mmd](diagrams/vault-custody.mmd). The explicitly selected local
headless backend and container wrapper are experimental; neither is approved
for production credentials or network exposure.

This section covers broker custody: connector and source credentials and broker
signing, encryption and data keys. An external MCP client's own authentication
credentials and keys, and the OAuth tokens it presents, stay with that client;
the broker verifies them and keeps at most a verifier or binding. See
[credential custody](adr/0007-inbound-mcp-interface.md#credential-custody).
Never give a client broker connector credentials or forward a bearer between
client and connector, and refuse runtime keys for broker access held outside
broker custody.

| Deployment | Credential/key custody | Browser/session |
|---|---|---|
| Windows self-hosted | Windows Credential Manager / platform-protected secret storage | Secure session with broker |
| macOS self-hosted | macOS Keychain | Secure session with broker |
| Ubuntu and Debian desktop | Secret Service (libsecret-compatible provider) | Secure session with broker |
| Headless Linux | Experimental Argon2id-protected local vault; operator unlock required after restart | Local loopback only; not production-approved |
| Corporate broker | Approved OS-backed provider or explicitly configured, reviewed enterprise vault/workload identity | SSO/passkey in future; least privilege |
| Future hosted coordination | Customer-paired broker retains connector secrets; encrypted relay | Scoped session, encrypted sync |
| Potential hosted execution | Separate design and operator-authorised hosted KMS/HSM/secret store; tenant isolation | Strong identity, session controls and explicit custody disclosure |

Desktop OS stores must be functional and unlocked. The headless local vault is an explicit opt-in, never an automatic fallback; all backends fail closed when unavailable. No plaintext fallback is permitted. Secrets are opaque handles outside UI and prompts. Connectors obtain short-lived/scoped tokens where supported. Never put shared provider secrets into browser JS, IndexedDB/localStorage, view documents, environment files, telemetry or audit logs.

Encrypt sensitive records, local queues, backups and export data using vetted authenticated encryption (e.g. AES-GCM with unique nonces, associated data binding tenant/workspace, table/record and schema version). Protect independent data keys using OS-backed wrapping keys. Keep metadata minimised; define schema/rotation, backup and loss/recovery behaviour. Verify database, indexes, journaling, temp files, crash logs and backups for plaintext exposure. TLS for remote links. Browser sessions use secure, HttpOnly and SameSite cookies where appropriate, CSRF protection, strict origin/host checks, CSP and no sensitive persistent offline caching. Localhost is also a trust boundary. Bind local by default, require authenticated pairing for remote access, and protect against DNS rebinding.

## Enterprise network and hook controls

Expose versioned activity routes by operation family. Illustrative namespace (ADRs must specify final methods):

| Activity | Route family |
|---|---|
| Read | GET /v1/read/github/pulls |
| PR approval | POST /v1/review/github/approve |
| Publish | POST /v1/publish/discord/message |
| Public publish | POST /v1/publish/public/... |
| Other write | POST /v1/write/... |
| Export | POST /v1/export/... |
| Model inference | POST /v1/inference/... |
| Admin/policy/consent | /v1/admin/... |
| Tool execution, later | POST /v1/tools/... |

No privileged generic RPC/tunnel, arbitrary URL relay or bypass route. Future deployments may put activity families on separate configurable hostnames and provide a machine-readable policy/egress manifest. Honour system proxy, configured enterprise trust roots, certificate verification and configured network policy. Never silently fall back to another route on a denial. SASE/CASB visibility depends on TLS inspection, steering, timing and topology; encrypted relays/host-only rules/local or scheduled operations may obscure method/path. Enforce the same policy on the broker and its egress; publish network control limitations.

Discover configured harness hooks with origin, trust, version, stage and approval state. Distinguish discovered/configured, verified/observed, denied, unavailable, timed out and out-of-scope. Trusted integrations may transform context (Headroom) or wrap commands (JFrog Boost); evaluate actual effective target and data, and preserve configured required checks. Repository-provided hook code is untrusted until an operator explicitly approves origin and capabilities. Required hook unavailable, unverified or denied means block protected operations. Show redacted hook evidence in columns. Core must not rely on native hooks for operations they cannot intercept.

## Extensibility

Keep stable, versioned internal interfaces and contracts for connectors, agents and validators. Consider WASM/WASI for future untrusted/portable modules with narrowly granted host imports and explicit resource/memory/time limits. WASM alone does not prevent exfiltration or enforce authorisation; the broker owns network/secrets. No plugin system with ambient host access in MVP.
