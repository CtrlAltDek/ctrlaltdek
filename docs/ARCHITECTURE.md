# Architecture (initial proposal)

## Overview

```mermaid
flowchart TD
    U["Browser / PWA / native client"] --> C["Trusted control API"]
    S["Registered sources"] --> K["Collectors"]
    K --> D["Encrypted runtime store"]
    D --> V["View service"]
    V --> U
    C --> P["Policy and consent"]
    P --> A["Agent adapter"]
    A --> V
    A --> P
    P --> B["Execution broker"]
    B --> T["Scoped target adapters"]
    B --> H["Required security checks"]
    B --> Q["OS keychain"]
```

The arrows describe logical flows. The view service independently validates every proposed update. The policy engine gates data transfer to the agent as well as target operations. All connector/network actions go through enforced capabilities. Agent-originated requests do not grant permission.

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
  "columns": [
    {
      "id": "reviews",
      "title": "Needs review",
      "renderer": "feed",
      "sourceIds": ["registered-github-prs"],
      "query": {"status": "open"},
      "width": "normal"
    }
  ]
}
```

Patch requests carry workspace and view IDs, expected base revision, proposed fields and limits. Server controls actor and new revision. Use a closed schema with strict field/size/depth limits, allowlisted renderer kinds, bounded queries and source IDs resolved against authorisation. Never interpret script, HTML, network URLs, arbitrary expressions, shell, action handlers or secret values as view configuration. Render all source/model text inertly. Reject stale updates, show conflict and preserve last valid view. Restore through a new revision. Patches cannot grant access, initiate privileged actions or obscure trusted notices.

## Connector and adapter contracts

Define independent interfaces for collection and action execution. The provider advertises its concrete operations, authentication scheme, payload schema, required scopes, expected target identity and ability to check state/idempotency.

Operator selects a connection profile (provider, base origin, account/tenant, credential reference, operation allowlist and data scope). A Git collector operates on selected repos/refs only; forge reviews come from the forge API. A social channel/profile has an explicit audience and separate retrieval and publish operations. Generic API/HTTP support means validated registered endpoints, with read/write separate. A connector should never accept arbitrary request URLs or unrestricted methods from an agent.

## Agent contract

Agent adapters expose discovery, availability and supported transport/capability metadata, bounded request submission, cancellation, structured result and usage. Model selection, credentials and permitted egress are operator-managed. Use the documented Copilot CLI or SDK transport first. Verify platform/version/auth and supported controls in upstream documentation before implementing. No assumed generic “gh copilot API”. As of the bootstrap, cARL reports Copilot, Claude Code, Codex and Antigravity as production-validated harnesses, and Cursor as theoretical. That is compatibility context, not an inherited implementation or dependency. A local CLI may call a remote inference endpoint; treat that transfer separately even when the executable is local.

Adapters must not grant host privileges. Use a least-privilege isolated worker with no ambient credentials, host filesystem mounts, uncontrolled tools or egress. Broker-provided narrow tools return only approved data. If enforceable isolation is unavailable, use a constrained documented API transport or disable the unsafe mode. Do not treat the model's promise or a prompt as policy enforcement. No automatic agent installation, login, plugin loading or execution of discovered hooks.

## Action lifecycle

1. Agent proposes a typed operation against a registered connection.
2. Resolve effective actor, provider, tenant, destination, audience, source provenance, data fields, payload, target revision, processor, operation and risks in the trusted broker. Rewrites from approved hooks require re-evaluation.
3. Enforce organisation policy, source read grants, destination operation grants and source-to-destination/model transfer permission separately.
4. Trusted UI displays the effective request and material data. Operator chooses an available consent scope or denies. Default deny on ambiguous scope, unknown data flow, missing authentication or required controls.
5. Recheck current policy, grant validity, credential state, target identity, hooks and revision immediately before execution. For PR approval bind the reviewed head SHA; use provider-supported conditional operation where possible; otherwise document the race and deny if the required assurance is missing. If material facts change, require fresh authorisation.
6. Execute only the scoped operation with the matched account. Use bounded timeout, replay protection, idempotency where possible and conservative recovery. Never auto-retry an ambiguous side effect.
7. Record a redacted, access-controlled result, including who requested, approved and executed, policy/consent and operation identifiers, timing, outcome and available provider request ID. Distinguish denied, failed, succeeded and unknown.

### Consent

Grant record should identify human/workspace, agent and processor/route, acting account, source(s)/fields/classification, destination service/account/tenant/audience, operation, policy version, scope, expiry/use constraints and creation/revocation evidence. Bind exact approval to payload digest and resource revision. A bounded repeat rule explicitly enumerates admissible data and target scope; no unbounded wildcard trust. Revocation cancels unstarted actions and invalidates pending consent; executed remote effects may be irreversible. Scheduled jobs use the same checks at execution time. Admin/policy changes require trusted control-plane authorisation and cannot be delegated through views.

## Credential and data custody

| Deployment | Credential/key custody | Browser/session |
|---|---|---|
| Windows self-hosted | Windows Credential Manager / platform-protected secret storage | Secure session with broker |
| macOS self-hosted | macOS Keychain | Secure session with broker |
| Ubuntu and Debian | Secret Service (libsecret-compatible provider) | Secure session with broker |
| Corporate broker | Approved OS-backed provider or explicitly configured, reviewed enterprise vault/workload identity | SSO/passkey in future; least privilege |
| Future hosted coordination | Customer-paired broker retains connector secrets; encrypted relay | Scoped session, encrypted sync |
| Potential hosted execution | Separate design and operator-authorised hosted KMS/HSM/secret store; tenant isolation | Strong identity, session controls and explicit custody disclosure |

MVP platform stores must be functional and unlocked. No fallback to plaintext or an automatically created file vault if a store is unavailable (including headless Linux); fail closed for authenticated operations. Document and test explicit provisioning of any future headless approved store. Secrets are opaque handles outside UI and prompts. Connectors obtain short-lived/scoped tokens where supported. Never put shared provider secrets into browser JS, IndexedDB/localStorage, view documents, environment files, telemetry or audit logs.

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
