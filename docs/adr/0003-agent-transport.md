# ADR 0003 — Agent transport and the Copilot adapter

Status: **managed Copilot inference accepted on the qualified Linux x64
deployment** (December 2026). Normal builds support configured user-requested
inference without expiring trial consent or mandatory submission budgets.
OS credential custody, pinned isolated execution, mediated egress, source/data
authority, hooks, revocation and durable pre-send audit remain required.
Projection/resource limits apply per request; view mutations still require
a separate operator decision. Provider opacity and Auto routing are disclosed,
configurable trust choices. Other runtime profiles and provider writes are
not qualified by this decision. APEX is not a product dependency.

The experimental assessments below are historical evidence, not standing
requirements to renew production inference approval.

## Historical trial scope

On 21 December the operator authorized a time-limited Apex experiment for up to
five additional broker-authorized submissions using ordinary prompts and
explicitly authorized public or synthetic selected-view data. The previously
deployed 200-submission, metadata-only approval expired; it does not authorize
this scope. It was replaced with a fresh one-hour approval, retaining the
global 200-submission cap and ledger. The first browser attempt under the new
scope returned an unconfirmed outcome; treat it as potentially dispatched and
do not retry automatically. Check the audit and pending-proposal surfaces
before any further submission. This does not approve general release or
redistribution. Synthetic live inference has succeeded, but isolation has not
been independently verified throughout the native runtime's lifetime.

Selected-view filters are applied locally. The query text is excluded from the
model request unless separately consented. Selected-view items are limited to
public-classified live sources and, only when separately consented,
public-classified synthetic sources with fixture provenance; both use the
approved field projection. Source access, provenance, secret checks, explicit
consent, processor authorization and broker authority remain mandatory.
Provider write operations and agent tools remain disabled. These controls do
not establish production isolation or operation-level visibility into opaque
provider traffic.
An offline lifecycle regression verifies that a manager cleanup failure remains
an unknown outcome even when an action also fails, and that later cleanup steps
are still attempted. This does not verify actual host or runtime containment.

## Context

The original plan targeted Copilot first and contemplated passing a dedicated
token to a worker. That live path was **not** accepted. Retain the provider-neutral
contract and permanent offline fixture mode. Propose broker-only custody instead,
with [inbound MCP](0007-inbound-mcp-interface.md) as an equal, independent path.
Neither transport must ship before the other.

## Agent contract (implemented)

`internal/agent` defines a transport-independent contract:

- **Input:** [the runner](../../internal/agent/agent.go) filters items against `OrgPolicy.Processors`, not prompts, channels, identifiers, views or source metadata. It attempts `model.transfer` before submission without enforcing append success. This is neither whole-request authorisation nor evidence of delivery.
- **Output:** a closed JSON schema (`message`, `createView`, `patch`, `proposals[]`, `usage`), decoded strictly (unknown fields, duplicate keys and case variants rejected). View changes use the revisioned view service. Fixture proposals can match saved grants; that behaviour is **not** the proposed live boundary.
- **Fake adapter:** deterministic, offline, clearly labelled `SIMULATED`, with adversarial examples (schema injection, secret exfiltration).

- **Detection:** [Copilot.Submit](../../internal/agent/copilot.go) returns `ErrDisabled`. An installed binary or optional version probe proves neither identity nor containment.

## Offline evidence: subscription inference blocked for the evaluated pair

The spike used [Microsoft Copilot Go SDK v2.0.15](https://github.com/microsoft/copilot-sdk/releases/tag/v2.0.15),
[runtime 1.0.128](https://github.com/github/copilot-cli/releases/tag/v1.0.128),
[protocol 4](https://github.com/microsoft/copilot-sdk/blob/v2.0.15/go/sdk_protocol_version.go)
in fresh network-denied Linux amd64 containers. Under **no GitHub/Copilot
credential in the worker and no direct worker network**, the documented
subscription flow was not feasible:

- Without credentials a session could open, but a turn was signed out. A local model catalogue did not establish entitlement.
- Inert token variants delivered a value to the runtime; validation or managed telemetry preparation attempted GitHub access outside model callbacks. [Token provision](https://github.com/microsoft/copilot-sdk/blob/v2.0.15/go/github_token_provider.go) returns a token or cancellation, not broker-held delegation. [Proxy selection](https://github.com/microsoft/copilot-sdk/blob/v2.0.15/go/network.go) could refuse, not complete, the exchange.
- None of ten subscription scenarios reached an HTTP or WebSocket model callback. Two keyless synthetic BYOK controls with CAPI off reached deny stubs. A refused WebSocket open led to HTTP fallback; [unset handlers may forward](https://github.com/microsoft/copilot-sdk/blob/v2.0.15/go/copilot_request_handler.go).

No live inference, entitlement, post-login behaviour, cost or production sandbox
was verified. This does **not** exclude other documented subscription-backed
transports or future versions. Reopen this route only with evidence for the
entire supported flow, including discovery, authentication, renewal, mandatory
policy and telemetry, under unchanged isolation. No private API emulation.

## Versioned upstream evidence and revised scope

The v2.0.15 / CLI 1.0.128 finding above is preserved as-is and remains valid for
its tested conditions. It is not a general impossibility result. The following
newer public interfaces justify a new, offline-only experiment; none proves the
complete authentication or network path is mediable.

| Artifact | Pinned identity and provenance | Compatibility / limitation |
|---|---|---|
| Microsoft Copilot Go SDK | `github.com/microsoft/copilot-sdk/go/v2@v2.0.16`, tag commit `14faabdd6c979854d1302eb4468a48efbfb810c4`; Go module checksum `h1:T8RSbUSuagzEzJZJ36+WQ5w04itMaMjsgkmwis4b4lk=` and go.mod checksum `h1:ViVeY48/wXNIbs0Uukj9lSbZQ/9/nobLX0yA3SEA2+o=` | SDK declares Go 1.26+; repository toolchain 1.27.5 is compatible. This is a Go API dependency, not an isolation boundary. |
| Copilot CLI runtime | Release/tag `v1.0.129`, commit `cc9d08e44b36bf16a0a9b157e817d488cd10262d`; Linux ARM64 asset `copilot-linux-arm64.tar.gz`, 182,604,262 bytes, SHA-256 `cf54443fc1a324fa72eb1a5a94f22f622252b54bf43af7c9d8e892f155ea6701`; extracted executable SHA-256 `c32e59c1b1b881c8110b4fd6a80d3cb0069374a5f21741fb6e0fe75fa8016d71`, ELF64/AArch64 | SDK tag `v2.0.16` pins `copilotCliVersion` to `1.0.129`; the matching Linux ARM64 release exists. The release API reports `immutable:false`; the asset digest is publisher metadata, not an independently signed provenance statement. The CLI has a separate license; do not embed it in the core. |
| Copilot CLI x64 runtime | Linux x64 asset `copilot-linux-x64.tar.gz`, 188,981,323 bytes, SHA-256 `b505a3226876543e5f24a20fe00916b80ece8d349a78e7ab6d37dcb368bddf87`; extracted ELF64/x86-64 executable SHA-256 `d1eadd609a339dfd7131a677b375885dee1eeedf27fffe93c06a40d1db0a5bb3`. The release digest matched; an independently downloaded `@github/copilot-linux-x64@1.0.129` npm package passed `npm audit signatures` and contained the same executable hash. No executable or install script was run. | The npm signature establishes registry package integrity, not a source-to-binary build attestation. The pinned tag's commit is reported unsigned; a GitHub SLSA attestation lookup for the release archive returned HTTP 404. This does not prove no other attestation exists. The [CLI license](https://github.com/github/copilot-cli/blob/v1.0.129/LICENSE.md) separately governs installation and redistribution, including conditions on unmodified redistribution and notices. Production artifact acceptance remains open; see the laboratory exception below. |

### Apex laboratory provenance exception

On 20 December 2026 the operator accepted the documented provenance
limitations and CLI license solely for disconnected synthetic testing on Apex.
This exception applies only to the unmodified Linux x64 CLI v1.0.129 executable
with SHA-256
`d1eadd609a339dfd7131a677b375885dee1eeedf27fffe93c06a40d1db0a5bb3`.
Verify the executable at staging and immediately before use. The exception
does not establish signed source-to-binary provenance or approve production,
redistribution, live inference, real credentials or network access. All
independently enforced sandbox and resource requirements remain mandatory.

On 20 December 2026 the operator subsequently accepted live use of this same
hash-bound executable on Apex. This permits live use only after the applicable
security and operational gates are satisfied; it does not establish signed
source-to-binary provenance, approve redistribution, or waive containment,
credential custody, transfer authorization or audit requirements. The
initial live test was limited to five synthetic submissions; the subsequent
instance-specific approval above supersedes that limit and scope. Native provider
retries and other API calls are not counted as separate broker submissions;
the ceiling does not bound provider calls or charges.

The SDK offers `ModeEmpty`, session-scoped `GitHubTokenProvider`, experimental
`NetworkConfig` callbacks with `NetworkScopeRuntime`, and a
`CopilotRequestHandler` for inference HTTP/SSE/WebSocket. Auto is selected with
the explicit model policy `"auto"`. `ModeEmpty` is only a configuration
default: every session must explicitly set `AvailableTools` (an empty,
non-nil list means none), and the mode can be configured back into features.
It also requires explicit per-tenant state storage. The Go SDK's
`SpawnedStdioConnection.Env` can replace inherited runtime environment, but the
SDK adds its own fields; a trusted launcher must still sanitize the process
environment and filesystem. None of these options supplies OS confinement.

Important limitations found in the pinned source:

- The token callback is experimental and returns a raw access token to the
  runtime. It is session-scoped and distinguishes initial/refresh requests,
  but GitHub refresh-token custody and renewal remain the application's job.
  The token callback's expiry field requires more than one hour to remain after
  runtime validation; the SDK notes production tokens are typically eight
  hours. `ModeEmpty` does not make the runtime credential-free.
- `NetworkConfig.ResolveProxy` is proxy selection, not per-request inspection.
  Returning `""` delegates resolution; errors fail the callback path, but
  loopback and explicitly configured proxy requests bypass it. HTTPS/WSS
  callback URLs omit path/query, and unsupported proxy types may be skipped.
  `CopilotRequestHandler` covers model inference only; its default forwards.
  Authentication, refresh, model catalog, runtime telemetry and other SDK/CLI
  activity are outside that inference callback.
- SDK release notes and Go types document output/session state, telemetry,
  plugins, extensions and skills. Empty mode defaults several of these off,
  but caller overrides and runtime behavior mean they must be explicitly
  disabled, isolated from host files, and independently tested.
- `session.auto_mode_resolved` reports `chosenModel` and candidate/routing
  details after routing. `session.model_change` may contain `providerId`;
  usage events may contain the model, provider attribution, token counts,
  credits, cost or quota data. These fields are optional and post-dispatch.
  They do not establish the underlying processor before data leaves the broker.

### OAuth subscription lifecycle

GitHub's documented SDK flow accepts OAuth App user tokens (`gho_`) and GitHub
App user tokens (`ghu_`); fine-grained PATs are listed as supported, while
classic `ghp_` PATs are not. The documented SDK setup does not state a minimum
Copilot-specific OAuth scope. Therefore no resource scope is assumed sufficient
or required; scope inheritance and account entitlement need explicit
verification. Never request `repo` or other broad scopes as a substitute for
Copilot entitlement.

The application must store, refresh and expire tokens. GitHub documents
`offline_access` for expiring access tokens and refresh tokens: access tokens
expire after eight hours; refresh tokens expire after six months without use.
From 5 January 2027, newly registered GitHub.com OAuth and GitHub Apps only
support expiring user tokens. The token exchange code is valid for ten minutes;
device flow is supported for headless applications but still requires an
operator-created app registration and authorization. Revocation is available
through GitHub's authorization settings and OAuth authorization APIs, which
require app credentials. No app is created and no real token is requested here.

Future custody must keep the app client secret and refresh token in the broker's
vault. The short-lived access token is resolved only after broker policy and
delivered just-in-time to the isolated adapter; it cannot be kept exclusively
inside the broker because the SDK callback intentionally releases it to the
runtime. Bound it to one session, redact it from all event/log paths, clear
owned buffers where possible, and treat memory erasure as unproven in Go and
the runtime. A compromised adapter can use or disclose the token until
revocation/expiry, subject to GitHub's actual token permissions.

## Accepted provider-neutral target boundary

Do not turn the existing zero-egress agent worker into the provider runtime.
The broker authorizes and projects the complete transfer; a zero-egress worker
may orchestrate only bounded typed requests. A separate provider adapter hosts
the SDK and CLI runtime. It receives only the approved inference request and
session token callback, has no source database, vault API, policy/consent API,
tools or arbitrary host filesystem, and returns a bounded untrusted result.
Only the broker can resolve credentials, apply policy, validate the result,
write views/proposals and audit the outcome. The wire contract must identify
model choice as policy (`auto` or fixed), not mistake Auto for a fixed model
name; unknown underlying processors are denied unless an explicit grant
permits them.

```mermaid
flowchart LR
    subgraph B["Trusted broker boundary"]
        P["Policy, consent, classification"]
        V["Vault and token lifecycle"]
        R["Result validation and audit"]
    end
    subgraph W["Untrusted zero-egress agent worker"]
        J["Typed job proposal / bounded orchestration"]
    end
    subgraph A["Credential-bearing provider-adapter boundary"]
        S["Provider-neutral typed IPC"]
        C["Copilot SDK + CLI runtime"]
        F["Private ephemeral state"]
    end
    E["Broker-controlled egress enforcement"]
    G["GitHub Copilot services"]
    M["Auto-selected downstream processor (may be unknown)"]
    J -->|"untrusted job proposal"| P
    P -->|"broker-authorized projection"| S
    S <--> C
    V -->|"session token callback; raw token crosses boundary"| C
    C --> F
    C -->|"all sockets must be kernel-confined to this path"| E
    E -->|"named destinations only; native operations may be opaque"| G
    G -. "possible downstream processing" .-> M
    C -->|"untrusted result + optional usage/attribution"| R
    R --> P
```

The drawing describes a target, not a running implementation. The adapter's
network namespace/container and broker-owned egress policy must be active
before its first instruction. A proxy allowlist alone is not enough: TLS
CONNECT can establish destination reachability but cannot identify encrypted
HTTP operations or inspect transferred data. Inference callbacks can inspect
their own request bodies; they do not prove that authentication, catalog,
telemetry or other traffic follows the same data policy. If required operation
or data-transfer controls are part of a deployment's requirement, lack of TLS
inspection or callback coverage must block that operation. Separately, the
accepted destination-only decision may rely on disclosed opaque native traffic
plus explicit informed trust; it must not describe destination confinement as
operation-level mediation.

The accepted boundary is deliberately asymmetric. The broker is trusted
authority for custody and policy. The zero-egress worker is not a provider
credential holder and must never receive the session token or network. The
credential-bearing adapter is a trusted runtime boundary: compromise can use
the delivered token until expiration or revocation and can send or disclose
opaque native authentication, refresh, discovery, inference or telemetry traffic
to permitted destinations. Destination-only egress is weaker than operation
mediation: it can prevent arbitrary destinations, but it cannot by itself prove
that an allowed provider call was a permitted operation or that encrypted native
traffic carried only approved data. Auto/downstream processor routing is
provider-side and unknown unless a specific verified grant permits it.
The target accepts destination-level controls and explicit informed trust for
disclosed opaque native traffic. It does not make operation-semantic mediation
a prerequisite for every opaque native path; the operator must see and accept
the remaining limitation and downstream unknowns.

Separate source diagrams are maintained in
[architecture](../diagrams/copilot-adapter-architecture.mmd) and
[trust boundaries](../diagrams/copilot-adapter-trust-boundaries.mmd).

The protocol is provider-neutral: closed, versioned request/response messages;
request correlation and deadline; an explicit `auto`/fixed model policy;
no credentials, URLs, grants, tool definitions or filesystem paths; bounded
untrusted JSON output; optional, clearly marked post-transfer resolution and
usage facts; and an `unknown` outcome for cancellation or ambiguous completion.
Provider-specific SDK/auth/network configuration stays in the adapter module.
BYOK remains a separate, explicitly selected integration with its own
credential custody, billing, provider grants and endpoint policy. It is never
an automatic fallback from Copilot Auto.

## Synthetic evidence and blockers

### Inference release-gate review, 22 December 2026

The [scoped inference release gates](../THREAT-MODEL.md#scoped-inference-release-gates-reviewed-22-december-2026)
are the current checklist for the experimental provider-adapter route. They
supersede the broad historical L0-L6 checklist below where it requires a
spawned CLI, exhaustive operation-level capture, mandatory signed vendor
attestations or Gaia-specific qualification. This review changes acceptance
scope, not runtime permissions, consent or the disabled general-release status.

Qualify the actual adapter/runtime mode and each declared supported deployment.
The current Apex test configuration is in-process; the credential-bearing
native runtime is inside `provider-adapter`, not a missing separate CLI child.
Apex is the borrowed test VM, not an APEX product integration. CtrlAltDek need
not implement a general-purpose autonomous-agent sandbox to qualify this
bounded inference route.

Keep reviewed pinned artifacts/licenses, native credential custody, broker
authorization and durable pre-dispatch audit, OS isolation/egress enforcement,
strict output/decision separation, bounded failure cleanup and explicit
processor trust mandatory. Require scoped independent security review and
representative independent observations plus meaningful denial tests; do not
replace enforcement with logs or a model's apparent obedience.

The accepted destination-only trust decision does not require universal TLS
inspection or pre-transfer knowledge of Auto's downstream provider. Those
unknowns must be explicitly permitted and disclosed; a policy that requires
stronger facts or inspection must deny when they cannot be established.
Official artifact provenance needs a documented review and trust decision;
signed attestations are preferred but not the sole acceptable evidence.
Permission, entitlement and billing evidence must support the approved account
and budget with honest labels, not claim forensic certainty about provider
behavior or use post-dispatch usage as authorization.

Resource/failure qualification is required on supported deployments;
cross-platform optimization and optional MCP, hosted, BYOK or broader agent
capabilities are separate scopes. A locked-keychain browser page and persistent
browser sessions are optional UX, provided startup fails closed and recovery
and re-pairing behavior are documented. Known security defects remain defects.
This review neither closes the remaining gates nor authorizes production use.

The following research snapshot, operation matrix and proposed experiment
sequence retain the earlier operation-mediation design as historical evidence.
Where they require inspection or denial of opaque native operations, the
[accepted target boundary](#accepted-provider-neutral-target-boundary)
supersedes those requirements with explicit informed trust and independently
enforced destination controls, unless a deployment requires stronger
operation-level policy. The snapshot is not a current implementation status.

The reproducible test-only module is
[`research/copilot-adapter`](../../research/copilot-adapter/README.md). It
constructs inert SDK configuration and exercises only local synthetic
transports. It also contains a one-turn executor compatible with an existing
SDK session, tested with a fake session. It does not create an SDK client,
execute the CLI, or connect this executor to the application.

| Property | Evidence/status | Limitation or required next proof |
|---|---|---|
| SDK/runtime pin and compatibility | **Verified metadata.** Go module checksum and upstream VCS origin match SDK tag; CLI tag and SDK-pinned CLI version match. ARM64 release asset digest matched a separately downloaded artifact; extracted binary hash and ELF architecture recorded. | CLI release is mutable and no independent signed attestation was established. Only the hash-bound Apex laboratory exception above is accepted; production execution and redistribution remain unapproved. |
| ModeEmpty and no ambient login | **Source-reviewed; configuration harness/test only.** Explicit empty tool allowlist, `UseLoggedInUser=false`, empty child environment, private scratch and synthetic token callback are required. | Not equivalent to OS isolation; not yet exercised against CLI runtime. |
| Worker/adapter typed interface | **Synthetic implementation** in the provider-neutral protocol package; strict version, correlation, profile/processor/credential-generation bindings, size, outcome, attribution and usage validation. | Not wired to `app.App`; the codec is not authorization or an authenticated IPC channel; live runner remains disabled. |
| Broker/adapter channel | **Synthetic implementation.** A bounded, single-use framed channel and Linux private socket pair were exercised with a separate child process and a fake SDK session. Failures after a send attempt remain unknown. | Possession of a socket endpoint is authority, not proof of process identity or isolation. It is not connected to a live broker or runtime and does not authorize transfers. |
| SDK turn | **Implemented, fake-session tested.** Creates one explicitly configured Auto session, uses the pinned SDK's `SendAndWait` and `Abort`, captures available single-event advisory usage, bounds output, rejects tools and discards late results. | No actual runtime/session startup, broker authorization, credential delivery, process cleanup or SDK inference has been verified. SDK force-stop and abort are not proof of process-tree termination. |
| Linux launcher | **Research implementation, tested on Gaia ARM64 and Apex x64.** Prepares bounded cgroup controls and requests isolated bubblewrap namespaces, a manifest-checked read-only root, private ephemeral state and a socket-creation filter. A synthetic Gaia probe ran the actual generated bubblewrap command with cgroup attachment removed and verified selected descriptor, IPC and socket behavior. | Full `Start`, cgroup placement and the actual runtime have not been exercised together. Apex rejected unprivileged user namespace mapping in a separate probe. The filter cannot authorize information sent through IPC; the manifest is not independent provenance or a kernel execution policy. See [launcher limitations](../../research/copilot-adapter/launcher/README.md). |
| Landlock executable rules | **Failed as a standalone execution boundary** in an unprivileged synthetic x64 probe on Apex kernels `7.0.0-1017-azure` and `7.0.0-1020-azure`, Landlock ABI 8. Direct execution of an unlisted file was denied, but execution through memfds created before or after restriction and via the allowed dynamic loader succeeded. | This does not test the actual runtime or combinations of isolation controls. Preventing arbitrary execution remains a gate; see the [reproducible probe](../../research/copilot-adapter/README.md). |
| Seccomp execution guard | **Synthetic guard test passed** with the private-loopback build on Apex kernel `7.0.0-1020-azure`, including denial of direct loader and memfd execution. | The guard is applied to the CLI after the supervisor-to-adapter handoff; it does not close the earlier supervisor inspection-to-handoff race or verify the complete live runtime boundary. |
| In-process runtime experiment | **Offline tests passed** on Apex in unprivileged transient workers with private networking and the execution guard active. Tests checked the native library digest and mapping, observed a rejecting synthetic broker through the loopback relay, and exercised the privileged manager, bootstrap, guarded adapter and synthetic broker exchange with correlated audit records and cleanup. | These are not a successful inference or independent verification of the complete containment boundary. The in-process library remains a native runtime dependency and is not the executable covered by the live-use exception above. The live gates remain disabled. |
| OAuth custody | **Unwired experimental lifecycle and GitHub device flow**, tested with synthetic routes and credentials on Gaia ARM64 and Apex x64. | Native OS-vault writes with uncertain completion are rejected; the local vault is not production approved. Scope, subscription entitlement, operator-session binding, cross-process exclusivity and live interoperability remain unverified. See [OAuth experiment](../../internal/copilotauth/README.md). |
| Broker HTTP routes | **Unwired trusted-broker primitive**, tested with local TLS and proxy fixtures on Gaia ARM64 and Apex x64. Routes bind an operation to a fixed endpoint, configured IP addresses and trust roots, without ambient DNS or proxy fallback. | It is not an adapter-facing relay, source-data authorization, TLS inspection or complete operation-level mediation of CLI traffic. Proxy authentication and proxy-side DNS enforcement remain open. |
| Network boundary | **One independent namespace smoke probe** with `bubblewrap --unshare-net` observed a separate namespace, no non-loopback routes and no effective capabilities. | No syscall capture, adapter runtime or broker proxy was exercised. Direct IPv4/IPv6, loopback, DNS and proxy-bypass attempts across runtime lifecycle remain untested; encrypted TLS operation/data inspection is unresolved. |
| Apex transient-service experiment | **Synthetic only.** An x86_64 privileged transient service showed a separate network namespace, hidden home, finite memory limit and zero effective capabilities. A static probe in a temporary root reported blocked IPv4/IPv6 socket creation and absence of selected host paths, inherited descriptors below 1024 and a synthetic environment canary. | User services on this host silently ignored private-network and home-protection settings. The privileged experiment is not a production launcher or a complete independent containment test; runtime process execution, broker-mediated egress, syscall traces and Gaia ARM64 remain unverified. |
| Auth, refresh, model discovery, inference, telemetry | **Documented surfaces mapped** in the operation matrix below. Synthetic credentials only; no OAuth registration. | No successful runtime exchange/inference or telemetry trace. Runtime network flow and complete endpoint inventory remain unknown. |
| Auto processor attribution | **API contract reviewed.** Auto resolution and usage fields are optional and arrive after dispatch. | Underlying provider cannot currently be proven or constrained before transfer. Auto must default-deny unless an explicit processor policy accepts unknown downstream routing. |
| Tool, extension, filesystem, persistence, secret leakage | **Synthetic configuration and protocol negative tests** cover explicit empty tools, no inherited child environment, callback-only synthetic credentials, strict protocol fields, correlation, body bounds, and safe errors. | No runtime adversarial test; configuration is not proof the CLI obeys every setting. |
| Gaia ARM64 startup/idle/peak memory/CPU/latency/cancellation | Host is Linux ARM64; cgroup v2 controllers available are `cpuset cpu io pids`, with no `memory` controller. The running kernel reports `CONFIG_MEMCG=y`, while device-tree boot arguments include `cgroup_disable=memory`. | **Blocked.** The potential Raspberry Pi boot argument `cgroup_enable=memory` needs verification against the installed kernel and separate approval before a change and reboot. The configured next-boot kernel differs from the running kernel; rollback of the boot argument alone would not revert that kernel change. Do not launch the CLI or claim resource measurements without an enforced memory limit. |

### Operation and data-transfer policy matrix

| Operation | SDK surface | Minimum policy; present evidence |
|---|---|---|
| Initial authentication / token validation | Session token callback plus runtime-owned HTTP | Separate `auth` operation, exact verified endpoint/method, synthetic-token tests, no direct fallback. Complete endpoint list and encrypted request semantics remain unknown. |
| Token refresh | Token callback reason `refresh`; app owns refresh token | Broker-only refresh token; distinct `auth.refresh` grant and destination; rotation/revocation propagation. No live refresh tested. |
| Model discovery / entitlement | Runtime catalogue or list-model APIs | Separate `catalog.read` operation and disclosure budget. A model list does not prove entitlement or processor identity. |
| Inference | `CopilotRequestHandler` HTTP/SSE/WebSocket | Separate `inference` grant; inspect full request/response at the callback, bound bytes/time, reject redirects and unsupported WebSocket paths. Not all runtime traffic reaches this hook. |
| Telemetry / diagnostics | Session telemetry, GitHub telemetry forwarding, OpenTelemetry and runtime-owned telemetry | Default all host forwarding and configured OTel off; record remaining runtime traffic. `ModeEmpty` telemetry default is not evidence that every telemetry path is disabled. |
| Other runtime traffic | CLI/runtime configuration, discovery, plugins, extensions, MCP, skills, hooks, file/session state | Deny/disable explicitly and verify through independent syscall and filesystem observation. Unknown operation or destination is denied. |

## Proposed experiment sequence

1. Keep the v2.0.15/1.0.128 no-go record and live runner disabled. Provision
   the pinned SDK module and CLI artifact separately from tests; verify checksums,
   license, architecture and exact paths before use. The CLI artifact is never
   downloaded by the runtime, bundled into CtrlAltDek, or installed system-wide.
2. Run only offline protocol/configuration tests first. The harness uses
   synthetic invalid tokens, local controlled endpoints, no source data,
   `ModeEmpty`, no tools/MCP/extensions/skills, an empty child environment,
   private ephemeral state and a custom deny-by-default inference handler.
3. Before any runtime instruction, launch the adapter in a dedicated,
   non-root process boundary with no host data, no sockets except the broker
   interface, no network except an independently enforced egress proxy, and
   finite memory/CPU/process limits. Capture DNS/socket syscalls outside the
   adapter. Exercise direct, proxy, loopback, IPv6 and alternate-destination
   attempts. No env proxy, PAC/WPAD or direct fallback.
4. Test initial auth, refresh, catalog, inference HTTP/WebSocket, telemetry,
   cancellation, crash, malformed/oversized response and credential canaries
   using controlled endpoints only. Check persisted state and complete logs.
   Never emulate private Copilot APIs; a stub failure is not proof of a real
   subscription path.
5. On Gaia, run benchmarks only after an operator-provisioned cgroup memory
   control and independent isolation review exist. Record startup, idle/peak
   RSS, CPU, first response, retrieval and cancellation. The current host
   lacks memory-controller delegation; the implementation must refuse to
   start in that state rather than weaken bounds.
6. Only a separate operator approval can authorize OAuth app creation, live
   user authentication, a real inference request, source transfer or spending.
   Before that gate, the live Copilot runner stays disabled.

### Current milestone: Apex live trial

**Personal direct route, 20 December 2026:** The operator authorized
broker-mediated direct provider egress for personal deployments without an
external CONNECT proxy. The broker may use the explicitly selected direct
route only for exact approved provider hostnames on port 443, with public-only
dial-time address checks and no fallback when an environment proxy is
configured. The worker remains zero-egress and the isolated provider adapter
must use the broker relay. Enterprise deployments may select the existing
managed HTTPS CONNECT proxy; a proxy failure must never fall back to direct.
This destination-only route does not itself verify the tunneled TLS, HTTP
operation, payload or final virtual host. The direct transport component is
implemented but is not yet wired to live inference.

**Personal credential choice:** The operator selected a dedicated expiring
fine-grained GitHub token instead of registering an OAuth application, and
accepted that the broker cannot independently verify its complete permissions.
The browser setup derives the account and expiration from GitHub's authenticated
identity response, and rejects a missing, invalid or imminent expiration.
The operator states the token
has only the Copilot Requests account permission; no operational GitHub writes
are authorized. The trusted adapter receives the token and may
use it for opaque traffic at approved destinations until expiry or revocation.
Experimental operator provisioning can be explicitly enabled over HTTPS on a
persistent Linux live profile using OS-keychain custody. This does not alone
enable inference; subscription compatibility has only been demonstrated for
the previously authorized Apex experiment.

The following distinguishes the limited trial from general release. The
time-limited authorization above permits the bounded Apex experiment, but the
updated approval must be provisioned before that scope is usable.

- **Broker invariants for each release:** explicit current consent, exact
  processor and transfer scope, classification and field projection, secret
  checks, durable pre-dispatch audit, bounded request size and item count, and
  no provider writes or agent tools. A deny, revocation, target change or
  failed required check cannot be overridden by saved consent. Outputs remain
  untrusted and proposed view changes require operator approval.
- **Apex experiment:** up to five additional submissions under a fresh,
  time-bound approval; normal prompts are permitted, with optional selected-view
  items only from public-classified sources and within the approved projection.
  The existing durable global submission ledger must not be reset. This is an
  experimental provider trust exception, not evidence of full containment:
  provider-native traffic is opaque, credential permissions and charges are
  not independently verified, and runtime isolation/cleanup lacks independent
  end-to-end verification.
- **General availability and enterprise use:** independently assess supported
  containment from first instruction through cleanup, credential permissions
  and recovery, proxy and endpoint behavior, billing, supported platforms,
  crash/revocation behavior, independent security review and operational
  support before claiming production readiness. An enterprise requirement for
  operation-level inspection needs its own enforcement; destination
  restrictions alone do not provide it.

The existing explicitly unlocked local vault encrypts its contents, but cannot
prove freshness after rollback or an ambiguous write across restart. More
fundamentally, the repository currently requires OS-keychain custody for native
brokers; local-file credential custody is not an approved substitute for this
trial. The experimental native lifecycle is available for integration, subject
to the actual host and broker authorization checks.

### Historical proposed live subscription gates

The following earlier proposal is retained as research evidence. Its ordering
and operation-level mediation assumptions do not supersede the current
milestone above or the accepted trusted-adapter boundary.

| Gate | Required evidence before proceeding | Deny/stop condition |
|---|---|---|
| L0 — offline contract | Provider-neutral protocol, strict broker result validation, synthetic token and endpoint tests, and unchanged fixture regression suite. | Any credential field in worker messages, malformed/oversized response accepted, cross-profile binding accepted, or live runner wired into the app. |
| L1 — artifact and host boundary | Independently reviewed immutable/signed CLI provenance and license; exact SDK/CLI compatibility; disposable non-root boundary with finite memory, CPU and process limits; network policy installed before first runtime instruction. | Current mutable release metadata alone; missing memory controller; inherited proxy/config/credentials; a socket route except broker egress. |
| L2 — independent containment | External socket/DNS tracing for startup, auth, refresh, model catalog, inference, telemetry, cancellation, failure and shutdown; tests for IPv4/IPv6, loopback, explicit proxy, alternate routes, host files/sockets, child processes, extensions and persistence. | Any unmediated socket, uncontrolled DNS, host credential/file access, tool execution, unexplained network event or lack of an independent trace. |
| L3 — operation and data policy | Exact endpoint/method inventory and operation-specific auth/catalog/inference/telemetry grants; request/response inspection or documented TLS limitation; enterprise proxy path with no direct/PAC/WPAD fallback; token rotation/revocation and redaction evidence. | Unknown operation/destination, encrypted transfer that cannot satisfy policy, or required proxy unavailable. |
| L4 — processor and model policy | Evidence for Copilot entitlement and subscription billing; establish what Auto resolves and whether the downstream processor is known before transfer. Explicit grant for unknown Auto routing if it cannot be constrained; post-dispatch attribution retained as advisory. | Authorization inferred from post-dispatch usage, Auto implicitly enabled, or unapproved/unknown downstream processor. |
| L5 — Gaia resource gate | ARM64 startup, idle/peak memory, CPU, first-response/retrieval latency and cancellation benchmarks under the enforced limits, plus concurrency/race and crash/rotation tests. | No finite memory control or resource use exceeds the operator-approved limit. |
| L6 — separately authorized live trial | After L0–L5 pass, obtain separate approval for OAuth app creation, exact scopes, real user authentication, one synthetic inference request, billing and any source transfer. Review fresh CI and independent security evidence; enable only the approved profile. | No approval, any previous gate open, real source data in a synthetic trial, unknown billing, or any containment/policy regression. |

This sequence is historical research evidence, not current stage reporting or
authorization. At the time of that snapshot only L0's offline contract and
configuration testing had been exercised; Gaia lacked the memory controller
and the full runtime had not started. Later approved Apex trials are recorded
in the threat model. Apply the scoped inference gates above to the actual
route; general production release remains disabled.

## Proposed outbound boundary

This earlier proposed boundary is historical and is superseded where it
conflicts with the accepted trusted provider-adapter decision above.

Evaluate [BYOK](https://github.com/microsoft/copilot-sdk/blob/v2.0.15/docs/auth/byok.md)
as a separate opt-in candidate, not an automatic fallback. Prefer the smallest
documented bounded API that meets the contract. For an SDK-based candidate:

1. Provision dependencies separately. Verify provenance, redistribution terms, signatures, pinned digests and protocol compatibility before execution. No installer, first-run download, auto-update, login or temporary network exception in the job.
2. Confine the SDK helper **and** spawned stdio runtime from process creation. One disposable unprivileged job, immutable executables, private bounded pipes and volatile scratch; no host mounts, ambient credentials, desktop, vault, control API, shell, service sockets or direct network. Disable discovery, inherited instructions, extensions, memory, tools and MCP; deny permissions independently. A shared runtime, CLI flags or an in-process SDK cannot substitute for isolation.
3. Apply the [common transfer and dispatch rules](../ARCHITECTURE.md#whole-message-transfer). Authorise discovery separately. Treat callbacks as hostile requests for a typed job operation, never as URLs or headers to relay. Only the broker reconstructs the approved payload, fixes the endpoint and wire model, enforces policy, network route and spend, and injects the vault-held key. Deny unapproved transports, redirects, substitutions and retries across protocols. The [GET guard](0005-live-read-connectors.md) is not an inference client.
4. Bound time, CPU, memory, process tree, frames and bytes from startup through teardown. On cancellation, denial, revocation or timeout close dispatch, cancel broker I/O, attempt bounded session abort, reap descendants, discard late output and erase scratch. Stopping a wait does not stop the worker or reverse a charge.
5. Validate original result bytes, combinations, IDs and revisions before mutation. Only the [granted view service or proposal interface](../ARCHITECTURE.md#who-may-change-what) may receive results. Record provider usage separately from advisory model text; unknown cost is not zero.

## Consequences

A broker compromise subverts credentials, policy, transfer authority and audit.
A worker compromise is contained by zero egress and absence of credentials, but
it can still alter or withhold authorized messages. An adapter compromise is
more severe: it holds the raw short-lived token and SDK/CLI state, can reuse
that token or disclose it through allowed destinations, and can make native
opaque traffic or runtime persistence outside broker policy. Destination
confinement limits destinations, not adapter or provider behavior inside an
approved destination. Downstream provider processing, retention and recall
remain outside broker control.

An unsupported or unapproved target disables only that profile. Apply the
[capability gates](../THREAT-MODEL.md#capability-gates) before any live claim.
The [personalised Dek](../../ROADMAP.md) needs one verified agent route, not
Copilot, a model key or a specific operating system.
