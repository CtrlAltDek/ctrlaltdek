# ADR 0003 — Agent transport and the Copilot adapter

Status: **accepted for the simulated adapter only** (December 2026).
**Proposed revision** for outbound integration, 18 December 2026. Live transport
remains disabled. This does not approve credentials, installs, billing or tests.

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

## Proposed outbound boundary

Evaluate [BYOK](https://github.com/microsoft/copilot-sdk/blob/v2.0.15/docs/auth/byok.md)
as a separate opt-in candidate, not an automatic fallback. Prefer the smallest
documented bounded API that meets the contract. For an SDK-based candidate:

1. Provision dependencies separately. Verify provenance, redistribution terms, signatures, pinned digests and protocol compatibility before execution. No installer, first-run download, auto-update, login or temporary network exception in the job.
2. Confine the SDK helper **and** spawned stdio runtime from process creation. One disposable unprivileged job, immutable executables, private bounded pipes and volatile scratch; no host mounts, ambient credentials, desktop, vault, control API, shell, service sockets or direct network. Disable discovery, inherited instructions, extensions, memory, tools and MCP; deny permissions independently. A shared runtime, CLI flags or an in-process SDK cannot substitute for isolation.
3. Apply the [common transfer and dispatch rules](../ARCHITECTURE.md#whole-message-transfer). Authorise discovery separately. Treat callbacks as hostile requests for a typed job operation, never as URLs or headers to relay. Only the broker reconstructs the approved payload, fixes the endpoint and wire model, enforces policy, network route and spend, and injects the vault-held key. Deny unapproved transports, redirects, substitutions and retries across protocols. The [GET guard](0005-live-read-connectors.md) is not an inference client.
4. Bound time, CPU, memory, process tree, frames and bytes from startup through teardown. On cancellation, denial, revocation or timeout close dispatch, cancel broker I/O, attempt bounded session abort, reap descendants, discard late output and erase scratch. Stopping a wait does not stop the worker or reverse a charge.
5. Validate original result bytes, combinations, IDs and revisions before mutation. Only the [granted view service or proposal interface](../ARCHITECTURE.md#who-may-change-what) may receive results. Record provider usage separately from advisory model text; unknown cost is not zero.

## Consequences

An unsupported worker disables only that profile. Apply the
[capability gates](../THREAT-MODEL.md#capability-gates) before any live claim.
The [personalised Dek](../../ROADMAP.md) needs one verified agent route, not
Copilot, a model key or a specific operating system.
