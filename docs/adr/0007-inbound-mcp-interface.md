# ADR 0007 — Inbound MCP as a first-class agent path

**Proposed, 18 December 2026.** Direction accepted; wording, implementation,
exposure and live use are not approved. Independent of [outbound transport](0003-agent-transport.md).

## Evidence and limits

An isolated offline prototype demonstrated a narrow tool catalogue, strict
parsing, loopback HTTP and stdio dispatch, scoped reads, drafts, pending
proposals and audit failure handling for successful tool results. It used
fixture identities, a static bearer or caller-supplied stdio identity and an
opt-in auto-execution guard. It did **not** establish protocol conformance,
real authentication, durable grants, complete response enforcement or a
ChatGPT connection. Preserve the [mutation regressions](../THREAT-MODEL.md#broker-regressions)
when integrating; do not ship the prototype as the boundary.

### Personal hosted test: phase 1

**Empirical, operator-reported, not independently replicated.** On a ChatGPT
Plus account, the operator created and published a personal-only plugin whose
server-side `/mcp` handler ran in ChatGPT Sites. ChatGPT discovered one
read-only, empty-input synthetic ping tool and actually invoked it in two
conversations, one of them pre-existing. Both returned identical structured
output with `broker_connected=false`. The test used no separate inference API
credential or subscription upgrade. The operator considers phase 1 complete.

Personal ChatGPT integration is therefore no longer purely hypothetical. The
result is distinct from conventional custom MCP developer mode, which is
[documented for Business and Enterprise/Edu only](https://help.openai.com/en/articles/12584461-connecting-custom-mcp-servers-in-chatgpt),
and is not evidence that Plus can register arbitrary remote MCP servers
directly. No broker, remote endpoint or CtrlAltDek data was involved, so it
establishes no broker connectivity, egress, OAuth, identity or retention, nor
cost beyond this test. The remaining feasibility question is secure
connectivity between the Sites-hosted plugin runtime and a self-hosted
CtrlAltDek broker; a direct plugin MCP connection is a technically distinct
candidate.

## Proposed interface

An external host is an untrusted client and potential processor, not the
operator. Use a separate MCP listener and authentication realm. No browser
cookies, pairing, CSRF credentials, control routes, policy, audit, vault,
approval UI or generic RPC forwarding. Host confirmations, elicitation,
widgets and tool annotations confer no authority.

Start with bounded request/response Streamable HTTP, local first. Pin and test
each [MCP revision](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports)
per client; reject unsupported versions, ambiguous framing and mismatched
method/name headers. Validate Host and Origin, content type, quotas and
deadlines before expensive work. No public listener by default. Local stdio
is not identity: keep it fixture-only until a per-registration authenticated
channel is proven without caller-selected profiles or ambient credentials.

| Broker interface | Maximum authority |
|---|---|
| List visible sources, query items, read views | Read only the caller's authorised projection; no live fetch on demand by implication |
| Create or patch a personal view | Direct only within a [presentation grant](../ARCHITECTURE.md#who-may-change-what); separate authority for persistence or sharing |
| Propose an external operation, request status | Append a pending proposal; read only permitted status for that proposer. No decision or execution interface |

Use one provider-neutral dispatcher. Host adapters may decorate metadata, not
add tools or permissions. Give the gateway narrow interfaces, never the full
broker. Resolve [processor registration](../ARCHITECTURE.md#registration-not-provider-name)
on every call. Neither a local credential nor OAuth connection consent grants
presentation, data transfer or operational authority.

## Credential custody

Two kinds of credential meet at this interface. Custody invariants in this ADR,
the [architecture](../ARCHITECTURE.md#credential-and-data-custody) and the
[threat model](../THREAT-MODEL.md#capability-gates) mean broker custody unless
they say otherwise.

| Custody | Examples | Rule |
|---|---|---|
| Broker | Connector and source credentials; broker signing and encryption keys, including data keys; runtime keys that open a route to the broker, such as a tunnel key, rather than authenticate a registered client | Stay in broker custody. Never given to an MCP client, host, adapter, worker or view, and never forwarded as a bearer. Refuse a route that needs such a key outside broker custody, such as the [evaluated tunnel](#reachability) |
| Client | An external MCP client's own authentication credentials and keys, such as ChatGPT's OpenAI-managed mTLS and OAuth client keys, a local client's [enrolled credential](#local-registration-without-an-identity-service), shown once and then held only by that client, and the OAuth tokens it presents | Held by the client by design and verified by the broker on each call. The broker keeps at most a verifier, public key, trust anchor, binding or revocation state, never the secret, and never logs, stores or forwards a presented token. Verification identifies a registration; it grants no connector access or authority beyond the [intersected permissions](../ARCHITECTURE.md#agent-and-processor-boundary) |

A client holding its own credential is expected, not a custody breach. For
each client the question is whether the broker can verify that client's
identity and its custody of the credential: documented, bound to one
registration and generation, kept out of code, packages, prompts, logs and
shared configuration, and rotatable and revocable. If it cannot, deny that
client or route; never move broker credentials or keys to compensate.

## Response boundary

Route **every externally visible response** through one final release gate,
including framework errors and metadata added by adapters:

- Structured results, text, headers, discovery, tool descriptions, validation errors and protocol failures.
- Identifiers, titles, counts, status, acknowledgements, action progress and agent-authored view metadata.
- Derived summaries, search matches, totals, ordering, cursors, resource listings/content and future widget metadata.

Use a small, explicitly public allowlist for static protocol metadata, OAuth
challenges and invariant denials only. No reflected input, private identifiers,
stack traces or distinctions between hidden and absent objects. If even that
response cannot be safely generated, send no content. No workspace-bearing
response without a current processor grant and the
[whole-message checks](../ARCHITECTURE.md#whole-message-transfer). Search
only projected fields. Scope opaque cursors to the caller, query and policy
epoch. Account for related calls before releasing bytes. Disable unsupported
streaming, resources and widgets rather than introducing an unchecked path.

Commit authorisation and audit intent first; record local release of the
authorised bytes separately, with digest, size and correlation ID, not content.
A successful local write does not establish remote receipt, processing,
retention or deletion. If delivery is uncertain, do not replay. Reconcile
mutations by operation ID rather than resubmitting on a lost acknowledgement.

## Local registration without an identity service

**Proposed, unverified** for a same-machine IDE or CLI. This is an opt-in
loopback HTTPS profile for compatible clients, not OAuth, an identity provider
or a fallback if remote authentication fails.

1. In trusted local control, the operator enrols one client against one processor registration, principal and workspace. Generate an expiring, high-entropy random credential, display it once without caching and retain only its verifier and binding in protected state. Never reuse a pairing code or provider secret.
2. The client retrieves the credential from its OS keychain and sends it only in the `Authorization` header to the enrolled, server-authenticated loopback HTTPS endpoint. No redirects. Use a dedicated listener bound to loopback, verify the actual peer and exact Host, reject browser origins and forwarded requests. Never expose that listener through a proxy or tunnel. Remote MCP and control routes must reject this credential even if the last hop is local.
3. On every call check the verifier, registration generation, expiry and revocation. Derive identity from the binding, not a client-supplied name. Intersect registration capabilities with current [broker permissions](../ARCHITECTURE.md#agent-and-processor-boundary), including network policy and a separate processor grant. Trusted control can rotate or revoke; invalidate old credentials and in-flight authority immediately, including across restart.

Possession identifies a registration, not the executable, human or external
account. Some clients persist headers in plaintext configuration; a copied
bearer can be replayed locally. Require verified keychain support, endpoint
verification and log redaction. If the client needs plaintext config, ambient
credentials or disabled certificate checks, leave this profile disabled.

## Remote OAuth: resource server, not identity platform

Follow the [MCP authorisation profile](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization)
and [OAuth security BCP](https://www.rfc-editor.org/rfc/rfc9700).
All remote HTTP access, including through a local relay, requires OAuth with
an established, separately managed authorisation server (AS). The broker
neither stores passwords nor issues OAuth tokens. The
[OpenAI client guide](https://developers.openai.com/plugins/build/auth)
references the 2025-11-25 profile and describes predefined clients, Client ID
Metadata Documents (CIMD) and dynamic client registration (DCR); do not assume
the latest protocol or any mode works end to end with a particular host.

1. Publish RFC 9728 protected-resource metadata and a fixed challenge. Pin issuer and canonical resource. Require AS discovery, exact registered redirect URIs, code flow with S256 PKCE and RFC 8707 resource binding through authorisation and token exchange.
2. Prefer pre-registration where supported. Disable open DCR. If needed, constrain registration, issuance and redirect changes to approved clients; CIMD is metadata, not proof of identity. For discovery, keys and metadata restrict fetches to approved HTTPS origins, verified addresses, trust roots and network routes; no arbitrary issuer, redirects, private address pivots, forwarded credentials or unbounded caches. Fail closed on unverifiable changes.
3. Validate access token type, signature and allowed algorithm or trusted introspection, issuer, audience, validity, subject, client binding, registration generation and revocation on each call. Reject ID tokens, token passthrough and anonymous or mixed-auth data access. Intersect token scopes with **all** [broker permissions](../ARCHITECTURE.md#agent-and-processor-boundary), including network policy. Never forward a bearer to a connector.
4. Use short-lived access tokens. Require refresh rotation with reuse detection and family revocation, or no refresh. Test logout, key rollover and bounded revocation latency; broker grant revocation takes effect independently of token lifetime. Bearers can be replayed while valid: require sender binding where policy demands it, otherwise explicitly assess residual exposure. Deduplicate state changes independently of token checks.

### Candidate assessment, not a selection

Public documentation reviewed 18 December 2026; release activity is not a
support guarantee. No service installed, client registered or Pi benchmark run.

| Candidate | Evidence and deployment cost | Open fit or blocker |
|---|---|---|
| Authelia, personal self-host | [4.39.28 Linux ARM64 assets](https://github.com/authelia/authelia/releases/expanded_assets/v4.39.28), [Apache-2.0](https://github.com/authelia/authelia/blob/v4.39.28/LICENSE). One daemon with [local users](https://www.authelia.com/configuration/first-factor/file/) and [SQLite](https://www.authelia.com/configuration/storage/sqlite/) can avoid an enterprise IdP and external database. Operator maintains keys, users and upgrades. | First lightweight candidate to evaluate. [Client configuration](https://www.authelia.com/configuration/identity-providers/openid-connect/clients/) covers audience and S256; [OIDC guide](https://www.authelia.com/integration/openid-connect/introduction/) calls provider support open beta and DCR planned. Verify predefined client, resource handling, custom scopes, rotation and revocation. |
| Keycloak, existing self-hosted federation | [26.8.3](https://github.com/keycloak/keycloak/releases/tag/26.8.3), [Apache-2.0](https://github.com/keycloak/keycloak/blob/26.8.3/LICENSE.txt), [OIDC/SAML brokering and LDAP](https://www.keycloak.org/). [JVM and database](https://www.keycloak.org/server/supported-configurations) plus [cache and heap costs](https://www.keycloak.org/high-availability/single-cluster/concepts-memory-and-cpu-sizing); not a personal prerequisite. | [MCP guide](https://www.keycloak.org/securing-apps/mcp-authz-server) lists DCR support but experimental resource indicators, CIMD and recent MCP profiles. Verify exact build, S256 enforcement, refresh reuse and revocation. Pi deployment unverified. |
| Microsoft Entra ID, external tenant | Vendor-operated, [plan-dependent](https://www.microsoft.com/en-us/security/microsoft-entra-pricing), no local AS runtime. Requires connectivity, tenant administration and approved data flows. [Code flow with PKCE](https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-auth-code-flow). | [v2 audience is the API client ID](https://learn.microsoft.com/en-us/entra/identity-platform/access-token-claims-reference); [replacement does not revoke old refresh tokens](https://learn.microsoft.com/en-us/entra/identity-platform/refresh-tokens). Do not assume direct compatibility. Consider upstream federation behind a conforming AS rather than weakening resource or replay checks. |

Before choosing, compare pinned versions, updates, licence and transitive
dependencies, issuer key custody and recovery. Measure incremental startup,
idle and peak RSS/CPU, storage and login/refresh latency on the intended
Raspberry Pi ARM64 profile. An ARM64 download is not runtime proof. Test the
exact host, AS and registration mode together. If none fits, keep that profile
disabled; neither a bespoke AS nor a mandatory hosted login is the fallback.

## Reachability

- **Local:** [per-client loopback registration](#local-registration-without-an-identity-service) for capable clients. Locality neither authenticates the caller nor prevents onward transfer.
- **Customer-managed remote:** retain a free self-hosted route via a reviewed HTTPS edge to the remote OAuth MCP listener only. Authenticate the broker link, bind origin and audience, limit ingress, protect tokens and logs, and verify revocation and teardown. No raw port forwarding or fallback around network denials.
- **Supported private tunnels:** require verified OAuth discovery and forwarding, scoped routing, custody and enterprise network controls. The evaluated [OpenAI Secure MCP Tunnel](https://developers.openai.com/api/docs/guides/secure-mcp-tunnels) is an Enterprise route, not Plus, requires a runtime key for broker access outside [broker custody](#credential-custody) and is **blocked**. Beyond the [phase 1 test](#personal-hosted-test-phase-1), which reached no broker, no live ChatGPT route, plan eligibility or cost is assumed.
- **Personal hosted, proposed:** only the gated [phase 2 routes](#optional-phase-2-personal-hosted-connectivity); never a fallback for another route.
- **Optional future service:** a stable public integration endpoint could simplify onboarding and enable [directory review](https://developers.openai.com/plugins/deploy/submission) across changing customer endpoints. Authenticate routes to paired brokers, isolate customers and processor registrations, minimise intermediary access and retention, disclose TLS termination and support managed egress. Requires separate design and review; no SaaS build or dependency now.

## Optional phase 2: personal hosted connectivity

**Proposal only.** Research, architecture refinement and offline fixture
engineering are authorised; no live request, exposure, registration or
deployment is. Neither route is proven for personal Plus. Phase 2 stays off
the [delivery critical path](../../ROADMAP.md#delivery-and-dependencies)
and separate from remote custom MCP registration; neither core nor a live Dek
through another route depends on it. Keep the neutral gateway: any ChatGPT
integration is a host adapter, not a core dependency. No relay fallback,
required SaaS, mandatory hosted infrastructure or paid connectivity
dependency. The phase 1 plugin returns a static response, cannot make the
round trip unchanged and stays untouched.

| | Sites egress | Direct plugin MCP |
|---|---|---|
| Path | A separate thin Sites adapter sends one narrowly authorised HTTPS request to an isolated, fixture-only broker at a customer-managed data endpoint, never the offline fixture profile or control listener | ChatGPT connects as client to an official remote plugin MCP server on an independently hosted, isolated, fixture-only broker |
| Authentication | A Sites HTTPS request shows only that transport is available; Sites itself supplies no broker-verifiable identity, OAuth token, DPoP key, client certificate or user identity. Acting as an OAuth client, the adapter would hold its own client credential, sender-constraint key and user tokens in the Sites runtime; whether the broker can verify that custody and identity is unknown | The [plugin authentication guide](https://developers.openai.com/plugins/build/auth) describes OpenAI-managed mTLS for ChatGPT as client, and separate OAuth 2.1 user authentication and authorisation for user-specific data. ChatGPT holds those client keys and tokens; the broker would verify, not hold, them |
| Network | Supported handler egress and endpoint reachability unverified | Stable public HTTPS endpoint. [OpenAI egress addresses](https://developers.openai.com/plugins/build/ip-addresses.md) identify OpenAI's network, not a user or workspace, and are not authentication |
| Eligibility | Personal publication observed for a static handler only | Plugin packaging and [submission review](https://developers.openai.com/plugins/deploy/submission); personal Plus creation, installation and access unverified |
| Retention | Unknown for the Sites runtime, adapter and logs | Unknown for the plugin route |

Either route succeeds only if, for that route:

1. The path is documented and supported, with no workaround, private API or relay.
2. The broker verifies both the client and the user. The client presents its own credential or key, such as OpenAI-managed mTLS or an OAuth client key, whose identity and custody the broker can verify as defined under [credential custody](#credential-custody). The user authenticates with short-lived, audience-bound, sender-constrained OAuth access. Sender constraint such as DPoP binds a token to a key; it neither signs the whole request nor, alone, authenticates a user or provider. No broker credential or key is placed in the adapter or host.
3. Distinct processor and transfer grants enforce replay, expiry and revocation, and a separate one-shot consent covers the single request.
4. The [response boundary](#response-boundary) covers the whole response, including errors.
5. A fresh, independent broker-generated challenge or nonce, bound to the run and request, returns through an actual authenticated round trip, and a verifiable receipt matches both the host tool result and trusted broker evidence.

A route fails if the broker cannot verify the user, the client or the client's
custody of its own credential. An adapter holding its own client credential in
the Sites runtime is not excluded by that alone; on current evidence its
custody and identity are unverifiable, so Sites egress does not yet meet
item 2. A static response generated within the Sites runtime is not broker
connectivity. Personal visibility, a client label, egress addresses or
unsigned headers never verify a principal or workspace; unknown stays
unknown. Compare documented authentication, network and
retention terms per route before any transfer, and apply the
[capability gate](../THREAT-MODEL.md#capability-gates).
