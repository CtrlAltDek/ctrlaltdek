# ADR 0006 — Managed network, activity routing and enterprise egress

Status: **proposed**, December 2026. Documentation only: this record changes no code and authorises no live request, proxy configuration, external registration, listener or software installation. Increment N1 of the implementation plan. [ADR 0005](0005-live-read-connectors.md) remains accepted unchanged, including its refusal to run behind a proxy. Implementation follows in N2 (direct transport) and N3 (optional enterprise proxy) only after the operator decisions in [§10](#10-pending-operator-decisions) and the refinement gates in [§11](#11-refinements-required-before-n2n3). Merging this record into the repository records a proposal only. It accepts none of the 15 operator decisions in §10 and closes none of the gates in §11.

**Status key** (same as the Phase 1 evidence matrix): **I** implemented in code; **S** simulated (fixture world, fake agent or fixture vault); **T** targeted automated test exists; **V** rerun by hosted CI on `04560eb` (Ubuntu and Windows Go jobs and the Linux containers Playwright job passed; macOS was cancelled without a runner), limited to that check; **P** proposed by this ADR, no code; **O** outstanding, needs an operator decision or evidence. No element below is **independently verified**: there has been no independent security assessment and no test against a real proxy, secure web gateway (SWG), CASB or SASE service. Line references are to `04560eb`; function names locate evidence if lines move.

## Context

[PURPOSE](../PURPOSE.md) item 8 and the [architecture](../ARCHITECTURE.md#enterprise-network-and-hook-controls) require enterprise-compatible routing, proxy and trust-store support, visibility to CASB/SASE/SWG tooling and never silently working around a block. The current build has two network planes:

- **Control plane (browser → broker).** Plain HTTP, loopback by default, paired sessions. Every route has a coarse `family` in the manifest (`internal/server/server.go:handle`, `Manifest`).
- **Egress plane (broker → destinations).** In fixture mode, no egress. The only real outbound client is `internal/netguard`: fixed HTTPS GETs to exact operator-registered hosts with dial-time address checks. It refuses to start when a proxy variable is set (ADR 0005).

Two findings drive this decision:

1. **A route's path family does not identify the external effect.** An admin route executes a publish. A review/publish proposal can execute immediately under a saved grant. An inference request can create proposals that do the same. The scheduler causes egress with no browser request at all. See [§2.2](#22-effects-triggered-indirectly).
2. **Agent runtimes must not own egress.** The outbound Copilot spike (an offline evaluation on 18 December 2026, SDK v2.0.15 and runtime 1.0.128) found that subscription mode attempts token validation and managed telemetry outside the model request hook. A proxy-resolution callback can refuse that traffic but cannot mediate it. Subscription inference therefore stays disabled. Broker-mediated BYOK remains a candidate only. The network design here assumes a worker with **no network**; inference egress, if ever approved, is a broker operation.

Inbound clients are first-class and independent of outbound. The inbound MCP / ChatGPT app spike was fixture-only and verified no live path. No ingress is approved yet, and the reachability options [stay open](#inbound-client-reachability).

## Decision summary

1. **Two planes, labelled separately.** Every control-plane route and every broker operation gets a stable **operation ID**, an **activity class** (`read`, `process` or `write`) and a **scope** (`local` or `external`). Gateways and policy authors read the manifest. They never infer an egress effect from a browser path. The manifest describes possible behaviour; it authorises nothing.
2. **One egress client.** All broker egress goes through a single centralised transport that receives the operation ID, the registered destination and the transport policy. There are no per-connector HTTP clients, no worker egress, and no generic relay or tunnel route in the broker API. Inbound reachability options are separate (§7).
3. **Direct transport stays the default.** The environment-proxy refusal is retained by default. Proxy variables are never trusted for selection and never bypassed.
4. **The enterprise proxy is explicit, optional and policy-selected.** It uses HTTP CONNECT to registered destinations only, with managed CA trust and broker-side name and policy checks before every tunnel. Because the proxy resolves the destination, those checks are **not equivalent** to direct dial-time address validation. Address-level protection needs an explicit enforcement contract with the proxy ([§11](#11-refinements-required-before-n2n3), gate 1). It **never falls back** to direct or to another route.
5. **Fail closed with typed reasons.** A denial is reported, audited and shown. It is never retried on another route, and a write is never retried automatically.
6. **Internal destinations are denied by default.** An exception needs exact trusted configuration. Loopback, link-local/metadata and the broker's own listener can never be approved.
7. **Residency and central policy are data in the policy contract.** Neither needs a CtrlAltDek-hosted service. The free self-hosted core contains every control here; none is a paid gate.
8. **Inbound is first-class and independent of outbound.** Local MCP, customer-managed connectivity and supported private tunnels stay available as options. Directory distribution is not ruled out. Hosted routing is future and optional. No ingress is approved yet ([§7](#inbound-client-reachability)).

```mermaid
flowchart LR
    subgraph EP["Managed endpoint"]
        B["Browser, PWA or native shell"]
        K["Broker control API"]
        P["Policy and consent"]
        E["Egress client"]
        V["OS vault"]
        W["Agent worker, no network"]
    end
    B -->|"control plane"| K
    K --> P
    W -->|"typed intents"| P
    P --> E
    V -.->|"broker only"| E
    E -->|"direct"| D["Registered destinations"]
    E -->|"CONNECT, policy-selected"| X["Enterprise proxy or SWG"]
    X --> D
    M["Signed policy bundle"] -.->|"read-only file"| P
    I["Inbound client: not yet approved"] -.-> K
    K -.->|"broker-initiated relay"| H["Future hosted coordination"]
```

Solid arrows exist today or are the proposed default. Dotted arrows are proposed or pending. The agent worker, policy bundle, proxy path, inbound client and hosted coordination are **not implemented**.

## 1. Activity classes and operation IDs

| Class | Meaning | Existing capability family (AGENTS invariant) |
|---|---|---|
| `read` | Retrieves data from broker state or an external source; changes no external state | read |
| `process` | Sends data to a processor or runs model processing (model transfer) | inference / model transfer |
| `write` | Changes state. With `scope: local` it changes broker state (views, consent, policy, sessions). With `scope: external` it causes an effect at a destination | view, admin, review, publish, other write, export, tool |

The class is coarse on purpose. The capability family and the operation ID stay distinct: review, publish, other write, export, tool and admin are never merged into one "write" permission. IDs follow the existing `<domain>.<object>.<verb>` form (`github.review.approve`, `discord.message.publish`, `http.get`, `git.log.read`). Broker-local operations use the `cad.` prefix. **Existing IDs in code today:** `github.review.approve` and `discord.message.publish` (`broker.Catalog`), the connection read operations `http.get`, `git.log.read` and the fixture read IDs (`Connection.ReadOps`), and the `model.transfer` audit operation. Every `cad.*` ID and every other name below is a proposal for N2 to register in the manifest and in audit records. Status columns describe the route or behaviour, not the proposed ID.

## 2. Route and operation map

### 2.1 Control-plane routes (browser → broker)

All routes are registered in `internal/server/server.go:register` (lines 252–503). Session, CSRF and Origin enforcement is in `handle` (89–131) and `ServeHTTP` (133–172). "Client" says whether the bundled browser client (`web/static/assets/app.js`) calls the route; routes it does not call remain reachable by any paired session. Evidence names Go tests in `internal/server/server_test.go` or Playwright specs in `web/e2e/tests/`. On `04560eb` both suites passed in hosted CI (Ubuntu and Windows Go jobs; Linux containers job for Playwright). Per-route coverage was checked by searching the tests for each path; behaviour reached only through the UI was not re-audited.

| Method and path (manifest family) | Proposed operation ID | Class / scope | Can trigger | Client | Status and evidence |
|---|---|---|---|---|---|
| `GET /healthz` (health), public | `cad.health.read` | read / local | nothing | no | I T V `TestTransportProtections` |
| `GET /`, `GET /assets/` (ui), public | `cad.ui.read` | read / local | nothing | yes | I T V `TestTransportProtections`, `web/embed_test.go` |
| `POST /v1/session/pair` (session), Origin only | `cad.session.pair` | write / local | nothing | yes | I T V `TestTransportProtections`, e2e setup |
| `GET /v1/session` (session) | `cad.session.read` | read / local | nothing | yes | I T V e2e 01 |
| `POST /v1/session/logout` (session) | `cad.session.logout` | write / local | nothing | no | I; no dedicated test found |
| `GET /v1/manifest` (read) | `cad.manifest.read` | read / local | nothing | no | I T V for the route list (`TestManifestMatchesRegisteredRoutes`); the HTTP endpoint itself is untested |
| `GET /v1/read/snapshot` (read) | `cad.snapshot.read` | read / local | nothing; returns cached observations | yes | I T V e2e |
| `GET /v1/read/events` (read), SSE | `cad.events.read` | read / local | nothing | yes | I T V `TestSSEStreamAndResume`, e2e 02 |
| `GET /v1/read/views/{ws}/{id}/history` (read) | `cad.view.history.read` | read / local | nothing | yes | I T V e2e 02, 03 |
| `GET /v1/read/audit` (read) | `cad.audit.read` | read / local | nothing | yes | I T V e2e 07 |
| `POST /v1/view/create` (view) | `cad.view.create` | write / local | nothing | no | I; no route test (the agent creates views in process) |
| `POST /v1/view/patch` (view) | `cad.view.patch` | write / local | nothing | yes | I T V `TestTransportProtections` |
| `POST /v1/view/restore`, `/delete`, `/duplicate` (view) | `cad.view.restore`, `cad.view.delete`, `cad.view.duplicate` | write / local | nothing | yes | I T V e2e 02, 03 |
| `POST /v1/inference/agent` (inference) | `cad.agent.run`, which emits `model.transfer` | process / external for a real processor; local for the in-process fake | view writes; up to three proposals that may auto-dispatch writes ([§2.2](#22-effects-triggered-indirectly)) | yes | I S T V e2e 03; fake agent only |
| `POST /v1/review/github/approve` (review) | `cad.action.propose` targeting `github.review.approve` | write / local (proposal) | `github.review.approve` in the same request, if a saved grant matches | no | I S; broker path tested in `broker_test.go`, no route test |
| `POST /v1/publish/discord/message` (publish) | `cad.action.propose` targeting `discord.message.publish` | write / local (proposal) | `discord.message.publish` in the same request, if a saved grant matches | no | I S T V `TestConsentOverHTTP` |
| `POST /v1/admin/actions/{id}/decide` (admin) | `cad.action.decide` | write / local (consent) | the action's operation, executed in this request | yes | I S T V `TestConsentOverHTTP`, e2e 04, 05 |
| `POST /v1/admin/actions/{id}/recheck` (admin) | `cad.action.recheck` | write / local | the action's operation under its existing grant | yes | I S T V e2e 06 |
| `POST /v1/admin/actions/{id}/cancel` (admin) | `cad.action.cancel` | write / local | nothing | yes | I T V e2e 04, 06, 07 |
| `POST /v1/admin/grants/{id}/revoke` (admin) | `cad.grant.revoke` | write / local | nothing; stops future auto-dispatch | yes | I T V e2e 05 |
| `POST /v1/admin/connections/{id}/mode` (admin) | `cad.connection.mode.set` | write / local (policy) | starts or stops subsequent scheduled reads; allows or blocks future writes | yes | I T V e2e 01 |
| `POST /v1/admin/pairing` (admin) | `cad.pairing.issue` | write / local | nothing | no (API only) | I T V e2e 01 |
| `POST /v1/fixture/control` (fixture); fixture runtime only | `cad.fixture.control` | write / local | immediate collection of any registered source, including a live HTTP source ([§2.2](#22-effects-triggered-indirectly)) | yes | I S T V e2e 02, helpers |
| `--pairing-socket` Unix socket (not HTTP) | `cad.pairing.issue` | write / local | nothing | n/a | I T `cmd/ctrlaltdek/pairing_test.go` |

### 2.2 Effects triggered indirectly

These paths are why a gateway rule keyed on `/v1/publish/…` or `/v1/review/…` cannot classify broker egress:

| Trigger | Entry point | Code path | Effect |
|---|---|---|---|
| Saved-grant auto-dispatch | Proposal routes; agent proposals | `broker.go:propose` (338–353) → `findSavedGrantLocked` → `execute` → `executeClaimed` | Executes the write in the proposing request, attributed `Decision.By = "saved-grant"`, `Auto = true` |
| Agent proposals | `POST /v1/inference/agent` | `agent.go:Run` (233–254) → `ProposeApprove` / `ProposePublish` | One inference request can write views and, with a matching saved grant, dispatch up to three writes |
| Operator decision | `POST /v1/admin/actions/{id}/decide` | `broker.go:Decide` → `executeClaimed` (470) | Grant creation and immediate execution |
| Recheck | `POST /v1/admin/actions/{id}/recheck` | `broker.go:Retry` → `executeClaimed` (489) | Execution under an existing grant |
| Connection mode | `POST /v1/admin/connections/{id}/mode` | `broker.go:SetConnectionMode`; `collect/scheduler.go:collect` checks `ReadAllowed` per run | Next scheduled `http.get` proceeds or is skipped |
| Scheduler | None (background) | `app.go:Start` → `scheduler.go:Run`, `loop` (272–305) | `http.get` egress at each source's interval (minimum 60 s), with no browser request |
| Fixture `stall` control | `POST /v1/fixture/control` | `server.go:fixtureControl` (686–692) validates only that the source exists, then `RefreshNow` | In the mixed fixture + `--http-sources` runtime, an immediate live `http.get`. F1 separates lab routes from live brokers |

Today every write effect is simulated (`internal/fixture/handlers.go:ApproveHandler`, `PublishHandler`), so none of these paths reaches a real provider. Listing a trigger here or in the manifest never authorises it. Each write effect is authorised separately at execution time: `broker.go:executeClaimed` rechecks current policy, the grant, the target, required hooks and the credential before every fixture execution (I S T V).

### 2.3 Broker operations (egress plane)

| Operation ID | Class / scope | Trigger | Destination and transport today | Status |
|---|---|---|---|---|
| `http.get` | read / external | Scheduler; fixture `stall` | Exact registered host, HTTPS GET via `netguard` (`app.go:137–149`) | I T V; live opt-in (ADR 0005) |
| `git.log.read` | read / local filesystem | Scheduler | No network (`connector/gitlocal`) | I T V; live opt-in |
| `github.pulls.read`, `github.checks.read`, `mastodon.timeline.read`, `feed.read`, `http.status.read`, `docs.read`, `x.timeline.read` | read / external (future) | Scheduler | None: fixture collectors (`fixture/handlers.go:Connections`) | S; real connectors O (R1–R4) |
| `model.transfer` | process / local today (in-process fake); external for a real processor | `cad.agent.run` | In-process fake agent; audit record only (`agent.go:195`) | I S T; real processor O |
| `github.review.approve` | write / external (review) | Decide, recheck, saved grant | Simulated handler (`broker/types.go:Catalog`) | I S T V; real O (W3) |
| `discord.message.publish` | write / external (publish) | Decide, recheck, saved grant | Simulated handler | I S T V; real O (W4) |
| Broker inference operation, e.g. `byok.inference.create` | process / external | Typed intent from an isolated worker | None | P; A3b/A4 only, after separate approval |
| `github.pr.comment.create`; `export.*`; `tool.*` | write / external | Consent | None | Reserved names only; O (W2, later) |
| `coord.relay.connect` | write / external (sync) | Broker-initiated | None | P; future hosted coordination ([§7](#7-client-and-deployment-boundaries)) |

**Manifest gap (I T, partial).** `GET /v1/manifest` and `ctrlaltdek routes` list routes with family, auth and mutating flag, but **no operation ID**. Their `operations` list covers only the two write operations in `broker.Catalog`, and `egress` lists hosts per connection without the operation or transport (`server.go:Manifest`, `TestManifestMatchesRegisteredRoutes`). `ctrlaltdek routes` describes a fresh default fixture, not a configured broker. **P (N2):** manifest v2 adds the following:

- **Per route:** `operationId`, `activityClass`, `scope`, and `mayTrigger` (effect operation IDs with the trigger kind: decision, recheck, saved-grant, agent-proposal, schedule).
- **Per egress entry:** `operationId`, `host:port`, `transport` (`direct` or `proxy`), `trust` (`system`, `managed` or `pinned`), `residency`, `internal`.

A manifest describes configuration and possible behaviour. It is neither authorisation nor evidence of enforcement. `mayTrigger` exists for discovery and observability. Every consequential operation is still authorised separately by the broker at execution time, whatever the manifest says ([§11](#11-refinements-required-before-n2n3), gate 2).

## 3. Egress policy

### 3.1 Allowed origins (control plane)

- **I T V.** The broker accepts only exact `Host` values (`server.go:151–155`, DNS-rebinding defence). It accepts only `Origin` values derived from those hosts on mutating requests (66–71, 165–170). Cross-site `Sec-Fetch-Site` is refused on `/v1/` (158–163), and CSRF is required on every mutating session route (100–110). The listener binds loopback unless `--allow-nonloopback` is set (`cmd/ctrlaltdek/main.go:120–122`). Additional hosts need `--allow-host`. The CSP sets `connect-src 'self'` and `frame-ancestors 'none'`.
- **Gap.** Both `http://` and `https://` origins are derived for every allowed host. The listener is plain HTTP (`hs.Serve(ln)`), so remote use sends pairing and session cookies unencrypted (RUNNING, "Plain-HTTP LAN exposure").
- **P (F3 owns).** For any non-loopback listener, require TLS, accept only `https://` origins, and require remote origins to be an explicit operator list rather than derived from `--allow-host`. Optional per-family hostnames (for example `read.` and `admin.`) let gateways separate control-plane families. They come later and stay optional.
- **O.** Who terminates TLS (the broker or an operator reverse proxy), and the allowed remote origins.

### 3.2 Destinations and tenants

- **I T V.** `netguard.checkURL` (143–162) enforces exact host[:port] (port 443 implied), HTTPS only and no userinfo. Each HTTP source has its own single-host client (`app.go:137`). Redirects must stay on the same scheme and host, at most 3 (122–131). The httpsrc schema has no method, header or body fields.
- **I S T (write side).** The broker's effective request binds connection, account, tenant, destination ID, audience and revision. Grants match on operation, connection, account and destination (`broker/types.go:Effective`, `Grant.Matches`). These are fixture connections; no real tenant identity is verified.
- **P (N2).** One **destination registry** consumed by every transport. Each entry records:
  - operation IDs
  - `https`, exact host and port
  - trust mode and optional SPKI pin
  - expected account or tenant
  - residency attribute
  - internal flag and approved CIDRs
  - byte and time limits

  Anything unregistered is denied **before DNS**. Credentials are attached only for the registered origin of the operation that owns them, never for a redirect target or alternate origin.
- **P.** Gateway-side tenant restrictions are respected and never stripped or overridden. An example is a header inserted by an inspecting proxy to limit which tenant may be used. The broker's own account and tenant binding is independent of the gateway and is not replaced by it.

### 3.3 TLS roots

- **I, implicit; not tested against inspection.** `netguard` leaves `TLSClientConfig` unset, so Go uses the platform roots and verifier. On Windows and macOS that is the OS verifier; on Linux it is the system bundle, overridable by `SSL_CERT_FILE` / `SSL_CERT_DIR`, whose names `doctor` reports (`main.go:250–255`). As a result, an inspection root that endpoint management installs in the OS store is already trusted for direct reads. No pinning or managed-bundle option exists, and nothing disables verification.
- **P (N2/N3).** An explicit trust mode per transport:
  - `system` (default): OS store, including centrally deployed roots.
  - `managed`: an operator-supplied, admin-owned, read-only CA bundle named by policy. Whether it replaces or extends the system roots is an operator decision.
  - `pinned`: per destination, for providers where inspection must not occur.

  Further rules:
  - A pinned destination behind an inspecting proxy is **denied**, never exempted automatically.
  - TLS 1.2 is the minimum.
  - A static check forbids `InsecureSkipVerify`.
  - A certificate failure is `tls_untrusted`, with no retry on another route.
- **O.** Whether TLS inspection is in use, which roots to trust, and which destinations, if any, must be excluded from inspection.

### 3.4 DNS resolution authority

- **I T V (direct).** Name resolution uses the host's configured resolver through Go's defaults. The address check runs in `net.Dialer.Control` on every connected socket address (`netguard.go:98–107`), so a DNS answer or rebind to a blocked range fails at connect time. Tests: `TestHostnameResolvingToLoopbackBlocked`, `TestLoopbackBlockedAtDialByDefault`, `TestPublicAddr`.
- **P (direct).** The OS resolver is the only authority. There is no DNS-over-HTTPS, alternative resolver or fallback resolver. NXDOMAIN, SERVFAIL, a timeout or all answers blocked is `resolution_failed`.
- **P (proxy).** The proxy resolves and dials the CONNECT target. The broker's own connection reaches only the proxy, so it **cannot independently guarantee** the destination address. Before CONNECT, the broker checks the name against the registry. It may also resolve locally and refuse if every answer is blocked, but split-horizon DNS may give the endpoint and the proxy different answers. These are name-level checks. They are **not equivalent** to direct dial-time address validation, and they do not protect internal or metadata addresses. That protection needs an explicit enforcement contract with the proxy. The contract is an open gate before N3 ([§11](#11-refinements-required-before-n2n3), gate 1). Connecting by IP literal is rejected: it defeats SNI- and host-based gateway policy.
- **O.** DNS authority in proxy mode, and whether split horizon applies.

### 3.5 Direct versus explicit proxy

**Direct (default; I T V for `http.get`).** `Proxy: nil` (`netguard.go:110`). `New` refuses while any of `HTTPS_PROXY`, `HTTP_PROXY` or `ALL_PROXY` is set, in upper or lower case (62–75; `TestProxyEnvironmentFailsClosed`). `doctor` reports the blocker. `NO_PROXY` does not lift the refusal. **Retained unchanged as the default.**

**Explicit enterprise proxy (P; N3; needs an approved topology).**

| Rule | Decision |
|---|---|
| Selection | Only trusted policy (central bundle or local admin configuration) selects proxy mode. Proxy variables, OS proxy settings, PAC/WPAD discovery and agent or view input never select it. |
| Environment reconciliation | No policy proxy and an environment proxy set: refuse (today's behaviour, `proxy_required`). Policy proxy differs from the environment proxy: refuse (`proxy_mismatch`). Policy proxy equal to the environment proxy, or no environment proxy: use the policy proxy. |
| Protocol | HTTPS end to end through HTTP CONNECT to a registered `host:port` only. No absolute-form plain-HTTP requests through the proxy. Whether the client→proxy hop uses TLS is an operator decision; if it does, it is verified with the trust mode above. |
| Destination enforcement | The broker validates operation, registry entry (by name), residency and policy **before** each CONNECT. Only the proxy can enforce the resolved destination address, under the contract in [§11](#11-refinements-required-before-n2n3) (gate 1). The two sets of checks complement each other and neither replaces the other. |
| Tunnels | Connection pools keyed by operation ID, so one tunnel carries one operation and an HTTP/2 connection never multiplexes a read with a write. |
| Authentication to the proxy | Operator choice among: none (network-identified); Basic over TLS with the credential in the OS vault by reference; Negotiate/Kerberos or mutual TLS, each needing a separate dependency and platform evidence. Credentials never come from environment variables or URLs. |
| Failure | Proxy unreachable, `407`, `403`, refused CONNECT, TLS failure or timeout → deny with a typed reason. **No fallback** to direct, another proxy or another route. No automatic retry of a write. |
| Scope | One proxy per installation at first. Per-destination proxy rules are a later extension. |
| Agent worker | Never given the proxy. It has no network (spike evidence). |

**Rejected alternatives.**

- **Honouring `*_PROXY` automatically:** the environment is unverifiable and `NO_PROXY` semantics are ambiguous.
- **PAC/WPAD:** requires script execution and is open to discovery spoofing.
- **Relying on a transparent proxy as the control:** it provides observability, not policy.
- **SOCKS:** weaker gateway semantics; deferred.
- **A generic tunnel or URL-relay route in the broker API:** forbidden by the architecture. This concerns broker egress only; inbound reachability options are covered in [§7](#inbound-client-reachability).
- **Giving the agent runtime a proxy tunnel:** it relocates TLS and credentials outside the broker, as the outbound spike showed.

### 3.6 Deny semantics

| Condition | Reason code (P) | Today |
|---|---|---|
| Operation or destination not registered | `destination_unregistered` | `ErrHostNotAllowed` (I T V) |
| Connected address blocked | `address_blocked` | `ErrAddressBlocked` (I T V) |
| Non-HTTPS scheme, or credentials in the URL | `scheme_forbidden` | `ErrSchemeNotAllowed`, userinfo error (I T V) |
| Redirect off origin, or more than 3 redirects | `redirect_forbidden` | `ErrRedirectNotAllowed` (I T V) |
| Certificate failure or pin mismatch | `tls_untrusted` | Go TLS error, untyped (I) |
| Resolution failed | `resolution_failed` | Dial error, untyped (I) |
| Environment proxy, no policy proxy / mismatch | `proxy_required` / `proxy_mismatch` | `ErrProxyConfigured` (I T V) |
| Proxy unreachable / denied / auth required | `proxy_unavailable` / `proxy_denied` / `proxy_auth_required` | n/a (P) |
| Organisation policy, connection mode, residency | `policy_denied` / `residency_denied` | Broker `policyCheck` (I S T V); residency P |
| Body too large / deadline | `response_too_large` / `deadline_exceeded` | `ErrTooLarge`, client timeout (I T V) |
| Non-2xx response, including a gateway block page | `upstream_status` | `unexpected status` error (I T V) |

Rules:

- A denial is recorded and shown with its reason. A read source shows an error or disabled state; an action becomes blocked, failed or unknown. It is **never** substituted with sample data and never routed around.
- After a send, an ambiguous write outcome is `unknown` and is not retried (existing broker semantics; durable claim is F5).
- **Gateway block pages with status 2xx are a known gap.** Decoding an unexpected HTML body as JSON or a feed is expected to fail, but this is untested. N3 must test the real gateway's block responses.

### 3.7 Internal destinations

- **I T V.** `netguard.PublicAddr` and the blocked list (202–238) reject the following, including their IPv4-mapped, NAT64 and 6to4 forms:
  - private, loopback and link-local (including cloud metadata) ranges
  - CGNAT, IPv6 ULA and multicast
  - documentation, benchmark and reserved ranges

  `Policy.AllowAddr` exists for tests only and is never set from configuration.
- **P.** An internal destination, such as GHES on a private network, requires a trusted-configuration approval naming:
  - the owner
  - exact host and port
  - permitted operation IDs
  - the CIDRs the resolved address must fall within

  In direct mode the broker checks the CIDR condition at dial time. In proxy mode only the proxy can enforce it, under the §11 gate 1 contract. Loopback, link-local/metadata (`169.254.0.0/16`, `fe80::/10`) and the broker's own listener can never be approved. There are no wildcards. Approvals carry the policy epoch and are audited. An agent, view or inbound client cannot request one.
- **O.** Whether any internal targets exist, and who owns them.

## 4. CASB, SASE and SWG observability

| Path | Visible without TLS inspection | Visible with inspection | Status |
|---|---|---|---|
| Browser → broker, loopback | Normally nothing; loopback is rarely steered | n/a | I |
| Browser → broker, remote | Host and SNI, once TLS exists | Method, path → family; operation ID once manifest v2 exists | Plain HTTP today; TLS O (F3) |
| Broker → destination, direct | Destination IP and SNI, timing, process identity (endpoint agent) | Full request, if the inspection root is in the OS store | I for `http.get`; inspection untested |
| Broker → proxy CONNECT | CONNECT `host:port`, proxy identity, optional operation metadata | Inner request | P (N3) |
| Inbound client → broker, and its responses | Not assumed | Not assumed: may travel inside a client- or tunnel-initiated connection | No ingress approved yet |

- **P: operation metadata only to the proxy.** When the operator opts in, the broker adds `CtrlAltDek-Operation: <operation ID>` and `CtrlAltDek-Activity: read|process|write` to the **CONNECT request only**. A conforming proxy does not forward CONNECT headers to the origin, and tunnels are per operation ([§3.5](#35-direct-versus-explicit-proxy)). This metadata is asserted by the broker. Gateways must treat it as labelling, **not authorisation**; their destination policy remains authoritative. Direct mode sends no extra headers to third parties. The `User-Agent` stays product identification only (`netguard.go:176`).
- **I: logs and audit.**
  - The access log records method, path, status and duration (`server.go:149`).
  - The hash-chained audit records consent, decisions and outcomes with digests, not payloads (`audit/audit.go:Record`).
  - `model.transfer` records counts sent and withheld.
- **P (N2): an egress log record per request**, with these fields:
  - operation ID
  - destination `host:port`
  - transport and trust mode
  - status, bytes and duration
  - decision/action reference

  It contains no payload, query values, credentials or session material. The export format to a SIEM, if any, is an operator decision. There is **no CtrlAltDek-hosted telemetry**.
- **Endpoint security (EDR/DLP) benefit.** A single broker process owns all egress, and the worker has none. That gives endpoint policy one executable to govern. Signed packages that make the executable identity stable are D1 (O).
- **Limits to publish (unchanged from the architecture).** Several things reduce what a gateway sees:
  - background schedules
  - consolidated SSE streams
  - local-only operations
  - encrypted relays
  - host-only rules

  Visibility depends on steering, inspection and topology. CtrlAltDek enforces the same policy at the broker whether or not a gateway is present.

## 5. Data residency

- **I.** All runtime state stays in the local per-user application-data directory, encrypted (ADR 0004). No CtrlAltDek service is in any data path, and there is no mandatory telemetry (PURPOSE item 1). Egress goes only to registered destinations.
- **P.** Residency attributes on destination-registry and processor entries: region and jurisdiction, **operator-attested**. Policy lists allowed regions per data classification. An unknown or disallowed region is `residency_denied`. A provider's residency and retention claims cannot be verified by CtrlAltDek; they are shown as attested, never as verified. A future BYOK route must bind the endpoint region together with the model (A2/A4).
- **O.** Residency and retention requirements.

## 6. Central policy distribution

- **I S.** Organisation policy is a code-defined fixture with a version (`fixture/handlers.go:Org`). Connection modes persist locally (`broker.go:SetConnectionMode`). No external policy source exists.
- **P (contract owned by F4).**
  - **Delivery.** A signed, versioned policy bundle is placed by existing endpoint management (MDM, group policy or configuration management) as an admin-owned, read-only file. The broker verifies it against a public key pinned through the same channel.
  - **Rejection.** The broker rejects an unsigned bundle, unknown fields or an older epoch (rollback). If a configured bundle is missing, invalid or older than its maximum age, live operations are denied; fixture mode is unaffected.
  - **Rollback protection depends on durable storage.** Comparing epochs protects only if the highest accepted epoch is kept in durable, protected storage that restoring older local state cannot lower. That storage is not yet defined; it is an open gate ([§11](#11-refinements-required-before-n2n3), gate 3).
  - **Contents (network).**
    - transport mode, proxy endpoint and proxy-auth reference
    - trust bundle and pins
    - destination registry, internal approvals and residency
    - deny lists and required hooks
    - log export settings
  - **Precedence.** Central policy, then local admin, then saved consent. Local operators may only narrow. Agents, views and inbound clients cannot change policy.
  - **No hosted dependency.** The broker reads a local file and never fetches policy from a CtrlAltDek service by default. Future hosted coordination may relay signed bundles but never holds the signing key or authors policy.
- **O.** Signing-key owner, bundle format, distribution tool and maximum age.

## 7. Client and deployment boundaries

Browser, PWA and native clients are presentation choices over the same broker authority (PURPOSE item 2). None holds connector or model credentials.

| Client or topology | Boundary | Status |
|---|---|---|
| Browser on the same host | Loopback broker, pairing, session cookie, CSRF, exact Host/Origin, strict CSP | I T V |
| Browser on another device | `--allow-nonloopback` over plain HTTP; fixture evaluation only | I (opt-in); TLS O (F3) |
| Browser-only access, no local broker | Still requires a customer-run broker reachable over TLS. The browser never receives connector or model credentials (ADR 0001) | P |
| PWA | Not implemented: no web manifest or service worker in `web/static` (`manifest-src 'self'` is already in the CSP). If added: install shell only, same origin and session rules, a service worker that never caches `/v1/` responses, no sensitive offline storage | O |
| Native shell (for example Tauri) | Not implemented (ADR 0001 options). If added: a presentation client using the same control API and OS trust store, with no privileged IPC that bypasses broker policy | O |
| Managed endpoint deployment | Signed packages, managed installation and configuration paths. The OS vault needs a logged-in user session (K1) | O (D1) |
| Development container | `scripts/container.sh` publishes on `127.0.0.1` by default with an explicit Host allowlist; e2e browsers run on an internal network | I T V (fixture only) |
| Agent worker | No network from the first instruction. Inference only as a broker operation (A3a/A3b). Copilot subscription stays disabled (outbound spike) | P / O |
| Future hosted coordination with a customer-paired broker | See below | P (not built) |

**Future hosted coordination with a customer-paired broker.** This topology is not built. The proposed boundary:

- The broker **initiates** an outbound, end-to-end encrypted relay as operation `coord.relay.connect`. There is no inbound listener on the endpoint.
- The relay is subject to the same registry, proxy, trust and residency rules as any other egress.
- The coordination service sees routing metadata only. It never sees connector or model credentials, policy-signing keys, consent authority or plaintext observations.
- The broker re-verifies consent at a trusted customer UI.
- Policy can disable the relay without affecting the free core.

This leaves commercial hosting possible later without a rewrite, and does not start building it.

### Inbound client reachability

**First-class, independent of outbound, and not yet approved.** Inbound clients, such as an MCP client or a CtrlAltDek ChatGPT app, are a supported product direction in their own right. They do not depend on the outbound agent result. The inbound MCP / ChatGPT app spike ran against fixtures only: it verified no live ChatGPT path. **No ingress is approved yet**, meaning no public listener, tunnel, relay or app registration. This record does not choose an inbound route. It keeps the reachability options open and sets the network rules any route must meet. A separate inbound ADR, owned outside this PR, records the inbound design.

| Reachability option | Status |
|---|---|
| **Local MCP.** A client on the same host as the broker, with no ingress from the network. | Retained option; O |
| **Customer-managed connectivity.** For example the customer's own VPN, reverse proxy or relay in front of the broker. It is not an automatic fallback for any other route. | Retained option; unevaluated, O |
| **Supported private tunnel.** The tunnel design evaluated in the spike is **not approved**: as evaluated it needs a runtime key held outside broker custody, and private OAuth forwarding is unverified. This is not a permanent prohibition. A supported tunnel that keeps credentials in broker custody and passes the rules below can be re-evaluated. | Retained option; current design not approved |
| **Public plugin-directory distribution.** Not ruled out. Individual self-hosted brokers lack stable public endpoints, so directory distribution would need customer-managed connectivity or a future, optional hosted routing layer ([§7](#7-client-and-deployment-boundaries)). Neither is designed here. | Not ruled out; O |
| **Hosted routing.** Future and optional, never required for the free self-hosted core. It needs the same custody boundary as hosted coordination. | Future, optional; P |

| Rule for any inbound route | Status |
|---|---|
| **Separate listener.** An inbound client endpoint is separate from the browser control plane and its admin routes. Consent, policy, credentials, pairing and connection modes are not reachable from it. | P (rule) |
| **Responses are processor transfers.** Data returned to an inbound client is `process` / `external`, like `model.transfer`. It goes through the same projection, classification, residency, consent and audit. Being on an inbound connection does not exempt it from egress policy. | P (rule) |
| **No gateway visibility assumed.** Responses travel on a connection the client or a tunnel opened. A proxy or SWG on the endpoint may not see them and may not be able to enforce on them. Enforcement stays at the broker. | P (rule) |
| **No silent fallback.** Choosing one reachability option never authorises another. A failed or denied route is reported, not replaced. | P (rule) |
| **Plan constraints (M1a).** An inbound client cannot own consent, policy or approval. A client request cannot authorise its own effect. Inbound operations get their own operation IDs and activity classes in the manifest. | Carried forward |

## 8. Status summary

| Element | Status | Evidence or owner |
|---|---|---|
| Distinct route families and manifest v1 | I T V | `server.go:register`, `Manifest`; `TestManifestMatchesRegisteredRoutes` |
| Granular operation IDs on every route; `mayTrigger` | P | N2 |
| Write operation IDs (`github.review.approve`, `discord.message.publish`) | I S T V | `broker/types.go:Catalog` |
| Exact Host / Origin / Fetch Metadata / CSRF | I T V | `TestTransportProtections`, `TestConsentOverHTTP` |
| TLS for remote control plane | O | F3 |
| Exact-host HTTPS egress, dial-time address checks, redirects, bounds | I T V | `netguard_test.go`; ADR 0005 recorded live run (Debian, no proxy), not independent |
| Environment-proxy refusal | I T V, retained | `TestProxyEnvironmentFailsClosed`; `doctor` |
| Destination registry, typed deny reasons, egress log | P | N2 |
| Explicit enterprise proxy, managed CA, no fallback | P | N3 + approved topology |
| Trust modes and pinning | P (system roots implicit today, I) | N2/N3 |
| Internal-destination approval | P (blocked by default, I T V) | N2 |
| CONNECT-only operation metadata | P | N3, operator opt-in |
| Residency attributes and policy | P | F4 / N2 |
| Signed central policy bundle | P | F4 |
| PWA, native, managed packaging | O | D1 |
| Hosted coordination relay | P (not built) | Separate approval |
| Inbound client reachability | First-class, independent of outbound; options retained (local MCP, customer-managed connectivity, supported private tunnel; directory distribution not ruled out); fixture-only spike; no ingress approved yet | M1a, separate inbound ADR |
| Gateway, proxy or inspection evidence | O | N3 with an approved gateway |
| Refinement gates: proxy DNS contract, manifest not authorisation, durable epoch storage | O, open | [§11](#11-refinements-required-before-n2n3) |

## 9. Consequences

- **N2:** builds the destination registry, the single egress client with operation IDs, typed deny reasons, the egress log, manifest v2 and their negative tests. It keeps the proxy refusal. Gates 2 and 3 in §11 must be closed first.
- **N3:** may add the proxy only as specified here, and only with demonstrated destination enforcement, managed CA, no fallback and observed gateway records. All three gates in §11 must be closed first.
- **F3, F4, A3b and M1a:** consume this record for TLS, the policy bundle, the inference egress operation and inbound exposure respectively.
- **Gateway rules:** keyed on browser path alone remain insufficient until manifest v2 exists. Even then, the broker's own policy is the enforcement point.
- **Fixture control:** the fixture `stall` control's ability to refresh a live source in the mixed runtime is a classification fact recorded here for F1's lab/live separation, not a new capability.

## 10. Pending operator decisions

None of these is assumed, and merging this record accepts none of them. Until each is decided, the corresponding live path stays disabled and fixture work continues.

1. **Network owner:** who approves network policy for each deployment, and who receives gateway evidence.
2. **Destinations:** allowed hosts and ports per operation ID (for example `api.github.com:443`, a GHES host, a BYOK endpoint), and the expected account or tenant for each.
3. **Internal destinations:** whether any exist, their owner, exact hosts, ports and CIDRs.
4. **TLS:** whether TLS inspection is used, which roots to trust (system, a managed bundle, or both), and which destinations, if any, must be pinned or excluded from inspection.
5. **DNS:** resolution authority in proxy mode, split-horizon behaviour, and the expected handling of internal and metadata ranges at the proxy.
6. **Proxy:** whether one is required; its endpoint; plain or TLS client→proxy hop; authentication method (none, Basic via vault reference, Negotiate/Kerberos or mTLS). Any new dependency needs approval.
7. **Gateway metadata:** whether to send CONNECT operation headers, and their names.
8. **Logging and evidence:** what may be logged, retention, SIEM export format and transport, and any restrictions on capturing gateway records.
9. **Central policy:** distribution channel, signing-key owner, bundle format and maximum age.
10. **Residency and retention:** allowed regions per data classification, and provider retention requirements.
11. **Supported clients:** managed operating systems, browsers and devices, and whether PWA or native packaging is wanted.
12. **Remote control plane:** TLS termination owner and allowed remote origins (with F3).
13. **Saved-grant auto-dispatch:** whether it is permitted for live writes, and for which operations (with F4/F6).
14. **Inbound reachability:** which options to evaluate first: local MCP, customer-managed connectivity, a supported private tunnel that keeps credentials in broker custody (the evaluated design is not approved), or later directory distribution through customer-managed or optional hosted routing. Also client identity, and the operations and data exposed. No ingress is approved until then.
15. **Hosted coordination:** whether to pursue it at all. This would be a separate approval and threat-model revision.

## 11. Refinements required before N2/N3

These came from review and are tracked as **open gates**. None needs a fundamental architectural change. Each must be resolved in a later revision of this record, or in the owning increment's ADR, before the implementation it gates begins. Merging this record keeps all three open.

| Gate | What remains open | Gates | Owner |
|---|---|---|---|
| **1. Proxy-side DNS enforcement contract** | When the proxy owns DNS resolution, the broker cannot independently guarantee the final destination IP. Its pre-CONNECT name checks are not equivalent to direct dial-time validation ([§3.4](#34-dns-resolution-authority)). An explicit enforcement contract with the approved proxy is needed, covering: which address ranges it must refuse (at least those `netguard.PublicAddr` blocks, apart from approved internal CIDRs); how its resolution is bound to the name the broker checked; how a refusal reaches the broker; and what evidence demonstrates enforcement. Without the contract and that evidence, proxy mode claims no internal-address protection. | N3 | N3; operator decisions 5 and 6 |
| **2. Manifest metadata is not authorisation** | `mayTrigger`, operation IDs and activity classes describe possible behaviour, for discovery and observability. They authorise nothing. Every consequential operation must still be authorised separately at execution time, as `executeClaimed` does today for fixture writes. N2 must state this in the manifest contract and show by test that changing or removing manifest metadata cannot enable, skip or replace an execution-time check. | N2 | N2, with F4 |
| **3. Durable, protected policy epoch** | Signed bundles with increasing epochs prevent rollback only if the highest accepted epoch is stored durably and protected, so that restoring older local state, backups or the runtime directory cannot lower it. Record encryption detects slot swaps but not rollback of the same slot ([ADR 0004](0004-storage-encryption.md)), so the current store alone is not enough. Still to define: where the highest accepted epoch is kept, how it is protected, and the fail-closed behaviour when it is missing or inconsistent. | N2 and N3 network policy, via F4 | F2 and F4; operator decision 9 |
