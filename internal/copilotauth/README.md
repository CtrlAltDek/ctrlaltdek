# Copilot OAuth lifecycle experiment

This package is **unwired and not production-ready**. It contains a GitHub.com
device-flow transport but provides no agent adapter, policy, consent, UI, app
registration or entitlement verification. Tests use synthetic in-memory HTTP
routes only and cannot establish upstream compatibility.

## Documented upstream behavior

- The [Copilot SDK authentication guide](https://github.com/microsoft/copilot-sdk/blob/main/docs/auth/authenticate.md)
  and [OAuth setup guide](https://github.com/microsoft/copilot-sdk/blob/main/docs/setup/github-oauth.md)
  document an application's OAuth/GitHub App user token passed explicitly to
  the SDK, with logged-in-user fallback disabled. A subscription is required.
  The SDK can pass a token into its runtime; the runtime then has that token.
  Application-side storage, expiration and refresh remain the application's
  responsibility. Its session token callback requires more than one hour of
  remaining life after validation. The SDK guide does **not** establish a
  minimum Copilot-specific OAuth resource scope.
- GitHub's [OAuth documentation](https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/authorizing-oauth-apps)
  documents authorization-code and device flows. Device flow requires enabling
  it on the registered app; respect returned polling interval, `slow_down`,
  expiry and denial. Web flow should use state and PKCE. The issued token must
  be used to revalidate identity. `offline_access` requests expiring tokens;
  access tokens last eight hours, and refresh tokens expire after six months
  without use. Refresh rotates both tokens and invalidates the previous pair;
  the scopes cannot be changed by refresh. GitHub.com registrations from
  5 January 2027 require expiring user tokens. Existing grants can cause scope
  inheritance; an omitted scope is not proof of an empty grant.
- GitHub's [authorization API](https://docs.github.com/en/rest/apps/oauth-applications#delete-an-app-authorization)
  documents grant deletion using app client credentials and an access token;
  it deletes all that user's tokens for the app. User-side GitHub settings
  offer another revocation route. Local deletion alone is not remote revocation.

## Device transport and operator prerequisites

The provider uses fixed GitHub.com device-code, token and `/user` endpoints
and the GitHub API grant-deletion endpoint. `GitHubRoutes` requires a
broker-supplied `http.RoundTripper` **separately for each operation**: device
code, poll, identity, refresh and revoke. There is no built-in HTTP client,
default transport, environment proxy lookup, DNS resolver, redirect following,
or package-level retry. The broker routes must themselves be independently
verified to enforce endpoint/operation policy, configured DNS, proxy and trust
roots, deny fallback and redirects, honor cancellation, and avoid logging or
echoing credentials. An arbitrary `RoundTripper` can violate these requirements;
this package cannot inspect or enforce its internals. Token request bodies and
the identity `Authorization` header contain credentials.

The transport requests only `offline_access`; it validates an explicitly
returned empty resource scope and rejects inherited or unknown scopes. It
requires an expiring access/refresh pair and verifies the returned numeric user
ID through `/user` on acquisition **and** refresh. The trusted configuration
must bind that ID and client ID to the manager. Polling observes the returned
interval and `slow_down`; unknown, malformed, oversized, redirected or
ambiguous responses fail closed. Local limits may reject upstream values
outside the bounded contract. Refresh uses the device-flow exception documented
by GitHub: no client secret and no scope parameter. Stored records bind the
device-flow provenance so another provider's credentials cannot silently be
refreshed using this exception. Grant revocation instead
requires the app's client ID and secret and accepts only HTTP 204 as success.

Only after the independent gates are approved, the operator would need to:

1. [Register an OAuth app](https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/creating-an-oauth-app)
   under an authorized personal account or organization, supplying the public
   application name, homepage URL and callback URL GitHub requires. This
   device-only implementation does not use a callback.
2. Enable **Device Flow** in that registration and retain expiring user
   tokens. `offline_access` requests expiration per authorization; older
   servers that do not return a refresh token are rejected.
3. Configure the app's client ID and the intended user's stable numeric GitHub
   ID in trusted broker configuration. The user must authorize the app at the
   fixed GitHub device URL. The broker must present the user code only through
   an approved trusted operator channel. Prompt formatting redacts the code;
   explicit JSON serialization includes it and must remain within that channel.
4. Generate the app client secret for API grant deletion and provision it
   separately into the selected broker vault at `AppSecretRef(clientID)`.
   No provisioning UI is implemented here. Device polling and refresh do not
   use that secret. A lost, invalid, or locked secret blocks remote revocation;
   the operator may instead revoke through GitHub and explicitly acknowledge
   that independent action.
5. Obtain any required organization app approval and Copilot subscription
   entitlement. Neither an empty resource scope nor successful OAuth proves
   Copilot access; do not broaden scopes to compensate.

No registration, client secret, credential, or live OAuth request was made for
this implementation. No GitHub Enterprise Server endpoint is supported.

## Current contract and gates

The manager binds a record to profile, application and verified stable subject,
uses `vault.Local`'s connector-purpose scoped entry or the simulated fixture
vault, and refuses ambient credentials and other backends. `vault.Local` is
itself experimental and not approved for production. The native OS vault is
deliberately rejected: its timed-out calls can complete asynchronously, so a
write cannot safely serve as the lifecycle's durable transition. Fix and verify
that behavior before supporting native custody. Fixture vaults accept only
in-package synthetic providers. A local manager rejects a profile ID that does
not match the vault's immutable profile.

Active credential records carry an opaque random generation persisted alongside
the token pair. `Prepare` refreshes if necessary and returns the generation
without exposing a token; `WithBoundAccess` releases only the exact current,
unexpired generation and never refreshes. Thus refresh requires a new
authorization. Version 1 records without a generation are rejected, not
silently upgraded. The manager's process lock serializes its own access and
revocation, but the broker must independently serialize current policy and
consent checks with delivery. These APIs are not wired to live inference.

`ServeBoundHandoff` is an experimental request-bound credential channel. Its
preflight callback runs external hooks outside manager locks and returns a narrow
send guard. The guard runs under cancellation-aware, same-binding manager
serialization, rechecks current authority and hook registration, and holds those
checks through a synchronous send bounded to five seconds or the earlier request
deadline. It must not invoke external
hooks, manager methods or reentrant authority callbacks. Broker hook snapshots
reject registration/mode changes between preflight and send and serialize
registry mutation with delivery. A consumed final-use transfer can authorize its
already-audited request; it cannot authorize a new request or bypass revocation.

The synthetic broker integration owns separate inference and credential
channels and commits correlated, unconfirmed handoff evidence before releasing
bytes. Linux broker wiring verifies connected Unix-stream socket identities
using `SO_COOKIE`; duplicate descriptors/wrappers of one socket and channels
without verifiable descriptor identity are rejected before consuming consent.
Other platforms reject this experimental handoff. Credential handoff consent
is persisted in the processor terms: changing it invalidates old authority,
requires a fresh consent/scope decision, and cannot be undone by restoring the
prior configuration.
The adapter must close the credential channel before completing
inference; failure to finish it within one second of the response is unknown,
not successful cleanup. Failed durable processor revocation faults the broker
and cancels active requests even when the revocation cannot be persisted.
That cancellation is not evidence of durable revocation after reinitialization.
Cleanup waits at most one additional second for the canceled credential service.
Trusted hook callbacks must honor their context: Go cannot preempt a callback
that ignores cancellation, although a late callback cannot authorize delivery
for a canceled or no-longer-active request.
No production runner or real credential handoff is enabled.

The local vault locks after an ambiguous commit error, but its test suite shows
that reopening can recover the newly written snapshot after that error. The
credential manager currently has no durable external uncertainty marker to
distinguish that case after restart. An old valid snapshot can also be restored
without an independent rollback anchor. Generation persistence alone therefore
does not establish the required crash, ambiguous-commit or rollback guarantees;
do not enable real credentials on this basis.

### Linux native custody: blocked

The pinned `go-keyring` API has no context parameter. Its Linux `Set` uses
Secret Service `CreateItem` with replacement enabled; `Delete` also makes
uncancellable D-Bus calls. `vault.OS` returns `ErrLocked` on timeout without
waiting for those calls. A timed-out write or delete can therefore finish
after a later transition or after a process restart; an error is not proof
that a mutation did not happen. The pre-cancel check only avoids starting an
already-cancelled call; cancellation racing with dispatch remains ambiguous.
The synthetic `vault.TestOSCallTimeoutMayMutateAfterRecovery` demonstrates
late overwrite and deletion; it does not test a real Secret Service daemon or
prove crash durability. `copilotauth.New` continues to reject `vault.OS`.

A candidate design requires all of the following before reconsidering that
gate:

1. Hold an OS-enforced, lifecycle-wide exclusive lock across all participating
   processes and prevent other writers from using the same account namespace, and
   maintain a private, durable, crash-consistent, non-secret journal bound to
   the installation and full credential binding. Reject missing, corrupt or
   otherwise unverifiable journal state rather than treating it as a new
   authorization. Detect rollback or restoration with an independently
   verified monotonic anchor, or keep use blocked when freshness cannot be
   established. Define and test initial enrollment and recovery limits.
2. Before every keychain mutation, durably record a pending operation and a
   fresh, never-reused generation/account identifier. Store each credential
   generation separately; never overwrite or delete an account that can still
   be targeted by an older outstanding call. Only durably publish the new
   authoritative generation after a confirmed write. Read only the published
   generation, under the same lock, and validate its binding and state.
3. Before any acquire, refresh or revoke provider call, durably block use of
   the prior generation. A crash or error at any step leaves the binding
   blocked, including when a write eventually succeeded. Do not retry an
   uncertain upstream operation or infer success from a keychain read. Recovery
   requires independent grant revocation and an explicit durable transition to
   a new generation; old late writes must remain unreachable. Garbage collection
   must not race outstanding calls or reuse their identifiers.
4. Verify the selected Secret Service provider's item identity, replacement,
   acknowledged-write durability, locking, restart and error behavior, and
   test crash injection at every journal/keychain/provider boundary, delayed
   writes and deletes, competing processes, daemon restart and rollback. A
   process-local mutex, waiting for a timed-out goroutine, a successful probe,
   or read-after-write alone cannot establish these properties.

This is a design sketch, not an implemented journal or a claim that the
existing Secret Service API supplies the required guarantees. The current
experimental lifecycle remains unwired, and no real keychain or credential
was used for this assessment.

### Synthetic SDK callback handoff

The worker request/result channel cannot carry credentials.
`adapterprotocol.Exchange` sends one request and waits for one response;
`ServeOne` sends that response only after the adapter execution returns.
An SDK token callback occurs during execution, but there is no broker-side
callback reader on that channel. A callback frame is rejected as a malformed
result and the outcome becomes unknown, as
`adapterprotocol.TestChannelCannotMultiplexCallbackRequest` demonstrates.

The experimental launcher can now pass a separate connected capability socket
at fd 4 alongside the request socket at fd 3. `ServeSyntheticHandoff` and
`RunSyntheticAutoSession` exercise this channel and SDK callback with **only
the fixed invalid synthetic token**. Messages and calls are bounded; the
broker independently supplies the expected request and generation, checks
host/reason and binding, numbers callbacks, and invokes a trusted authorization
callback for each delivery with the token expiry. Denials, replay, mismatch,
deadline and cancellation close the channel. The callback must honor its
context and recheck all current authority, including generation. Channel
possession is a capability, not identity or isolation proof. A successful
write cannot be recalled, and cancellation or revocation racing an already
commenced write cannot guarantee that no bytes reach the peer.

The experimental `ServeBoundHandoff` connects `WithBoundAccess` to the same
bounded channel, and `RunBoundAutoSession` connects it to the SDK token callback.
Only synthetic tests exercise this path; it is not wired into the live broker.
The trusted authorizer must hold current policy and consent authority through
the synchronous release call, serialize revocation with that call, and never
retain or invoke the release callback asynchronously. The channel rejects
subsequent sends but cannot enforce the authorizer's lock discipline.
The SDK callback supplies host, reason and optional session ID, but no
cancellation context; the adapter must bind it to the enclosing session lifetime.

No live source is connected: the fixture callback is not the broker's policy,
consent or revocation enforcement. Live integration would need generation
uncertainty/recovery protection, unique request IDs across channels and restart, independently restricted
endpoint ownership, serialization of delivery against revocation, secure
custody, and further concurrency, crash and cross-process tests. The SDK
runtime receives the token and may retain it; Go cannot ensure erasure. The
synthetic channel and launcher probe do not establish OS isolation or authorize
live use. The experimental adapter entrypoint converts fd 4 into a close-on-exec
connection and closes the original descriptor before starting the SDK child.
A synthetic child-process test checks descriptor inheritance, but the
actual SDK/CLI process boundary remains unverified.

The trusted provider must verify subject and actual scopes on each returned
token pair. The current experimental contract accepts only an explicitly
verified **empty** resource scope, not an unknown or broad grant; it does not
claim that this scope is sufficient for Copilot. It requires expiring access
and refresh tokens. It persists an `uncertain` state before acquisition or
refresh, and a `revoking` state before remote deletion. Failed, interrupted,
or ambiguous operations stay blocked; an operator may explicitly acknowledge
independent grant revocation before starting over. A successful local
acknowledgment is not proof that GitHub revoked anything.

Managers with the same binding share a process-local striped mutex.
`vault.Local` also holds a file lock while unlocked, but no lifecycle-wide
cross-process compare-and-swap exists; reopening, multiple vault objects or
profiles pointing to the same identity require separate exclusivity review.
Stripe collisions also serialize unrelated bindings. The callback and provider
are trusted broker code, and must not retain, log or expose tokens. Token buffers are cleared
where owned, but Go cannot guarantee complete erasure. The callback executes
under the manager lock and must not re-enter it.

Before any real integration, require an approved registration and client-secret
custody; independent review and interoperability of the device implementation,
identity and actual-scope validation, expiry/revocation propagation, recovery,
cross-process exclusivity, native vault behavior, network policy/proxy/trust
roots, current broker policy and consent checks, audit/redaction, and a
verified isolated runtime and secure token handoff. Confirm the upstream
minimum scope and subscription/organization entitlement without assuming
success or escalating scopes. No credential, registration, or live test was
used here.
