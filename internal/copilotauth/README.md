# Copilot OAuth lifecycle experiment

This package is **unwired and not production-ready**. It contains a GitHub.com
device-flow transport but provides no agent adapter, policy, consent, UI, app
registration or entitlement verification. Tests use synthetic in-memory HTTP
routes only and cannot establish upstream compatibility.

## Fine-grained token trial path

The credential manager also accepts an explicitly provisioned fine-grained
personal access token, without creating an OAuth app. The broker verifies the
numeric GitHub subject through its fixed identity route and stores the token
in the selected vault. Browser setup obtains the expiry from GitHub's response;
the separate terminal provisioner still accepts an operator-supplied expiry.
The identity response does not verify the token's complete permissions.
The operator must explicitly accept this limitation and use a dedicated
expiring token without operational GitHub write permissions. Copilot Requests
is permitted for inference. A compromised trusted
adapter can use the token at approved destinations until expiry or revocation.

This credential cannot refresh. The manager refuses it when an hour or less
remains; replacement requires independent revocation and a fresh acquisition.
Revocation must be performed in GitHub and then acknowledged locally. An
experimental Linux `copilot-token` terminal command now connects native custody
to the fixed identity route using explicit direct egress; it refuses configured
proxy environments. It has not been tested with a real token or keyring, and
there is no terminal revocation-recovery command yet. Do not provision a real
token through it until recovery and the live integration are verified. The
live application and runtime remain disabled.

The trusted browser shell and Linux operator credential lifecycle now have
an HTTPS-only setup interface, but the application does not enable it until
the production runtime is ready. Trial account selection and consent are
bound to encrypted policy storage and audit. A synthetic token lifecycle has
been exercised against a disposable Secret Service keyring; this is not a
live-provider test.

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

The manager binds a record to installation, profile, application and verified
stable subject. An installation ID is mandatory for Linux native custody.
It supports the experimental encrypted local vault, the synthetic fixture
vault, and an explicitly configured Linux Secret Service lifecycle store. The
Linux path requires an operator-initialized journal and retains the manager's
cross-process lock across provider calls. `vault.NewOS()` alone is still not
accepted. None of these paths is production-approved. Fixture vaults accept
only in-package synthetic providers. The local and Linux managers reject a
profile ID that does not match the vault's immutable profile.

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

### Linux native custody: experimental implementation, not production-approved

The pinned `go-keyring` API has no context parameter. Its Linux `Set` and
`Delete` use uncancellable Secret Service calls, so timeout remains ambiguous.
The Copilot-specific path therefore does not update or delete a credential
account in place. Each write gets a fresh random account name, a durable
`pending` journal state is committed first, and a separate keychain commit
marker must return successfully before the new slot is published. A delayed
write can leave only an unreachable orphan; it cannot overwrite or delete a
newer slot. Copilot credential deletion is deliberately disabled. Orphaned
items are retained rather than garbage-collected because a timed-out write may
still recreate one. A private, durable authenticated commit-in-progress marker
binds each journal publication to the affected reference and sequence; a
leftover marker blocks reads and writes. Only explicit external-revocation
recovery for that exact reference can clear it. An invalid, unauthenticated or
legacy-format marker fails closed.

`vault.NewLinuxCopilotOS(runtimeDir, installationID, profileID)` explicitly
opts into this path.
Trusted setup must call `InitializeCredentialLifecycle` once before creating a
manager. Initialization writes a durable marker before any keychain mutation;
if interrupted, it cannot be retried automatically, even if delayed keychain
writes are not yet visible. Operator reconciliation is required; do not
remove the marker or retry until all earlier mutations are known unable to
complete. Anchor values for a sequence are deterministic under the immutable
journal key, so a delayed write to an anchor reused during recovery writes
the same value. The journal
lives in a private runtime directory, is MAC-protected by
a random key kept in Secret Service, binds the installation, profile and
hashed full credential reference, and uses an exclusive
`flock` across each complete lifecycle operation, including provider calls.
The runtime directory must be on a local filesystem with working exclusive
`flock`, atomic rename, file sync and directory sync semantics. Every
participating broker must use the same installation/profile pair and runtime
directory; non-participating direct Secret Service writers are outside this
serialization contract.
Before each mutation, an append-only, sequence-named Secret Service anchor is
written; startup rejects missing, corrupt, pending, or stale journal state.
The anchor detects a rollback of the journal file **only while the newer
Secret Service anchor items remain present**. Recovery from an uncertain item
requires explicit operator confirmation of upstream grant revocation and
publishes an empty revoked tombstone; it never reuses or deletes the old slot.

The synthetic `vault/copilot_linux_test.go` coverage exercises delayed entry,
commit-marker and anchor writes; restart with pending state; uncertain journal
commit recovery; file rollback against retained anchors; and same-process and
cross-process lock contention. It also checks that a late old write cannot
replace a newer slot. It does not exercise a real Secret Service daemon,
power-loss durability, or a full system restore. In particular, if the Secret Service database and journal are both
restored to an earlier consistent snapshot, the implementation has no
independent hardware monotonic counter and cannot detect that rollback. A
missing/lost anchor without a surviving commit marker also blocks use and
requires operator recovery outside this code. These are explicit production
blockers, not silently weakened checks.

No live credential, keychain mutation, provider network request, or real
Secret Service test was performed. Before production use, independently verify
the selected daemon's item identity, acknowledged-write durability, session
locking, restart behavior, account isolation and database restore semantics;
test crash/power loss at each journal/keychain boundary; prove how journal and
keychain backup/restore is handled; review the process-wide `flock` assumptions
for every writer/profile layout; decide safe orphan cleanup; and complete
independent security review. The feature remains unwired into the broker and
does not enable live Copilot authentication, inference, or credential
handoff.

The Linux vault suite also includes an opt-in Secret Service integration test,
enabled by `CAD_TEST_OS_VAULT=1` in the existing isolated keyring CI container.
It uses only synthetic credentials, tests reopen and simulated local recovery,
and removes its own keyring items when mutations complete without uncertainty.
Never run it against a personal keyring. It does not test remote revocation,
daemon restart, or power-loss durability.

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
