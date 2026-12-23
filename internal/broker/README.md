# Experimental live view decisions

This is **disabled trusted wiring**, not an app/UI or model execution capability.
The fixture runner and ordinary live read-only profile are unchanged.

Trusted configuration must explicitly provide `Config.LiveViews`, backed by the
same live-profile store as policy/audit. `ExchangeSelected` (or its separate
credential-channel variant) obtains the selected snapshot from that service,
checks its workspace/base revision, and releases it in the exact audited model
payload. Every selected field requires disclosure scope; every column source
must pass current source scope, classification and registered read capability.
An out-of-scope column denies the entire request rather than leaking a partial
document. The selected response guidance supplies the closed `setTitle` shape
and a complete JSON example. Other operations are currently rejected.

Only a completed, audited selected exchange produces a bounded, short-lived
broker receipt. Nonselected responses cannot produce actionable proposals.
`LiveViewOperator.Propose` independently decodes and validates the response and
binds the exact patch, selected snapshot, workspace/view/base revision, request,
operator, policy, processor terms and hook snapshot. The displayed proposal is
an independent copy. `Decide` accepts only a fresh, matching one-time decision;
there is no saved consent or auto-apply path.
Trusted operator wiring can list independent copies of unconsumed, unexpired
proposals with `Pending`, and verify its exact bound service and live store
with `UsesViews`. Listing does not authorize or reserve a decision.

Before dispatch, the broker atomically inserts an immutable `view-claim` and
an unknown `view.patch.intent` in `policy.db`. The encrypted claim includes the
exact authorization, typed patch and resulting revision. Current processor and
source-mode versions are checked in that transaction. View, shared-store
dispatch, policy and hook guards remain held through the `runtime.db` write
and completion audit. Independent view services cannot overwrite a durable
revision; other brokers cannot acknowledge revocation during guarded dispatch.
External hook callbacks and notifications run outside policy/dispatch guards.

Revision CAS uses a shared-store authenticated head cache, built once from
encrypted history. Each write uses primary-key head/sequence checks and one
runtime transaction, not a full-history decryption. Unexpected foreign
connection writes or head changes fail closed. No schema or AAD changes are
required; reopen rebuilds the cache from existing records.

The two databases **do not commit atomically**. Interrupted intent acknowledgement,
runtime-write errors or failed completion audit return no view and an unknown
error. Committed claims remain consumed; restart validates intent/claim consistency but
never infers completion, recreates a proposal or retries a mutation. Runtime
state may already contain the revised view despite an unknown result.

Tests exercise actual in-memory SQLite reinitialization, injected failure
windows, exact bytes, denial, concurrency and revocation. They are not proof of
disk/process crash recovery, upstream compatibility, native custody or approved
production isolation. No provider, real credential, application or UI is wired.

## Managed egress handoff

The trusted `ExchangeWithManagedEgress` and selected-view variant join the
existing request and credential channels to a configured provider proxy through
a third private Unix control socket. Linux verifies all three connected socket
identities are distinct; other platforms reject this path. Proxy serving starts
only after the authorized request is durably audited and handed off. Completion,
cancellation, revocation and failures cancel, close and join proxy service and
its tunnels. Proxy errors yield an unknown outcome, not a direct-network fallback.
The adapter must leave control open and finish its control requests before
responding; pending control bytes or premature closure at completion fail
closed. Trusted proxy authorization callbacks must honor cancellation.

Synthetic loopback tests exercise this lifecycle; they do not establish worker
isolation, network-policy enforcement, native credential custody, or production
provider compatibility. No process launcher, app integration or production
transport is enabled by these APIs.

`NewLiveTrial` is a separate trusted entrypoint that requires `LiveTrial`,
an explicitly selected persistent live profile, and the matching profile store.
It binds that store to trial use, then atomically commits a five-submission
profile-wide budget with each pre-dispatch audit and grant debit. Failed or
unknown sends count after authorization; pre-authorization denials do not.
Broker-authorized submissions are not provider API calls or charges.

The ordinary live entrypoint cannot dispatch in a bound trial store, including
if it was opened before the trial binding. This is a per-profile boundary, not
an installation-wide trial registry: another profile or independently wired
ordinary live entrypoint is outside the budget. The trusted application must
enforce its one selected trial profile and prevent alternate entrypoints before
enabling a trial. No application or launcher is wired here. Synthetic SQLite
tests reinitialize brokers but do not establish disk crash or rollback safety.
