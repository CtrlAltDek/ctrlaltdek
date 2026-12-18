# Threat model

Living design and verification document. The sections up to "Residual risks" are the baseline; "Implementation status" records what the M0/M1 code enforces today and the tests that show it.

## Assets and boundaries

Assets: connector and model credentials, encryption keys, source records, private repositories, social identities, consent records, view config, approvals, audit events, host resources and provider access. Actors: operator, organisation administrator, connected external source, agent, model provider, collector, trusted broker, hook process, browser and other local processes.

| Boundary | Example | Required property |
|---|---|---|
| Source → collector | PR comments, social messages, remote JSON | Validate, size-limit, classify and preserve provenance; regard text as untrusted |
| Collector → agent/model | Private diff to BYO endpoint | Explicit source/data/processor authorisation; no secret-bearing prompts |
| Agent → view service | JSON patch | Closed schema, revision/permission checks, safe rendering, no executable content |
| Agent → broker | Approve or publish | Typed intent; independent broker authorisation; no direct provider credentials |
| Broker → destination | Discord post, PR review | Correct effective identity, scope, target, audience and payload; revalidation |
| Browser → broker | Approval click | Real authenticated operator, trusted UI, CSRF/origin protections |
| Broker → OS vault/data store | Token resolution, data key use | Least privilege, scoped encrypted state, no fallback |
| Hook/plugin → broker | Rewrite an intended action | Trusted provenance and actual effective operation checked; mandatory failures deny |
| Hosted/remote path | Encrypted relay, shared workspace | Tenant/workspace separation, explicit custody, policy at endpoint and egress |

## Abuse cases and required tests

- Malicious content instructs agent to publish a secret, change consent or run a tool. Parser/renderers treat content as data; broker denies unauthorised operation and transfer.
- Agent attempts arbitrary HTML/JS/event handlers, URL fetches, path traversal or access to sources via view schema. Reject and retain previous revision; CSP and safe rendering defend in depth.
- Agent passes private data through apparently benign action (e.g. summary, encoded string, DNS, redirect, model prompt, export). Restrict agent input and egress, propagate trusted provenance, bind data permissions to effective request. Unknown provenance blocks automatic external transfer; don't claim perfect information flow tracking.
- SSRF and DNS rebinding against loopback, link-local, cloud metadata, private network or alternate IP representations. Validate resolved destinations and redirects, connect to verified target, enforce explicit allowlist/policy, disallow by default outside registered target scope. Deliberate internal targets require trusted configuration and network policy; never permit URL injection or implicit private-network access.
- Agent bypasses broker via local CLI/executable, MCP/tool, hidden hook, direct network or inherited env. Prove isolation and prevent unrestricted execution; disable unsupported transports. No arbitrary shell MVP.
- PR changes after approval, account/channel changes, consent revocation, duplicate/replayed request, race or ambiguous remote response. Bind resource revision and destination, check current grant, atomic consumption for once-only consent, idempotency and explicit unknown outcome. Test concurrent requests and cancellation.
- Unauthorised browser page invokes localhost API, action UI is spoofed by a generated view, session fixation/CSRF or stolen cookie. Origin/host and session checks, non-agent-controlled trusted UI, CSP, authenticated pairing and separate administrative permission.
- Keychain locked/missing, wrong account, corrupted/tampered ciphertext or backup, disk exfiltration. Block, surface safe error, authenticate ciphertext and minimise metadata; verify no unencrypted credentials, payloads or sensitive data in storage/logs.
- Hook bypass, outdated evidence, timeout, rewrite or discovered malicious repository hook. Required control enforced by broker, recheck effective operation; quarantine unknown code and fail closed on mandatory missing evidence.
- Multi-user cross-workspace access or confusion. Enforce workspace and subject at each access path; do not claim multi-tenancy until tested.

## Residual risks and release gates

A malicious privileged host administrator, compromised OS, provider, approved hook or compromised user account may access secrets or subvert control. Remote providers process permitted data according to their own terms and capabilities. A saved consent deliberately enables actions within its scope. No absolute guarantee against all inference or covert exfiltration is claimed.

Before any real side-effecting connector is enabled: verify input validation, source/model transfer controls, execution boundary, OS vault, encryption, trusted UI, revocation, concurrency, target revalidation, audit redaction, hook enforcement and network denial tests. Document omissions and disabled paths. Revisit this threat model when adding a new connector, adapter, runner, processor, delivery mechanism or hosting topology.

## Implementation status (M0/M1, December 2026)

Everything below runs in fixture mode unless marked **live**. "Simulated" means the fixture world, fixture vault and simulated hooks stand in for real providers; the broker, policy, consent, view, storage and transport code paths are the real ones.

| Boundary / abuse case | Implemented control | Evidence (Go tests unless marked e2e) |
|---|---|---|
| Source → collector | Strict decoding (unknown fields, duplicate/case-variant keys, depth, size and token limits). Text normalisation strips control and bidi characters and bounds length. Closed kinds/statuses. Links limited to registered HTTPS origins. Provenance and classification on every item. | `schema.TestUnmarshalStrictRejects`, `TestUnmarshalStrictLimits`, `TestText`; `collect.TestIncrementalDeltasAndSanitisation`; e2e "injected post renders as inert text" |
| Collector → agent/model | The fake agent receives items filtered by processor classification ceiling. This does not authorise prompts, view documents or source metadata for external transfer. The runner attempts an audit append but does not enforce its success. | `agent.TestTransferPolicyWithholdsRestricted`; e2e "restricted data is withheld from the agent" |
| Agent → view service | Closed view schema. Revisioned typed patches with atomic rejection; stale bases rejected. Server-controlled fields rejected. Text-only rendering; strict CSP with no inline script or style. | `view.TestInvalidPatchesRejectedAtomically`, `TestStalePatchRejectedAndPreserved`, `TestConcurrentPatchesSingleWinner`, `TestServerControlledFieldsRejectedOnCreate`; `web.TestIndexHasNoInlineScriptOrStyle`, `TestAssetsAreSelfContained`; e2e "schema-violating agent output is rejected…" |
| Agent → broker | Typed proposals only. The agent has no credentials and cannot decide. Provenance rules for content-derived proposals apply. | `broker.TestInvalidProposals`, `TestProvenanceRules`; `agent.TestPromptInjectionLeakBlockedByHook` |
| Broker → destination | Effective plan binds operation, connection, account, tenant, destination, audience, target revision and payload digest. Target revalidation at execution: a changed head becomes stale, and a changed audience is not covered by an earlier grant. Organisation audience limit. Connection modes are enforced. | `broker.TestApproveOnceBindsHeadAndCannotReplay`, `TestChangedHeadRejected`, `TestAudienceLimitAndRetarget`, `TestDestinationModes`; e2e 04-approve, 05-publish, "connection capability is enforced…" |
| Consent | Once, exact and scoped grants with use/TTL bounds and revocation. Consumption is serialised in memory. Ambiguous results and loaded `executing` records become `unknown` and are not retried. The restart test seeds that state; it does not prove a durable pre-dispatch claim. | `broker.TestExactGrantReuseLimitAndScope`, `TestScopedGrantRevocation`, `TestScopeBoundsEnforced`, `TestConcurrentDecisionsExecuteOnce`, `TestConcurrentSavedGrantConsumption`, `TestAmbiguousOutcomeNotRetried`, `TestRestartMarksExecutingUnknown` |
| Browser → broker | Single-use pairing tokens, HttpOnly SameSite=Strict session cookie, CSRF token. Exact Host allowlist and Origin and Fetch Metadata checks. Loopback bind by default. CSP, `frame-ancestors 'none'`, nosniff, no-referrer. COOP is sent on trustworthy origins only. The trusted panel is broker-rendered; views cannot change it. | `server.TestTransportProtections`, `TestConsentOverHTTP`, `TestCOOPOnlyOnTrustworthyOrigins`; e2e 01-pairing |
| Broker → OS vault / data store | Root key in the OS vault only. Per-partition wrapped data keys; AES-256-GCM with identity-bound AAD; blind indexes. Fails closed on a missing key, tampering or a newer schema. Refuses directories inside a Git worktree. | `store.TestDiskRoundTripNoPlaintext`, `TestFailClosed`, `TestTamperAndSwapDetected`, `TestRefusesWorktreeAndNewerSchema`; `vault.*`; `scripts/keyring-check.sh` (containers) |
| Hooks → broker | Required hooks per operation. Any non-pass result (deny, timeout, unavailable) blocks, and a recheck is required. Configured vs observed state is shown. All hooks are **simulated** and labelled. | `broker.TestRequiredHooksFailClosed`, `TestSecretPayloadBlocked`; e2e "required hook … blocks publishing" |
| Credentials missing | Execution blocks with an explicit reason; Recheck runs only under the existing grant. | `broker.TestMissingVaultFailsClosedThenRecheck`; e2e "missing credential blocks execution…" |
| Audit | Hash-chained records with payload redaction (digests, not text); verifiable in the UI. | `audit.TestChainAndRedaction` |
| SSRF / DNS rebinding (**live** HTTP sources) | Exact host allowlist, HTTPS only, no userinfo. Dial-time IP check of the connected address (private, loopback, link-local/metadata, CGNAT, ULA, documentation ranges, multicast, mapped/NAT64/6to4 forms). Same-origin redirects only. Size and time limits. Refuses when proxy variables are set. No methods, headers or credentials in config. | `netguard.*`, `httpsrc.TestConfigRejectsUnsafeOrAmbiguousEntries`, `TestCollectorUsesGuardedClient`, `TestFeedRejectsEntityExpansion` |
| Malicious repository (**live** Git source) | Fixed `git log` with hooks, fsmonitor, pager, signature programs, external diff/textconv, credential helpers and protocols disabled. System/global config ignored. Bounded output and time. | `gitlocal.TestHostileRepoConfigDoesNotExecute` (includes a positive control), `TestOversizedOutputFailsClosed` |
| Egress | No outbound requests unless the operator registers live sources; the manifest lists every egress host. | `app.TestFixtureOnlyHasNoEgress`, `TestHTTPSourcesAreLiveReadOnlyAndListedInEgress`, `server.TestManifestMatchesRegisteredRoutes` |

### Development container pairing

`scripts/container.sh token` requires Docker exec access to the running development container. Its broker issues one fresh code per connection to a `0600` Unix socket in a private `0700` tmpfs directory. Socket access is operator authority: never share or forward this socket. This mode replaces the startup link, so no pairing code is written to the development container's logs or volume. HTTP issuance still requires a paired operator session, origin and CSRF checks.

Codes expire at 15 minutes and are consumed once. After 20 failed exchanges, pairing stays locked until an operator issues a fresh code, invalidating all outstanding codes without closing existing sessions. See `TestLocalPairing`, `TestPairingRenewalAfterExpiry` and `TestPairingLockoutRequiresFreshCode`.

### Not yet enforced or not yet verified

- **Agent execution isolation.** Only the in-process fake agent exists. The Copilot adapter is disabled pending credential-custody and isolation approval ([ADR 0003](adr/0003-agent-transport.md)). Detected agent CLIs are never executed unless `doctor --probe-agents` is used, and then only with `--version` and an empty environment.
- **Real hooks.** No real hook integration exists; all hooks are simulated. Hook discovery of repository hooks is not implemented.
- **Real provider writes and live GitHub reads.** These are disabled, and their release gates above are not yet met with real credentials.
- **Platforms.** Hosted race tests target Ubuntu and macOS, not the development Pi. The macOS Keychain and Windows Credential Manager paths require separate opt-in tests.
- **Durability and scope.** The fixture broker does not transactionally persist a dispatch claim with grant consumption, and policy/audit save errors do not stop execution. Scoped grant matching checks audience size, not membership. The effective digest does not bind data references, classification or required hooks. Do not enable live actions on this evidence.
- **Plain-HTTP LAN exposure.** Opt-in (`--allow-nonloopback`). Pairing and session cookies are unencrypted on the wire; TLS is M2.
- **Multi-user, workspaces as security boundaries, hosted paths.** Not implemented; workspaces are organisational only.
- **Covert-channel and inference leaks** through permitted outputs are out of scope, as stated above.
