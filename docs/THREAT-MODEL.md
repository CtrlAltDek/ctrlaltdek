# Initial threat model

Pre-implementation baseline. Maintain this as a living design and verification document.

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
