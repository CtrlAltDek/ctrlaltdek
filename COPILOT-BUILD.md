# Initial Copilot build brief

## Assignment

Act as the lead implementation agent for **CtrlAltDek**, a new independent project. I have supplied the bootstrap repository. Read `AGENTS.md`, `README.md`, `ROADMAP.md`, `docs/PURPOSE.md`, `docs/ARCHITECTURE.md`, `docs/adr/0001-initial-runtime.md`, `docs/THREAT-MODEL.md`, `docs/COMMERCIAL.md`, `branding/STYLE.md` and the historical prototypes. Follow them through implementation. The approved visual identity is Brand 01.

Use the new GitHub organisation/repository I select (suggested `CtrlAltDek/ctrlaltdek`). Confirm the actual repository location, current branch, permissions and visibility at the start. If I have not created it, ask me to identify or create/authorise the intended organisation/repo. Do not assume that the suggested GitHub handle is claimable. Do not edit other projects or publish a repository, release, PR or message unless requested. Do not register domains.

I want an implementation, not just another plan. Work through M0 and the M1 vertical slices in order, making small verifiable commits on a feature branch, with runnable tests and a working browser UI. Use issues/PRs only if I explicitly authorise the remote activity. First establish the fixture flow, then add real adapters behind explicit opt-in and verified controls. If a security-critical control is not feasible, keep the corresponding capability disabled and continue independent work.

## Explicit constraints

- Free self-hosted core forever. Apache-2.0. BYO model/agent; no mandatory hosted service, login or telemetry.
- Agent can rewrite versioned declarative views only. Runtime storage outside the Git worktree. Never allow generated scripts, shell, HTML, unrestricted URL/method injection, secret handling, capability grants or approval impersonation.
- Sources span Git/forge, API, HTTP, RSS, socials. Independent retrieval and write capabilities. No arbitrary network tunnel. Register finite operations and destinations under operator control.
- Trust boundary authorisation applies to reads, model transfers and writes, including local executables that call remote APIs. Human may grant once, exact repeat or scoped repeat, inspect and revoke. Recheck policy and effective request just before execution. Unknown data provenance or failed required control must not trigger automatic outbound action.
- OS keychains across Windows, macOS, Ubuntu and Debian, and encrypted persistent records. Do not use .env, plaintext/token files, browser storage or inherited secret env. No automatic insecure fallback. Explicitly document headless and platform limitations.
- Separate browser UI, execution broker, agent adapter and model endpoint; browser clients never possess connector/model secrets. Design PWA/native/enterprise and possible future hosting without implementing a SaaS control plane now.
- Respect and expose existing configured hooks (Headroom, JFrog Boost, security hooks and approved custom hooks). Report observed vs configured; fail closed if required checks cannot be verified.
- Activity-specific routes and policy manifests for CASB/SASE and corporate endpoints. Honour trusted roots, proxy and egress policy. No circumvention, generic privileged RPC or disguised routes.
- Never use a real user's existing workspaces, secrets or ambient developer credentials for test actions. I will identify eligible test resources and authorise real connector writes when ready.

## Work sequence

### 1. Reconnaissance and architecture

Inspect actual installed toolchain, repository, agent/harness and platform. Validate the proposed Go + SQLite + small web client stack against the ADR. Check current official Copilot CLI/SDK transport documentation, models, non-interactive auth, cancellation, structured results, tool controls and supported runtime. Avoid relying on hypothetical APIs. Evaluate WASM for extensions/compute, including broker authority and isolation. Record measured decisions and a practical packaging matrix. Establish the schema/contract versioning, storage boundaries and threat-model tasks. Do not build all future delivery modes now.

### 2. Fixture vertical slice

Create runnable service + statically embedded browser client, with documented local start command, no login or external calls in fixture mode. Use a compact three-column layout with independent scrolling, clear source/filter/freshness and persistent views, keyboard navigation and selected theme tokens. Implement actual JSON view history, validated optimistic revision patching and rollback; use fake agent returning structured patches. Keep trusted policy UI independent of editable columns. Use the approved keycap SVGs; present Deksy according to the guide.

Add fake collectors for Git/forge, HTTP/API and social. Demonstrate incremental updates and dynamic views without model calls on ordinary refreshes. Distinguish cached/stale/live/fixture. Demo read-only, write-only, read+write, and disabled destinations. Provide a fixture consent inbox where “approve PR” binds to a reviewed head and “post to Discord” binds to channel/account/audience and exact text. Demonstrate once-only/limited saved grant, denial, revocation, changed-head rejection, required hook denial and missing vault. All remote outcomes in fixture mode explicitly labelled as simulated.

### 3. Security foundations

Implement per-platform vault interface and independently protected policy store; key wrapping, encrypted runtime storage and migrations; safe browser session/origin/CSRF/CSP; broker-side enforcement and operation-specific endpoints, audit and route manifest. Verify provenance for collected data and external processor transfer. Write unit/integration/adversarial tests for all threat-model cases. For state transitions and once-only grants test concurrency, revocation and retries. Treat transport and hook enforcement coverage explicitly. Prove worker isolation before enabling local executable agent transport; supported API transport is acceptable where it provides enforceable bounds. Never launch a free-form host shell just to obtain an agent response. No embedded plaintext credentials or silent insecure fallback.

### 4. Real M1 integration

Start with an operator-approved read-only test Git repository and GitHub read/check scope. Add registered HTTP JSON/RSS and status collection with SSRF, redirect and data limits. Integrate Copilot first using a documented local CLI or SDK/API supported by the current environment; expose version, route, auth/capabilities and limitations. Add independently scoped GitHub PR review and Discord publish connectors behind explicit configuration/feature gates. Demonstrate real provider writes only on specific approved test resources and after security acceptance, including preview, revalidation, audit and failure paths. Record unavailable capabilities rather than substituting fixture outcomes. Maintain agent interface portability for Claude Code, Codex and Antigravity (cARL’s other production-validated harnesses), and evaluate Cursor and Gemini CLI using supported modes, with no dependency on cARL.

### 5. Verification and delivery

Create CI for Windows/macOS/Linux, with Ubuntu and Debian coverage for runtime/keychain; include isolated fixture tests, unit/integration tests, lint, dependency and secret scanning, build reproducibility and version metadata. Run local test commands and record results. Include a repeatable benchmark for startup, idle CPU/RAM, incremental patch size and responsiveness. Acceptance requires an end-to-end fixture demo, tested broker policy paths, verified platform capabilities, explicit warnings for untested real integrations, and a living roadmap/threat model reflecting actual implementation. Document exact commands to start, test and configure safe real integrations; list all gaps. Update README status and propose the next slice.

## Completion report

Return branch and commits (remote PR link only where authorised), file/module overview, repeatable build/test/run commands, results with evidence, live versus simulated capabilities, blocked features and reasons, threat model changes, and measured next steps. Do not claim that a planned or simulated control is implemented. Keep work moving within the approved scope.
