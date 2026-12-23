# Purpose and product principles

## Product definition

CtrlAltDek is a multi-source, multi-agent operational workspace. Its value is the union of constantly refreshed situational awareness, low-cost agent-directed composition and explicitly authorised action. It is a standalone project.

A user can ask, for example:

- Create a temporary view of open PRs, failing checks and security advisories related to a release.
- Watch a project, a public advisory feed, a Discord channel and a registered HTTP endpoint in neighbouring full-height columns.
- Draft a release update for Discord. Ask before posting it.
- Review and approve a particular PR head, subject to provider and user permissions.

The application coordinates this work with source collectors, a view renderer, an agent adapter and a policy-enforcing execution broker. The user retains the authority to decide the acceptable degree of autonomy.

## Commitments

1. The complete self-hosted core remains free. BYO agent/model is the default. Core does not depend on a vendor control plane, hosted login, subscription checks or mandatory telemetry. Model/API providers may charge their own usage fees.
2. Local and remote user interfaces share the same backend authority. Browser/PWA/native are presentation choices. Installation is not permission to access the host.
3. Git-managed code defines capabilities. Runtime data and versioned declarative view definitions live outside the source checkout. Agents cannot introduce executable UI code, alter the application, add permissions or replace trusted approval UI.
4. Retrieve and send are separate capabilities. A source can be read-only, write-only, read/write or disconnected. An outbound operation is distinct from opening a feed.
5. Crossing trust boundaries requires informed authorisation, including reads from restricted sources and transfer to model providers. Configured user-requested inference does not require a separate expiring trial consent or mandatory usage budget; current source/data authority, required checks and revocation still prevail. External writes and view mutations retain their separate decisions.
6. Credentials use the native operating system credential store on supported endpoint deployments. Never persist secrets as JSON, plaintext files, .env, browser storage, prompts or logs. Data and encryption keys are scoped to their workspace.
7. Integrate with existing agent hooks and controls. Show observed versus configured state and fail closed when a mandatory control cannot be verified. Support Headroom context processing, JFrog Boost command wrapping, security products and trusted custom hooks through adapters.
8. Design enterprise-compatible operation routing, proxy and trust-store support, auditable decisions and managed installation. Respect CASB/SASE and endpoint policies. Never silently work around a block.
9. Refresh data deterministically with collectors. Invoke model inference only for meaningful user tasks or explicitly configured events. Set limits, report cost/usage where available and preserve the last valid view.
10. Prioritise accessibility, responsive full-height columns, keyboard operation, stable layouts, disclosure of freshness and meaningful status text.
11. Commercial add-ons can fund development. Core security, core execution and core self-hosting remain available without paying CtrlAltDek.
