<p align="center">
  <img src="branding/logo.svg" alt="Ctrl Alt Dek" width="280">
</p>

# CtrlAltDek

**Give your agents a screen of their own without giving them control of yours.**

CtrlAltDek is an independent, agent-powered operational console for the projects, systems and information you care about. Think continuously updating columns of pull requests, build results, threat models, security news, social conversations and agent activity. Ask your agent to create, rearrange or retire a view, investigate a finding, or propose an action. You decide where data may travel and what the agent may do.

The agent can shape the workspace in seconds. The application retains control of credentials, capabilities, policy and execution.

> **Project status:** initial pre-release. The broker, view service, consent and policy engine, encrypted storage and browser UI run end to end in **fixture mode**, labelled `SIMULATED`, with no external effects. Opt-in live **read-only** sources and configured Copilot Auto inference on the qualified Linux x64 deployment are available. Normal builds support user-requested inference without expiring trial approvals or mandatory submission budgets; credentials, isolated execution, mediated egress and broker data authority remain required. View changes require a separate operator decision. Live GitHub reads and real provider writes remain disabled. See [running](docs/RUNNING.md#production-inference-linux-x64) and the [roadmap](ROADMAP.md). Historical HTML prototypes are not deployed services or security controls.

## Quick start

```sh
make build && ./bin/ctrlaltdek serve   # fixture mode on http://127.0.0.1:7317; open the printed pairing link
```

Tests, containers, LAN access and live sources: see [Running CtrlAltDek](docs/RUNNING.md).

## What makes it different

- **A living interface:** create persistent or temporary views from registered sources in a column-based workspace. Updates are declarative, small and reversible, with no application rebuild.
- **Open to your systems:** Git repositories, forge APIs, generic approved HTTP/API targets, feeds and social services. Read and write capabilities are independently scoped.
- **Bring your own agent and model:** use a supported local executable, SDK or API. Copilot is first. Other adapters can be added without changing the core view contract.
- **Intentional trust boundaries:** see which data an action moves, the processor and destination, the effective identity, and the policy decision. Grant an action once or a bounded class of actions. Review and revoke saved consents.
- **Security foundations:** OS-backed secrets, encryption, provenance, auditable actions, hook awareness and enforcement through an independently controlled broker.
- **Your deployment:** free self-hosted core, with browser access. PWA/native packaging, managed endpoints and optional paid offerings are planned.

## Start here

| Document | Purpose |
|---|---|
| [Purpose and principles](docs/PURPOSE.md) | Product definition and non-negotiable commitments |
| [Roadmap](ROADMAP.md) | Proposed delivery phases and acceptance criteria |
| [Architecture](docs/ARCHITECTURE.md) | Initial design, contracts and deployment boundaries |
| [Technology decision](docs/adr/0001-initial-runtime.md) | Proposed stack, alternatives and validation |
| [Decision records 0002–0006](docs/adr/) | Stack validation, agent transport, storage encryption, live read connectors, managed network (proposed) |
| [Running](docs/RUNNING.md) | Build, test, containers, ports and live sources |
| [Threat model](docs/THREAT-MODEL.md) | Trust boundaries, abuse cases and release gates |
| [Commercial model](docs/COMMERCIAL.md) | Free core and possible monetisation |
| [Brand guide](branding/STYLE.md) | Approved identity, tokens and Deksy |
| [Interactive prototypes](docs/prototypes/README.md) | Historical design experiments and pricing lab |
| [Build brief](COPILOT-BUILD.md) | Initial implementation task for Copilot |

## Deployment commitment

The complete self-hosted core will remain free. Bring your own agent and model by default, with any provider usage charged according to your own arrangements. Local operation does not require a CtrlAltDek subscription, hosted account or mandatory telemetry. Security, privacy, source/action distinction, consent and encryption belong to the core.

## License

Core repository contents are licensed under [Apache License 2.0](LICENSE), except separately licensed third-party material identified in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). See [brand usage](branding/STYLE.md) for identity guidance. Future products and hosted services may have separate commercial terms.

---

**Deksy** is our Scottish wildcat mascot. The background workers are affectionately known as **Deksy's Midnight Runners**.
