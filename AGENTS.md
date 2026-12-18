# CtrlAltDek agent instructions

Read README, PURPOSE, ROADMAP, ARCHITECTURE, ADR 0001, THREAT-MODEL and the brand guide before changing implementation. The Copilot build brief is the initial task context. Use the latest approved architecture decisions when they supersede this bootstrap.

## Invariants

- Standalone product. Complete self-hosted core always free and BYO agent/model default.
- Core and runtime views/data are separate. No executable generated views, arbitrary source URLs, secrets, approval UI, policy or tool execution in view documents.
- Treat collectors, fetched content, model responses, repository config and discovered hooks as untrusted inputs. Schema validation, bounded permissions and provenance are required.
- Read, review, publish, other write, export, model transfer, tool and admin capabilities are distinct. Enforce at trusted backend, independent of UI and model. Saved consent never overrides a current deny, scope, revocation, target change or required check.
- Use OS keychain credential custody for MVP native brokers. Fail closed if unavailable; no plaintext/ambient credentials. Encrypted data, safe session/transport, scoped storage, redacted logs and verified isolation are release requirements.
- Required hooks must be observable and enforceable. Respect proxy, trust roots and network policy. Never bypass a security product or silently route around a denial.
- Fixture mode clearly labelled, entirely local, no external effects. Only use approved live test targets and separately authorised test actions. A fixture or mock is not proof of a production feature.
- Use the approved 01 identity; full-height column layout. Accessibility and trust UI are first-class.
- Preserve Apache-2.0 and third-party notices. Do not add a paid gate to core security or self-hosted operation.

## Engineering

Use maintainable, small dependencies; pin versions and validate platform behavior with tests, not assumptions. Document ADR changes. Test failures as rigorously as success. Include fixture-first contract tests, platform capability checks, dependency/secret scans, lint/build CI and honest documentation of disabled paths. Preserve user changes and existing hooks. Do not initialise an unrelated repo, create new external resources, install software, run unknown hooks or expose private data without the operator's authorisation. Do not commit generated state or claims that simulated capabilities are real.
