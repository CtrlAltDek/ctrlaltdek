# Contributing

Early development: discuss substantial capability or security-boundary changes before implementation. Submit focused PRs with tests and update applicable architecture decisions, threat model and roadmap. Use fixture data and isolated test resources. Never commit runtime state, credential material, consent histories or private inputs.

Unless explicitly stated otherwise, contributions are under Apache-2.0 in accordance with its contribution terms. Preserve third-party notices and document compatibility before adding dependencies. Respect the project's brand identity when representing forks or independent distributions. See [SECURITY.md](SECURITY.md) for confidential reports.

Run the project's documented test, lint and build commands before requesting review (`make check`, plus `make e2e` for UI changes; see [docs/RUNNING.md](docs/RUNNING.md)). Once established, CI must run the same checks on supported platforms. No assumption of a working feature until evidence exists.
