# ADR 0005 — Live read connectors and the egress guard

Status: accepted for opt-in local use, December 2026. Live GitHub reads and all provider writes remain disabled.

[ADR 0008](0008-profile-boundary.md) proposes to supersede the registration instructions below: HTTP and Git sources require `--mode live`. The historical run predates profiles; its connection settings do not transfer.

## Context

M1 requires collectors for local Git metadata and registered HTTP JSON/RSS/status feeds, plus a generic HTTP/API connector driven only by operator-approved endpoints and field mappings. Arbitrary URLs must never come from views or prompts.

## Decision

- **Operator control-plane registration (December 2026):** A paired operator
  may additionally approve a public credential-free HTTP source through the
  authenticated, CSRF-protected admin control plane. Browser registrations
  forbid URL query strings, use the same schema and guarded client, and commit
  the endpoint and its audit evidence together before collection. They persist
  in the profile's policy store; a connection's current disabled state remains
  authoritative. Fixture profiles cannot register live sources. Editing and
  removing these registrations are not yet supported.
- **Opt-in only.** Without configured or previously approved sources the broker makes no outbound requests, and the egress manifest reports `none`. Live sources may also be registered by the operator at startup:
  - `--http-sources <file>`
  - `--git-repo <path>` (repeatable)

  They are labelled **LIVE** in the banner, column headers and source list; fixture data stays labelled **SIMULATED**.
- **`internal/netguard`** is the only outbound HTTP client:
  - **Host allowlist:** exact host[:port], one host per endpoint.
  - **Scheme:** HTTPS only; no credentials in URLs.
  - **Dial-time address check.** It runs in `net.Dialer.Control` on the actual socket address, so DNS rebinding cannot pivot. It blocks:
    - loopback, private, link-local (including cloud metadata), CGNAT, multicast, reserved, documentation and benchmark ranges, IPv6 ULA/link-local
    - IPv4-mapped, NAT64 and 6to4 encodings of those addresses
  - **Redirects:** same-origin only, at most 3.
  - **Limits:** response headers 64 KiB; body 1 MiB by default, 4 MiB maximum, enforced even for chunked responses; 15 s overall timeout.
  - **No proxy support:** it refuses to run when proxy environment variables are set, rather than silently bypassing or trusting a proxy it cannot check.
- **`internal/connector/httpsrc`:** the endpoint config is a strict, versioned JSON schema.
  - There are no method, header or body fields: requests are fixed GETs without credentials.
  - Field mappings are dotted paths validated against a safe character set.
  - Status values map into the closed item status set.
  - RSS/Atom parsing uses `encoding/xml` in strict mode with no custom entities, so entity-expansion payloads are rejected.
  - Each endpoint gets its own read-only connection (`http-<id>`) that the operator can disable in the trusted panel; the egress manifest lists its host.
- **`internal/connector/gitlocal`:** runs a fixed `git log` against an operator-selected path, with repository-controlled execution disabled:
  - hooks, fsmonitor, pager, signature verification (`log.showSignature`, `gpg.program`), external diff/textconv, SSH and credential helpers, and network protocols
  - system and global config ignored
  - minimal environment, 10 s timeout, 1 MiB output cap

  A test proves the vector is real: a fabricated signed commit plus a hostile `gpg.program` executes under a plain `git log`, but not under the collector.
- **Items from live sources** pass through the same normalisation as fixture items: control and bidi characters stripped, length-bounded, closed kinds and statuses, links restricted to registered HTTPS origins. The UI renders them as text only.

## Live verification

On 2026-12-18 (Debian 12, aarch64, no proxy), `serve --http-sources examples/http-sources.example.json --git-repo <this repository>` collected:

- 12 GitHub status components, with statuses mapped to `up`
- 10 Go blog Atom entries
- 4 local commits

All three sources reported freshness `live` with `simulated=false`. The snapshot showed read-only connections `http-github-status` (egress `www.githubstatus.com`), `http-go-blog` (`go.dev`) and `git-local` (no egress). The guard rails themselves are covered by the unit tests listed in the threat model, not by this run.

## Not enabled

- **Live GitHub PR/check reads** need an operator-approved test repository and a token held in the OS vault.
- **Provider writes** (PR review, Discord post) need approved test resources, scoped credentials and security acceptance per the threat model's release gates.

The broker, consent and hook paths are already exercised end to end against the fixture provider.

## Consequences

Enterprise proxies are unsupported until a proxy-aware design can preserve destination checks (for example a CONNECT proxy with pinned allowlist). `ctrlaltdek doctor` reports proxy environments as a blocker for HTTP sources.
