# ADR 0002 — Stack validation for M0/M1

Status: accepted for M0/M1, December 2026. Revisit at M2 packaging and when CI results on macOS and Windows are available.

## Context

ADR 0001 proposed a Go broker, embedded browser assets, server-sent events and encrypted SQLite, subject to measurement. This ADR records what was actually built and verified, and what remains unverified.

## Decision

Keep ADR 0001's direction:

| Concern | Choice | Evidence |
|---|---|---|
| Broker | Go 1.27.5 single static binary (`CGO_ENABLED=0`, 12.7 MB) | Cross-builds for linux, darwin and windows on amd64 and arm64 (12.3–13.5 MB); tests pass on Debian 12 aarch64 (Raspberry Pi 4); starts in 60 ms with ~19 MiB RSS |
| Storage | `modernc.org/sqlite` (pure Go, no CGO) with application-level AES-256-GCM record encryption (ADR 0004) | No SQLCipher/CGO toolchain needed; WAL and journal contents verified free of plaintext sentinels |
| Key custody | OS credential store via `github.com/zalando/go-keyring` (macOS Keychain via `/usr/bin/security`, Windows Credential Manager, Linux Secret Service over D-Bus) | Verified on aarch64 against a real GNOME Keyring Secret Service in Debian 12 and Ubuntu 24.04 containers (`scripts/container.sh keyring`): OS-vault tests, encrypted disk round trip, no plaintext sentinel or non-empty WAL after shutdown, fail-closed without the root key. Native macOS/Windows vault checks remain outstanding. |
| Client | Static HTML/CSS/ES modules embedded with `go:embed`; no framework, no build step, no third-party runtime requests | Strict CSP (`script-src 'self'`, no inline script/style) enforced by tests and by Playwright CSP-violation checks |
| Live updates | Server-sent events with monotonic IDs, resume (`Last-Event-ID`/`?cursor=`) and explicit `resync` on overflow | Go tests and Playwright SSE tests |
| Fonts | Official OFL builds of Space Grotesk 2.0.0 (variable) and IBM Plex Mono 2.5.0 (Regular, Medium) self-hosted | SHA-256 pinned in `web/embed_test.go` |
| Containers | Multi-stage Dockerfile pinned by digest; app image runs as uid 10001, read-only root, no capabilities | `scripts/container.sh` |

WASM, native shells and PWA packaging remain deferred (M2). Nothing in M1 needs WASM; the broker owns network and secrets.

## Findings and constraints

- **Race detector unavailable on the development Pi.** `go test -race` fails on this kernel with `ThreadSanitizer: unsupported VMA range` (39-bit address space vs. the 48 bits TSan expects). Concurrency tests run without `-race` locally; CI must run `-race` on x86_64 (ubuntu-latest) and macOS.
- **go-keyring behaviour (source review, v0.2.9).** macOS passes secrets on stdin to `security -i`, so they do not appear in argv. Linux uses a Secret Service "plain" session over the user's session bus; unlocking can prompt and block, so calls are wrapped with a 5 s timeout. Unsupported platforms return `ErrUnsupportedPlatform`, so the store fails closed. A headless Linux host with no Secret Service (like the development Pi) cannot use `--store disk`; `ctrlaltdek doctor` reports this.
- **Pure-Go SQLite** avoids CGO across all targets at some performance cost. On a loaded Raspberry Pi 4, the memory store (in-memory SQLite with the same record encryption) answers snapshots in p95 5.8 ms and patches in p95 4.6 ms ([BENCHMARKS](../BENCHMARKS.md)). Disk-store performance is not yet measured.
- **HSTS-preloaded names.** Chromium forces HTTPS for single-label hosts that are HSTS-preloaded TLDs (for example `app`), so test aliases and documentation must avoid them.
- **COOP on plain HTTP.** Browsers ignore `Cross-Origin-Opener-Policy` on untrustworthy origins (plain HTTP to a LAN name) and log an error; the server sends it only over TLS or loopback. Framing protection does not depend on it (`frame-ancestors 'none'`, `X-Frame-Options: DENY`).

## Verification still required

- macOS and Windows: verify the disk store with a real native vault, deployment permissions and browser behaviour. Hosted Go tests use a fixture vault for disk tests; only the Linux containers opt into `CAD_TEST_OS_VAULT=1` and browser e2e runs on Linux.
- Signed packaging and reproducible-build comparison across hosts (M2).
