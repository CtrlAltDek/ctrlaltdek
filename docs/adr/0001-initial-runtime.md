# ADR 0001 — Initial runtime and delivery

Status: accepted for M0/M1; validation results, deviations and open items are recorded in [ADR 0002](0002-stack-validation.md) (stack) and [ADR 0004](0004-storage-encryption.md) (record encryption chosen over SQLCipher).

## Decision

Start with a lightweight Go broker/service, embedded browser assets (HTML, CSS, TypeScript/JavaScript, minimal dependencies), deterministic collectors, server-sent events and SQLite-backed encrypted runtime records. Evaluate SQLCipher or well-reviewed record encryption using native/platform-protected keys; verify journal/index/backup exposure and cross-platform packaging. Keep the client independent of broker language and provider transport.

Ship a local executable with a browser UI first; target Windows, macOS, Ubuntu and Debian. Evaluate native app and PWA delivery later. Deploying a browser-only client still requires a broker to carry out privileged operations, unless a separately reviewed connector can operate with appropriate delegated browser auth and policy enforcement.

## Why these choices

| Candidate | Strengths | Trade-offs |
|---|---|---|
| Go | Small self-contained service, concurrency/networking, simple distribution, mature host integration options | Keychain bindings, secure isolation and encrypted DB builds may require platform-specific dependencies; measure actual footprint |
| Rust | Memory safety, native binaries, strong WASM ecosystem, types | Engineering cost and complexity for MVP may be higher; packaging and platform bindings still need demonstration |
| TypeScript/Node | Rapid iteration and SDK availability, shared types | Runtime/dependency footprint, embedding/distribution and process control need measurement |
| browser/WASM-only | Portable sandbox for computation, small client, composable UI | Browser constraints on native secret stores, process launching, local Git and CORS/egress. WASM imports still need an authorised broker |
| native shell (e.g. Tauri) | OS integration and familiar installed UX | Packaging, webview compatibility, trust store, signing and endpoint policy burden |
| Electron | Mature cross-platform application model | More runtime and update footprint than initially desirable |

Use WASM for a specific bounded extension/portable compute use case if its benefits are proven. Do not pick a language solely because of an existing project. Keep WASM, native shells and service work orthogonal to the UI view contract.

## Validation

Before locking the stack, measure cold start, idle RSS/CPU, patch bytes and UI responsiveness with 50 simulated sources. Compare Go's Copilot SDK/CLI options against supported documented interfaces, including cancellation and no unrestricted tools. Demonstrate OS keychain and encrypted storage on all target platforms; assess CGO and signing implications. Record reproducible commands/results, including a low-power target when practical. If a critical security or portability property cannot be demonstrated, record a revised ADR and switch implementation accordingly.

References to verify against current upstream documentation when implementing:
- GitHub Copilot SDK setup: https://docs.github.com/en/copilot/how-tos/copilot-sdk/setup
- Local CLI setup: https://docs.github.com/en/copilot/how-tos/copilot-sdk/setup/local-cli
- BYOK: https://docs.github.com/en/copilot/how-tos/copilot-sdk/auth/byok
