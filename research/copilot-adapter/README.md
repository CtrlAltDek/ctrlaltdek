# Isolated provider-adapter synthetic harness

Apex in this module means the borrowed Linux development/test VM, not the
APEX product. The `apex-*` programs are CtrlAltDek's experimental,
host-specific test harness. They do not establish an APEX product integration
or make APEX a dependency of standalone CtrlAltDek.

This is an offline research module, not a live provider integration. It pins
the Copilot Go SDK at v2.0.16 and constructs `ModeEmpty`, token-provider,
HTTP request-handler and WebSocket-handler configuration using synthetic
values and an ephemeral loopback endpoint. It includes a one-turn executor
and session lifecycle compatible with the pinned SDK; tests use fake sessions.
It deliberately does not call `copilot.NewClient`, `Client.Start`, or spawn the
CLI in tests, and is not wired to the product or a live transport.

Run the bounded unit tests from this directory:

```sh
go test ./...
go test -race ./...
```

An optional root-run kernel lifecycle tracer lives in
`../../scripts/apex-runtime-trace.bt`. Its local synthetic contract test is
`sudo python3 ../../scripts/test-apex-runtime-trace.py` on a disposable Linux
host with bpftrace already available. It reports scoped exec, fork, successful
file-backed mapping and exit events without argv or environment values. It
does not identify the mapped file, inspect environment changes, authorize a
model transfer or enforce containment.

The current Apex manager configuration uses `InProcess: true`: the native
Copilot runtime loads inside `provider-adapter`. A separate Copilot CLI child
is therefore not expected for this mode. Assess the adapter and native library
boundary rather than treating the absence of a CLI child as a capture failure.

On a disposable Linux systemd host with a static C toolchain and interactive
sudo authorization, an additional synthetic probe can be run separately:

```sh
sudo -v
sh containment-probe.sh
```

It compiles a static probe into a temporary root directory and runs it as the
unprivileged invoking user in a transient system service. The service has a
private network namespace, a 32 MiB memory limit and an AF_UNIX-only socket
policy. It removes its temporary files and does not execute the Copilot CLI.
This experiment does not authorize or implement a production launcher.

On Linux x64, the following unprivileged probe tests whether a Landlock
file-execution allowlist alone prevents execution through anonymous memfds
and an allowed dynamic loader. It creates only child processes and a
temporary binary; it does not execute the Copilot runtime:

```sh
probe=$(mktemp "${TMPDIR:-/tmp}/cad-landlock.XXXXXXXX")
trap 'rm -f -- "$probe"' EXIT
cc -std=c11 -O2 -Wall -Wextra -Werror -o "$probe" landlock-exec-probe.c
"$probe" /usr/bin/true /usr/bin/false /lib64/ld-linux-x86-64.so.2
```

The specified binaries must be dynamic ELF executables using that loader;
other distributions may need different explicit paths. A nonzero exit means
the desired boundary was not established. On Apex x64 kernel `7.0.0-1017-azure`
with Landlock ABI 8, the allowlisted binary ran and direct execution of the
unlisted binary failed, but memfds created both before and after restriction
ran, and invoking the allowed loader on the unlisted binary ran it. The probe
therefore exited 1. This is not a test of the actual adapter, its rootfs, or
other combinations of kernel controls. Landlock alone cannot be adopted as the
missing execution boundary on this evidence. The separately inspected pinned
x64 CLI executable declares `/lib64/ld-linux-x86-64.so.2` as its ELF
interpreter; the loader selected for a curated rootfs and the CLI itself still
require independent testing.

The root `internal/adapterprotocol` package defines the provider-neutral,
versioned broker/adapter frame. It has strict bounded decoding, correlation,
profile/processor/credential-generation binding, explicit model Auto policy,
bounded JSON payloads, and closed error/outcome and usage/attribution fields.
No token, URL, tool definition, grant or filesystem path is present in that
frame. Unknown or cancelled outcomes carry no partial result and must not be
retried automatically. The codec is not an authorization mechanism: only a
broker-validated transfer over a separately authenticated channel may create
an authorized request. Such a channel is not implemented here.

The protocol now includes a single-use bounded framed exchange and, on Linux,
a private Unix socket-pair constructor. A local subprocess test verifies that
the child can receive its endpoint as an explicitly inherited file descriptor.
The executor is also tested over an in-memory channel with a fake SDK session.
These are transport tests only: an endpoint is a bearer capability, not proof
that a child executable is isolated, authorized, or free of other descriptors.
No application path launches or connects the real adapter.

`ExecuteTurn` sends the supplied approved projection to a session, applies
the request deadline, and returns a correlated bounded response. It refuses
Auto without explicit unknown-processor authorization and rejects tool
requests, invalid JSON and oversized responses. On ambiguous send failure or
cancellation it attempts an abort and returns `unknown`; abort failure is
reported separately without exposing provider errors. A caller must terminate
the isolated process tree, discard late output and validate the response
against the broker's application schema. The executor does not authenticate
the request or enforce broker policy, isolate the SDK, or manage credentials.
The caller must also establish that the session uses Auto; the executor cannot
inspect a pre-existing session's model configuration. No structured-output
schema is supplied, so acceptance of JSON by an actual model is unverified.

`RunAutoSession` applies the explicit Auto session configuration before the
turn and force-stops its SDK client afterward. SDK session creation can start
or restart the CLI, so the caller must establish the OS boundary before
calling it. Force-stop is not process-tree cleanup or proof of erased state.
For a single root usage event observed during the turn, the executor records
reported model, opaque provider ID and complete token counts when present.
The reported provider ID is not treated as an underlying processor identity.
Multiple usage events and partial counts are not aggregated or guessed, and
events that arrive after the turn may not be observed.

The [Linux launcher](launcher/README.md), [experimental OAuth lifecycle](../../internal/copilotauth/README.md),
and `internal/brokernet` fixed-operation HTTP primitive are separate, unwired
components. Unit tests for these and the protocol passed on Gaia ARM64 and
Apex x64. Those tests did not launch the CLI, establish an operator session,
prove a provider credential store, or authorize an actual model transfer.

The launcher and SDK harness can also exercise a separate credential callback
socket using only a fixed invalid synthetic token. The broker supplies the
expected request, generation and per-delivery authorization callback. Focused
tests on Gaia ARM64 and Apex x64 cover binding, replay, cancellation and
revocation of synthetic deliveries. A Gaia bubblewrap probe additionally
checked separate fd 3/fd 4 delivery and closure without cgroup placement.
This does not establish live credential custody, authoritative generation,
SDK-child descriptor isolation or authorization; no live handoff is wired.

The harness's `PolicyTransport` is intentionally synthetic: direct HTTP only
to a loopback IP literal and explicit port, exact operation paths/methods,
operation grants, no redirects, no proxy/environment fallback, and strict
request/response body limits. It rejects credential-bearing headers. The
SDK's inference callback does not mediate authentication, refresh, model
discovery or telemetry; this test transport is not proof of complete runtime
egress or data-transfer control. Enterprise proxy behavior is not implemented.

The CLI v1.0.129 Linux ARM64 release asset digest checked during research was
`cf54443fc1a324fa72eb1a5a94f22f622252b54bf43af7c9d8e892f155ea6701`; the
extracted executable digest was
`c32e59c1b1b881c8110b4fd6a80d3cb0069374a5f21741fb6e0fe75fa8016d71`.
The binary is not included here. Its upstream release is mutable, has no
independently verified signed provenance in this research, and has a separate
license. Do not execute or redistribute it based on the digest alone.

The separately downloaded Linux x64 v1.0.129 archive matched the release API
SHA-256 `b505a3226876543e5f24a20fe00916b80ece8d349a78e7ab6d37dcb368bddf87`;
its extracted ELF64/x86-64 executable had SHA-256
`d1eadd609a339dfd7131a677b375885dee1eeedf27fffe93c06a40d1db0a5bb3`.
The pinned tag commit is unsigned and the GitHub SLSA attestation lookup
returned HTTP 404. Neither absence of other attestations nor production artifact
acceptance is established, and the executable was not run. Separately,
`npm audit signatures` verified the registry signature on
`@github/copilot-linux-x64@1.0.129`; its executable had the same SHA-256.
The package was installed only in a disposable verification directory with
scripts disabled and a cross-architecture override. The registry signature is
not a source-to-binary provenance attestation.
The operator accepted a hash-bound exception solely for disconnected synthetic
testing on Apex; see [ADR 0003](../../docs/adr/0003-agent-transport.md#apex-laboratory-provenance-exception).

## Evidence matrix

| Property | Result | What remains unproven |
|---|---|---|
| SDK v2.0.16 pin | Go module and `go.sum` pinned; module checksum matches the recorded upstream tag evidence. | Independent source audit and compatibility with future SDK/CLI updates. |
| CLI v1.0.129 ARM64 artifact | Release asset digest, extracted binary digest and ELF64/AArch64 metadata matched. | Signed/immutable provenance and license acceptance; binary was not executed. |
| Empty mode and synthetic auth | Configuration explicitly selects `ModeEmpty`, empty non-nil tool allowlist, no inherited runtime environment, logged-in-user auth off, and a synthetic-only token callback. | No CLI session was created; SDK defaults do not enforce OS isolation. |
| Provider-neutral protocol | Focused Go tests cover strict fields, malformed/oversized frames, Auto unknown-processor deny/allow, correlation, cross-profile and credential-generation substitution, unknown outcomes, optional attribution/usage and safe errors. | Protocol is not wired to `app.App` or a production broker/adapter IPC channel. |
| Framed channel | Single-use, bounded request/response channel rejects malformed frames, correlates responses and treats interrupted or malformed responses as unknown. Linux tests exchange a synthetic request over a socket pair inherited by a child process. | The socket pair is a bearer capability and is not connected to a confined adapter. Process identity, descriptor hygiene, transfer authorization and actual runtime isolation remain unverified. |
| Synthetic credential callback | A separate bounded channel passes only a fixed invalid token after broker-supplied per-delivery checks; synthetic tests passed on Gaia ARM64 and Apex x64, and the Gaia bubblewrap probe observed both channel descriptors and their closure. | Authoritative generation, live custody and policy, revocation serialization, SDK descendant descriptor isolation and actual runtime behavior are not established. A completed write cannot be recalled. |
| SDK turn execution | The Auto session lifecycle and `ExecuteTurn` compile against the pinned SDK; fake-session tests cover session configuration, one-turn dispatch, cancellation, shutdown calls, result validation and advisory usage. | A real SDK session has not run. Client startup wiring, authenticated IPC, isolation, credentials, operation-level egress and actual model response validation remain unimplemented. Force-stop does not prove process-tree cleanup. |
| Controlled HTTP | Local tests cover operation/path/method policy, loopback-only destination, credential-header rejection, redirects, body limits and no proxy inheritance. | Does not exercise actual SDK or CLI HTTP, WebSocket, DNS, authentication or telemetry. |
| Host containment smoke probe | One `bubblewrap --unshare-net` probe observed no non-loopback routes and no effective capabilities. | No external syscall capture and no tests of actual runtime, host-file/socket access, process spawning or escape resistance. |
| Apex transient service probe | On x86_64 Apex, an independently inspected privileged transient service had a separate network namespace, hidden home, a 32 MiB memory limit and no effective capabilities. The static probe reported absent selected host paths and environment canary, no extra descriptors below 1024, and blocked IPv4/IPv6 socket creation. A separate limited user scope was OOM-killed after exceeding its 32 MiB limit. | The probe is synthetic and some checks are self-reported; it does not establish complete filesystem, descriptor, process or syscall isolation, actual runtime containment, broker egress, or Gaia ARM64 behavior. Unprivileged user services silently ignored private-network and home-protection settings on this host. |
| Landlock execution allowlist | **Failed as a standalone execution boundary** on Apex x64 kernel `7.0.0-1017-azure`, Landlock ABI 8: unlisted direct execution was denied, but memfd execution and invocation through the allowed dynamic loader succeeded. | Other combinations of kernel controls and the actual adapter have not been tested; denial of arbitrary execution remains a release gate. |
| Local race instrumentation | Normal and non-race harness tests run successfully. | Gaia currently rejects Go race binaries with `ThreadSanitizer: unsupported VMA range`; no local race result is claimed. Fresh hosted Linux race CI is the alternate evidence route. |
| Auto and usage attribution | Public SDK types expose some resolution and usage facts after dispatch; protocol treats them as advisory. | Actual Auto selection, provider identity, entitlement, billing, token refresh and live upstream behavior. |
| Gaia resources | Linux ARM64 host identified; cgroup v2 lacks the memory controller. | Runtime startup, idle/peak memory, CPU, latency and cancellation benchmarks are blocked. No runtime was launched and no estimate is reported. |

No OAuth app, real credential, source data, live inference, external vault,
deployment, listener, host security configuration or network policy was used
or changed. The live runner remains disabled. See
[ADR 0003](../../docs/adr/0003-agent-transport.md) and the associated
[threat model](../../docs/THREAT-MODEL.md) for all remaining acceptance gates.
