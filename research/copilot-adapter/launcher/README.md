# Linux adapter launcher

## Deployed-policy release tests

On the approved Linux x64 systemd deployment, compile this package's test
binary with Go 1.27.5 or newer and run from this directory (or stage the binary
and `sandbox-gate-probe.c.txt` together):

```sh
sudo -v
CAD_APEX_SANDBOX_GATES=1 \
CAD_APEX_SANDBOX_CONFIG=/opt/ctrlaltdek-apex-trial-20261221/manager.json \
./launcher.test -test.run '^TestApexRuntimeSandboxGates$' -test.v
```

The opt-in fixture overlays only the adapter entrypoint; it uses the deployed
root/bootstrap/execution guard and production `startArgsFor` sandbox policy.
It checks syscall denials, reachable host-only canaries, cancellation, runtime
timeout, crash-with-child, concurrency and cgroup cleanup. Resource stress uses
64 MiB/32-task diagnostic ceilings, not the live service's memory allocation;
CPU limits are read from the actual cgroup. The OOM case briefly retains its
failed test unit for result inspection, then explicitly collects it. No
credentials, model request or production-store access is involved. This is
OS-policy/guard qualification, not proof of every native-runtime behavior.

The deployed adapter guard SHA-256
`516c966878f4428f764e43c2cd930f4f8deb4da021f0e943c66bab511ec17825`
was reproduced from `apex-exec-guard.c.txt` with Ubuntu GCC
`13.3.0-6ubuntu2~24.04.2`:

```sh
cc -static -x c -std=c11 -O2 -Wall -Wextra -Werror \
  -DCAD_PRIVATE_LOOPBACK_PROXY \
  '-DCAD_RUNTIME_PATH="/opt/ctrlaltdek/provider-adapter"' \
  apex-exec-guard.c.txt -o adapter-exec-guard
```

Keep the source basename: the unstripped ELF includes it. This builds a
diagnostic comparison artifact only; it does not replace the deployed guard.

This package is a fail-closed Linux process launcher. It does not execute
Copilot CLI, start an SDK session, provide credentials, or enable a live
provider route. The default network policy is **no network namespace sharing
and no external egress**.

## Paths and process contract

All host paths are explicit; there are no `PATH` lookups or host-home defaults.

| Purpose | Host path / sandbox path | Contract |
|---|---|---|
| Bubblewrap | Explicit `BubblewrapPath`, commonly `/usr/bin/bwrap` | Every path component must be root-owned and not group/world writable. The executable is opened without following a final symlink, then executed through the launcher's pinned `/proc/<parent-pid>/fd/N` descriptor. It must have no setuid/setgid bits or file capabilities. |
| Runtime image | Explicit `RuntimeRoot`, for example `/opt/ctrlaltdek/copilot-rootfs` | Every ancestor must be root-owned and not group/world writable. The directory fd is pinned and mounted read-only as `/`; the image has a complete per-file SHA-256 manifest and a list of permitted executable files. Symlinks, hardlinks, special files, writable files/directories and unlisted executables are rejected. |
| Runtime binary | `RuntimeBinary`, relative to `RuntimeRoot`, for example `usr/bin/ctrlaltdek-copilot-adapter` | Must be a manifest-pinned executable. The adapter is invoked directly, never through a shell. Other executable files, such as a staged CLI child and required loader, must be explicitly listed. Arguments are startup flags only; do not put credentials, prompts, or request data in argv. |
| Writable state | `/run/ctrlaltdek` inside the sandbox | Private tmpfs under a fresh tmpfs `/run`, with `config`, `data`, and `cache` directories. No host state path is mounted or created; state is volatile and disappears with the sandbox. The cgroup memory ceiling also bounds tmpfs-backed state. |
| Resource boundary | Explicit delegated cgroup v2 `CgroupParent` | Every ancestor must be root-owned and protected; the final directory must be root-owned or delegated to the service account. Each run creates a `ctrlaltdek-…` child. CPU, memory, swap, and process ceilings are written there. The launcher never enables controllers or changes the parent. |

`Start` requires the service process's effective, permitted, inheritable and
ambient capability masks to be zero. It creates the bounded cgroup before
spawning bubblewrap. Go's `SysProcAttr.UseCgroupFD` places bubblewrap in the
prepared cgroup using
`CLONE_INTO_CGROUP`, before its first instruction. If that kernel operation is
unavailable, `exec.Start` fails; there is no move-after-start fallback.
Bubblewrap then establishes user, PID, IPC, UTS, and **network** namespaces,
drops capabilities, mounts the curated root read-only, installs a seccomp
filter that denies non-Unix sockets and `io_uring`, overlays private
volatile state under a fresh `/run`, private `/tmp` and `/sys`, `/dev` and
`/proc`, and clears the runtime environment before executing the runtime. The
trusted bubblewrap binary itself necessarily runs briefly before those
namespaces are established; the adapter binary does not.

The runtime receives no ambient environment or `PATH`, inherited stdin, or arbitrary descriptors. Its
executable and rootfs directory are pinned by open
file descriptors across `exec`; bubblewrap receives the rootfs using
`--ro-bind-fd` and consumes the filter descriptor via `--seccomp`.
stdout/stderr are always discarded. An optional connected Unix stream control
socket is passed as fd 3, with `CTRLALTDEK_IPC_FD=3`. A distinct optional
credential capability socket is passed as fd 4 only when fd 3 is present. The
parent retains the respective peers. Treat both sockets as bearer capabilities;
the launcher does not authenticate or authorize their protocols. With no
socket, no additional descriptor is preserved. Ordinary
adapter traffic must use the broker-mediated IPC protocol; this launcher
provides no direct network route.

Cancellation and `Process.Kill` write `1` to `cgroup.kill`, then cleanup checks
`cgroup.events` until `populated 0`, then removes the cgroup. Volatile state
dies with the sandbox namespace; it is never deleted from a host path. The
cgroup is prepared only if `cpu`, `memory`, and `pids` are already
available and enabled and `cgroup.kill`, `memory.swap.max`, and
`memory.oom.group` are present. Missing controls, failed writes, unsupported
namespaces, or cleanup that cannot be verified are errors. There is no
systemd-run path or inference from systemd unit properties.

## Rootfs manifest

`Config.RootManifest` must enumerate every visible regular file in the staged
root, with its lowercase SHA-256 digest and whether its execute bit is
permitted. All executable files must be listed; common shell basenames
(`sh`, `bash`, `dash`, `ash`, `busybox`, `zsh`, `fish`, `ksh`, `mksh`, `csh`,
`tcsh`) are rejected. All visible directories and files must be root-owned;
the walker rejects symlinks, hardlinks, special files, file capabilities and
group/world-writable modes. `/run`, `/tmp`, `/dev`, `/proc`, and `/sys` are
real directory mountpoints whose contents are masked and excluded from the
manifest. Manifest entries are caller-supplied trusted configuration, not a
signature or independent provenance check.

The manifest constrains the files available for normal `execve`, but is not a
kernel execution policy. A renamed or embedded shell, execution from a
`memfd`, or malicious behavior in an explicitly allowed executable is not
blocked by this launcher. The broker must pin and review the manifest; do not
include shell/tool binaries for convenience.

## Limits and proof status

Required cgroup limits are finite: memory is 1 byte–1 TiB, CPU quota is
bounded to 1024 CPUs with a 1 ms–1 s period, and PIDs are 1–65,536. These are
maximum
accepted configuration ranges, not recommended product defaults. Callers must
select tighter profile-specific limits. Swap is set to zero. The service
process's inherited `RLIMIT_CORE` soft and hard values must both be zero, and
its `RLIMIT_NOFILE` hard value must be finite and at most 4096; the launcher
checks but does not change either limit.

Unit tests inspect generated namespace/mount/descriptor arguments, empty
environment wiring, pre-exec cgroup placement, path/manifest rejection, and
finite limits. An independent opt-in synthetic bubblewrap probe on Gaia ran
the generated command with its cgroup attachment removed, verified the
private IPC socket, checked selected setup descriptors were closed and
observed denial of IPv4, IPv6 and other socket families. Separate kernel
tests for the filter passed on Gaia ARM64 and Apex x64. These probes did not
alter cgroups or launch the provider runtime and are not comprehensive proof
of isolation.

### Remaining gaps

- The target host must supply a trusted curated rootfs, audited bubblewrap
  binary, working unprivileged user/PID/network namespaces, and a pre-delegated
  cgroup v2 subtree with CPU, memory, and PID controllers, zero process
  capabilities, zero core-dump and bounded descriptor process limits. This
  code does not configure or repair any of those host prerequisites.
- `CLONE_INTO_CGROUP`, cgroup controller behavior, `cgroup.kill`, bubblewrap
  compatibility on Apex, actual filesystem
  visibility, network denial, and process-tree teardown still require
  independent tests on each supported kernel/architecture. Settings or a
  successful synthetic probe are not proof.
- The manifest pins bytes only to caller-provided hashes. It does not establish
  artifact provenance, license, loader/dependency correctness, or protection
  against a privileged administrator replacing root-owned files during or
  after verification.
- No seccomp/Landlock rule prevents an allowed process from using
  `execveat`/`memfd` or from launching an explicitly listed executable. Shell
  detection is a basename denylist, not proof that no shell semantics exist.
- The network filter is defense in depth: inherited sockets or descriptors
  received over IPC could bypass socket-creation restrictions. The broker must
  not pass unintended descriptors, and must independently test the complete
  process tree and broker transport. The filter does not authorize or inspect
  data sent over the permitted Unix IPC channel.
- Network is denied entirely, not routed through broker egress. This package
  does not implement credential delivery, SDK callbacks, operation-level
  mediation, DNS/TLS policy, or live inference. The separate credential
  channel is used only for synthetic tokens; it is not live custody. A
  connected IPC socket is not evidence of those controls.
- The SDK adapter and any Copilot CLI it starts must both be staged in the
  curated rootfs, included in the hash manifest and use explicit in-root paths.
  The launcher provides no `PATH`, does not download the CLI, and does not
  execute it during tests.
- If process cleanup cannot be verified, `Wait` returns an error and the cgroup
  is left in place rather than pretending cleanup succeeded. Volatile state
  remains available only to any still-running sandbox process; no host state
  directory is created. An operator must investigate the process/cgroup before
  removing any residual cgroup.

Run the unit tests from `research/copilot-adapter`:

```sh
go test ./launcher
CGO_ENABLED=0 CAD_TEST_BWRAP=1 go test -count=1 ./launcher -run TestLauncherCommandFilter
```

## Apex alternative: privileged transient service (candidate only)

### Read-only preflight (launch disabled)

No managed Apex launch or supervisor capability handoff is wired here.
`PreflightApexRoot` reuses the trusted-path and manifest/rootfs validation,
requires both supervisor and adapter executable entries, and checks requested
limits. The manifest must itself come from a trusted source. This preflight
does not pin files against later replacement or authenticate the runtime.
It does not enforce the laboratory's pinned CLI/package versions; that
test-only approval is not a managed-launch authorization.

`InspectApexProcess` is a read-only, pidfd-guarded diagnostic for the supplied
UID, process capability/privilege state, distinct network namespace and
loopback-only interface evidence. It does not inspect routes or establish
network confinement; even a successful diagnostic does not rule out egress
or subsequent network changes.
`InspectApexCgroup` reads limits from an open cgroup-v2 directory, but does not
bind that directory to the process or ensure limits remain unchanged. Neither
diagnostic authorizes a handoff, even when it succeeds.

`InspectApexSupervisor` adds a held pidfd, pinned proc/root/executable and
expected cgroup descriptors. It preflights the trusted root manifest, checks
the supervisor file hash and matches its executable and root device/inode
against proc, then resolves the process's unified cgroup beneath the local
cgroup-v2 mount and checks its directory identity, membership and limit files.
It requires the caller and supervisor to share a cgroup namespace and fails
closed if proc access, pidfds, `openat2`, or cgroup visibility are unavailable.
`Check` repeats these snapshots while the pidfd is held; `Close` releases the
inspection handles, not the process.

These checks do not authenticate the supervisor's control socket or systemd
unit, freeze the process, prevent exec or cgroup migration, verify every
thread or descendant, prove the root/mount tree stayed unchanged, or eliminate
rootfs/path and inspection-to-handoff races. The expected cgroup descriptor
and manifest must be obtained from trusted configuration, not the service.
They remain diagnostics and must not trigger capability handoff.

Before any implementation can enable this path, it must securely create and
own the systemd unit without sudo or ambient manager authority; authenticate
the waiting supervisor and its control channel and bind the pidfd, unit and
cgroup identities; verify a dedicated UID, group credentials and actual user, network and mount
namespaces, all routing tables and interfaces; verify the complete curated
mount tree and root identity, executable chain, descriptor set, seccomp
policy and bounded volatile storage; bind effective cgroup limits to the
entire process tree, prevent cgroup migration or limit changes, and make all
checks resistant to concurrent changes until
handoff. It must also reliably stop and reap the entire unit/cgroup on every
failure, cancellation or exit and verify teardown. Rootfs mutation races and
the absence of a verified manager authorization/cleanup channel remain open.
Synthetic parser tests do not establish any of these live guarantees.

If Apex rejects the unprivileged user-namespace `uid_map`, do not weaken the
host setting, try a `userns-try` fallback, or use a setuid bubblewrap binary.
The current launcher must fail closed there. a candidate is a one-shot
**system** transient service created by the privileged system manager, not a
user unit, for example via `systemd-run --system --service-type=exec --wait
--pipe --collect`
with an explicit staged `RootDirectory` and properties equivalent to
`DynamicUser=yes`, `PrivateNetwork=yes`, `PrivateTmp=yes`, `PrivateDevices=yes`,
`ProtectSystem=strict`, `ProtectHome=yes`, `NoNewPrivileges=yes`,
empty `CapabilityBoundingSet`/`AmbientCapabilities`, finite `MemoryMax`,
`MemorySwapMax=0`, `CPUQuota`, `TasksMax`, `RuntimeMaxSec`,
`KillMode=control-group`, and `SendSIGKILL=yes`. This creates only transient
manager state; it does not require persistent unit files or host sysctl/
namespace changes. It requires separately authorized system-manager access
and is not implemented here. `--pipe` changes the IPC contract to stdio; this
fd-3 launcher cannot be used unchanged.

Before accepting that route, independently inspect the launched PID's actual
network/mount/user namespaces, effective cgroup files, capabilities, rootfs
mounts, descriptors, filesystem writes, socket attempts, exec tree, and full
cgroup teardown under synthetic probes. A successful unit start or the
properties shown by `systemd-run` are not isolation evidence. If actual
network denial, read-only filesystem, limits, or process cleanup cannot be
observed, do not launch the adapter.

An opt-in `TestSystemdTransientProbe` prepares a private synthetic root and
starts a uniquely named, time-limited transient unit through already
authenticated `sudo -n`. It exchanges synthetic bytes over a socket and checks
selected PID, capability, namespace and cgroup properties independently.
The test never invokes Copilot or consumes credentials. It refuses to start
without the CPU, memory and PID controllers; it does not enable them.

On an explicitly authorized test host, after authenticating sudo in the same
terminal, run:

```sh
CGO_ENABLED=0 CAD_TEST_SYSTEMD=1 go test -count=1 -v ./launcher -run '^TestSystemdTransientProbe$'
```

The test attempts to stop its own unit if it fails; `RuntimeMaxSec=40s` is an
additional limit, not a substitute for checking cleanup. A cleanup failure is
reported for operator investigation. The probe has not yet run on Apex because
its sudo authentication expired; Gaia rejects it before starting a unit
because the memory controller is unavailable.

### Apex pinned-runtime laboratory

The operator's hash-bound exception in ADR 0003 permits only disconnected
synthetic use of the pinned x64 CLI. The opt-in `TestApexOfflineSyntheticSession` runs
an SDK driver under a transient systemd service, with a root-owned,
manifest-verified rootfs and a separate, bounded syscall trace. It waits for
an independent check of the process's root, network and mount namespaces,
capabilities, UID, seccomp state, read-only root and cgroup limits before
starting the CLI. The service uses a private network namespace, Unix-only
socket policy, a 512 MiB noexec tmpfs under `/run`, inaccessible `/sys`, `/tmp`
and `/var/tmp`, and finite CPU, memory, process and time limits. The inaccessible
paths use read-only binds to systemd's mode-000 directory, because automatic
API and private-tmp mounts can override `InaccessiblePaths=`. It checks
those path restrictions and the root by device and inode
because a private mount namespace can give it a different pathname.
The driver requests the fixed synthetic credential over a bounded channel from
the test-side broker and uses a synthetic prompt, with no inherited CLI
environment or logged-in-user fallback. The systemd laboratory carries the
credential frames over its existing stdio pipes, not the production launcher's
separate fd 4 capability socket. The test broker checks the request binding and
authorizes one initial delivery. This is a laboratory transport, not proof of
production channel identity, live custody or authorization. The probe denies
HTTP and WebSocket transfers and tests IPv4 and IPv6 socket restrictions
before starting the actual runtime.

The single-threaded `apex-exec-guard.c.txt` opens the pinned in-root CLI,
duplicates it onto fd 1024 with close-on-exec, lowers the hard and soft
descriptor limit below that fd, then installs seccomp before the sole
`execveat`. Subsequent processes cannot reacquire that descriptor or use
`execve`; socket families other than Unix, io_uring, ptrace and `pidfd_getfd`
are denied. This relies on the enclosing service denying namespace creation
and providing an unprivileged user without capabilities. It is not a general
runtime launcher or protection against arbitrary code running inside the
allowed executable.

The synthetic guard test runs independently on Apex x64:

```sh
CAD_APEX_GUARD_TEST=1 go test -count=1 -run '^TestApexGuardSynthetic$' ./launcher
```

The experimental `CAD_PRIVATE_LOOPBACK_PROXY` build permits IPv4 socket
creation for a namespace-local proxy; IPv6 and non-Unix/non-IPv4 families
remain denied. Seccomp does **not** limit IPv4 to loopback. This variant must
never run with credentials or approved data unless a separate private network
namespace and its lack of external routes are verified. The offline default
still denies IPv4. Both variants passed their unprivileged synthetic exec and
socket-family probes on Apex x64; this did not exercise the Copilot runtime,
the managed relay, a private namespace, or external traffic.

The runtime test requires explicit `CAD_APEX_LAB=1`, a root-owned rootfs and
manifest, the separately supplied manifest digest, and a new private trace
path. It remains skipped in ordinary tests and needs separately authorized
system-manager access. A successful CLI start is not evidence of live
subscription authentication, full tool prevention, production containment,
or authorization of network transfers. Failed startup and partial traces are
not successes.

On Apex, the preflight passed and the approved executable was observed starting
via guarded `execveat` in the disconnected service. Trace
`/tmp/cad-apex-lab.CqePKYSq/runtime-v13.trace` (SHA-256
`2ca41fe098d0a34d8cd764b6905a22490db4f8476b5c98f80113b172be07afd3`)
records the runtime extracting its bundled package into `/run`, then failing
to map `cli-native.node` with `PROT_EXEC` (`EPERM`) on the noexec tmpfs. The
SDK connection did not start and the opt-in test failed. Earlier, the CLI's
io_uring attempt was killed by systemd's default seccomp action; the current
configuration denies it with `EPERM` instead. A 64 MiB tmpfs also ran out of
space during extraction; the current size is independently verified. No live
inference occurred. This observation does not establish production containment.

For the offline session test, the driver selects a root-owned, read-only
package cache. Its six required files are extracted from the pinned executable's
embedded gzip tar stream at byte offset 109145740, checked against hashes in
`validateApexPackage`, and included in the root manifest alongside an empty
`.extraction-complete` marker. The harness rejects missing, additional,
modified or executable-mode cache files. The cache is readable from the
verified read-only root; writable `/run` remains `noexec`.

On Apex, the first read-only-cache attempt mapped the addon but could not load
`runtime.node` because the root lacked `libutil.so.1`. After adding the
root-owned host library to a new manifest-verified root, the SDK connection
started and stopped successfully. Trace
`/tmp/cad-apex-lab.CqePKYSq/runtime-rocache2.trace` (SHA-256
`90c35198b0fffb2689d6559ee2f92864e12393292637aaf081da78fdfa56db69`)
records guarded CLI execution and executable mappings of both native modules
from the read-only cache. No socket or connection calls appeared in the trace,
and no laboratory service remained afterward. The test did not create an SDK
session or make an inference request and is not production-containment proof.

The managed in-process AMD64 runtime also requires a manifest-pinned,
root-owned, non-executable host CA bundle at
`etc/ssl/certs/ca-certificates.crt` and OpenSSL 3 libraries at
`lib/x86_64-linux-gnu/libssl.so.3` and `lib/x86_64-linux-gnu/libcrypto.so.3`.
Provision these from the operator's OS-managed trust store and libraries;
updates require a new verified root and manifest. An isolated synthetic TLS
test reached a fake token-validation endpoint only with both the test CA and
the libraries present. This does not establish live inference, full
containment, or that a given host trust configuration meets enterprise policy.

The subsequent disconnected synthetic-session test passed its negative checks:
the runtime requested and received the fixed synthetic credential, and its own
IPv4 DNS socket attempts were denied. Session creation failed with a
token/network error before the SDK inference transport callback was invoked;
no session or model response was produced. The trace is
`/tmp/cad-apex-lab.CqePKYSq/runtime-synthetic-session8.trace` (SHA-256
`82b3a4e1d57b5f4aa65bea1e05a00ff121053883a558c2437750dca7c9a16f49`).
The test correlates the denied sockets to the guarded runtime's process tree
and checks IPv4 and IPv6 denial in the driver. This does not establish that
authentication, discovery, or inference traffic is broker-mediated.

The actual SDK requested the synthetic credential for `https://github.com`;
the adapter maps exactly that value and `github.com` to the canonical broker
host `github.com`. Other hosts and URL forms remain denied.

With the runtime-scope proxy resolver configured to deny every request, the
actual runtime started, received the fixed synthetic credential and invoked
the resolver once during session creation. Session creation failed; the
inference callbacks were not reached. The disconnected test passed, and trace
`/tmp/cad-apex-proxy.0oJZ1k/runtime.trace` has SHA-256
`87bf18ce5a0e531556758dc8993509402c56c1d253a3eac28c8b824be4423028`.
The synthetic token was not found in the trace and the transient service was
gone afterward. This shows a proxy-resolution callback, not request-level
authentication mediation or a successful session.

The subsequent broker-handoff test used the actual runtime and delivered the
fixed synthetic credential from the separately running test-side broker after
checking the request binding and authorizing the initial callback. The
runtime then invoked the denying proxy resolver; session creation failed and
neither inference callback was reached. Trace
`/tmp/cad-apex-broker.AVmKw7/runtime.trace` has SHA-256
`bde8818ca321b6725e9eea4c59c7179f1c45d5420482c7feea94a205d8f620ae`.
The synthetic token was absent from the trace, and no laboratory service
remained. This tests credential delivery, not brokerage of the runtime's
authentication exchange, real credentials or inference.

## Gaia memory-controller investigation

The running ARM64 kernel `6.12.115+rpt-rpi-v8` reports `CONFIG_MEMCG=y`,
but its effective command line includes `cgroup_disable=memory` and the
memory controller is absent from cgroup v2. The configured next boot uses a
different kernel version (`6.12.119`), so a reboot would also change the
running kernel. No boot files, host settings or running workloads were changed.

The candidate minimum boot-file change is to append `cgroup_enable=memory`
to the existing **single line** in `/boot/firmware/cmdline.txt`, preserving
all other arguments, then reboot. Raspberry Pi kernel behavior and the
ordering of this argument relative to the device-tree disable must first be
verified for the installed next-boot kernel; the candidate is not yet a
proven fix. A reboot interrupts all workloads, including the healthy
CtrlAltDek deployment, and enabling the controller may change cgroup memory
accounting or limits for other services. An operator must assess those effects
and explicitly approve any change and reboot.

If approved and applied, verify the running kernel, effective command line,
`cgroup.controllers`, actual delegated memory limits and existing workload
health after reboot. To roll back the boot argument, remove only the added
`cgroup_enable=memory` token and reboot again. That rollback does **not** undo
the separately configured kernel update; restoring the prior kernel requires
a separate, operator-reviewed procedure. Keep the adapter disabled if memory
enforcement cannot be independently demonstrated.
