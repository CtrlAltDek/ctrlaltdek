# Apex transient-service experiment

This is not a production launcher. `RunApexLifecycle` operates on a
**trusted, already reserved** unit supplied by a manager implementation. It
starts that unit, checks the supervisor with the existing pidfd/root/cgroup
diagnostics, checks Unix-stream `SO_PEERCRED` against that supervisor, and
then closes the channel and attempts tree kill, unit stop, empty-tree
verification and manager wait. Errors from every cleanup step are reported.
The cleanup context is independent of request cancellation. A nil return
means only that these steps completed; it does not authorize or perform a
capability handoff. No SCM_RIGHTS capabilities are sent by this lifecycle.

`NewApexSystemdUnit` provides an experimental system-manager backend using
explicit root-owned `systemd-run` and `systemctl` binaries, without sudo. It
chooses a random unit name, checks it is absent, and requests a transient
credential-free service with a 1–59 second `RuntimeMaxSec`, no restart,
private network, Unix-only socket creation and bounded cgroup limits. The
systemd manager must enforce unique transient-unit names. A successful start
also requires matching manager-reported unit, invocation, cgroup, runtime and
supervisor peer identities. These are not evidence of full confinement.
The socket directory must already exist, be owned by the launcher user, have
root-owned protected ancestors, and be searchable by the dynamic service
user. The socket itself permits local connections; peer checks reject the
wrong process but do not prevent connection attempts or denial of service.

An interrupted or otherwise unconfirmed submitted start is
`ErrApexStartUnknown`. Cleanup attempts a cgroup kill only when the unit
identity can be checked, and attempts to stop the reserved name when it is
still absent or matches the unit. It never declares an uncertain unit empty or
reaped, even if stop succeeds: the job could start late. The unit may run until
its finite runtime expires, but this code never sends it capabilities. A
missing or inaccessible cgroup is not treated as successful cleanup.

Manager methods must honor contexts. Blocking kernel I/O cannot be preempted;
inspection has a deadline, but a blocked filesystem diagnostic may continue
in the background with duplicated handles until it returns. There is no
production route or credential handoff here. `ApexSystemdUnit.Name` exposes
the reserved name for operator investigation; callers close its local handles
only after attempting lifecycle cleanup.

`KillApexCgroupTree` supplies a cgroup-v2 `cgroup.kill` plus `populated 0`
primitive for a manager to use. It requires a deadline, rejects the cgroup
mount root, and does not delete the cgroup. The caller must independently own
and pin the exact service cgroup; filesystem type and an empty snapshot do not
prove ownership, prevent later migration into the group, or reap the systemd
unit. If direct cgroup kill is denied, the manager can request systemd's
`kill --kill-whom=all` and then check `populated 0`; that fallback is not an
atomic barrier against process migration or concurrent forks. The tests use
fakes and do not write cgroup controls or invoke systemd.

`SO_PEERCRED` is checked against the live pidfd-bound PID and UID, but only
authenticates the credentials captured when the socket was connected. It does
not prove exclusive possession or continued isolation. In particular, a
socketpair created by `systemd-run --pipe` before the supervisor exists
identifies the socket creator, **not** the inherited supervisor.

The separate `apex-bootstrap` executable connects to a fixed in-root Unix
socket, compares the peer's connect-time PID and UID to the expected manager
and checks a pidfd for that PID, then replaces itself with the existing
supervisor with that connected socket on fd 0 and an empty environment. The
PID is preserved across exec. These snapshots alone do not rule out a stale
socket, PID reuse or endpoint transfer. Its expected manager
identity must come from trusted unit configuration; the executable and
supervisor must both be pinned in the verified root manifest. Before exec the
bootstrap also starts a same-cgroup pidfd watchdog and waits for its readiness;
the watchdog kills the supervisor after the configured runtime if it is still
alive. `RuntimeMaxSec` remains the independent systemd bound. A watchdog is not
proof that the entire cgroup is gone, and neither mechanism guarantees a
deadline if the relevant process or manager cannot run. A successful
connection is not authorization to send capabilities. No privileged command
or host unit was run while developing this experiment.

Before any target-host launch, separately verify: manager authorization,
unique-name, cancellation/job-ordering and effective `RuntimeMaxSec`
semantics, including client loss; exclusive unit and cgroup ownership through
failure and restart; the rootfs manifest including the bootstrap binary;
read-only socket bind visibility and permissions under the actual dynamic UID
and namespaces; PID/UID credential translation and supervisor identity after
exec; watchdog startup and expiry, including client loss; and whole-cgroup
kill, empty-state observation and unit reaping on every failure. Also verify
that the supervisor sees no inherited secrets or unintended FDs. These checks
require an explicitly approved local synthetic target.

Handoff must remain unwired until independently enforced and stable identity,
private network and all route tables, complete mount/root policy, UID/groups,
seccomp, FD and volatile-storage restrictions, cgroup ownership and limits,
and prevention of exec/migration or other changes through handoff are
established. Complete tree termination, unit reap and cleanup after manager
failure also need validation on the target host. Synthetic tests and a
successful lifecycle inspection do not establish these guarantees.

## Gated managed preflight

`TestApexSystemdManagedPreflight` is disabled unless
`CAD_APEX_MANAGED_PREFLIGHT=1`. It uses this concrete manager, not the older
sudo-based laboratory test. It reads a separately supplied, root-owned,
SHA-256-bound JSON manifest and rejects mismatched bootstrap, supervisor,
adapter, pinned CLI and package-cache entries. The manager then preflights the
entire already-existing root, starts the credential-free supervisor, checks
the pidfd-bound identity, peer and effective cgroup limits, and attempts
bounded cleanup. Failure or an unknown start/cleanup is a failure, not a
passed test. The reserved unit name is printed before submission.

This is **not an actual-runtime or synthetic-session test**. The supervisor
waits for three SCM_RIGHTS capabilities before it will start the adapter.
The test never sends any, including synthetic capabilities: the independent
route, mount, descriptor, storage, exec/migration and cleanup guarantees above
are not established. Therefore neither the adapter nor CLI executes, no
invalid-token session occurs, and a passing preflight is not a no-egress
demonstration. There is deliberately no switch to bypass that restriction.
The preflight does not create, copy, install, or modify any artifact.

## Disconnected synthetic broker/runtime test

The separately gated `TestApexSystemdManagedSyntheticRuntime` uses the real
broker's transfer authorization, audit, credential handoff and managed egress
exchange. A build-tagged fixture manager always uses an in-memory fixture vault
and a fixed invalid token. The store is in-memory and the sole prompt is a fixed
synthetic string. The broker proxy permits only `example.com:443` and connects
only to a local TLS proxy that returns 403 to every request; other destinations
are denied before dialing. No provider traffic or real credential is allowed.
The test rejects a completed response and requires correlated transfer,
credential-release and unknown-outcome audit records.

The test checks the same root manifest and supervisor identity as preflight and
requires the loopback execution guard SHA-256
`34afa9087013a0d104dcf56d86ace869a9d3f4ef3151d0052e55eb2a27746da2`.
Its **test-only** unit setting permits AF_INET as well as AF_UNIX for the
adapter's loopback proxy. It retains `PrivateNetwork`, the separate dynamic
UID, zero capabilities, restricted namespaces, loopback-only interface check,
and bounded cgroup. Its writable state is a separate size-bounded private
tmpfs; systemd's nested mount and socket-bind behavior still need verification
on the target. The default manager still permits only AF_UNIX. Neither
the snapshot checks nor synthetic channels authorize a live handoff.

`TestApexSyntheticBrokerAndDenyProxy` runs a fake peer against the real
broker and explicitly observes denial. The actual-runtime test requires
credential and unknown-outcome evidence but cannot independently attribute an
unknown outcome to an actual CLI egress attempt: the current broker does not
expose a test observation for denied destinations. No inference, provider
access, signed provenance, production isolation, or live readiness follows.
The test is implemented but has **not** been run on Apex. Its audit backend is
memory only and intentionally does not prove durable live-profile storage.
The broker is configured with live-shaped consent to exercise the real path;
its nonsimulated audit flag is not evidence that the data or test were live.

The unprivileged manager must also be able to follow the different-UID
supervisor's procfs `root`, `exe`, `ns/cgroup`, and `ns/net` links, and read
its `status`, `cgroup`, and `net/dev` evidence. Procfs DAC, dumpability,
hidepid, or other host policy may deny these operations. In particular,
`pidfd_open` or access to `status` does not grant permission to follow the
other links. The systemd-only sudo option below does not perform inspection.
If inspection is denied, the unit fails before synthetic handoff and its
already-submitted start remains an unknown outcome during cleanup. Access to
PID 1 alone does not establish access to the eventual supervisor.

After separately approving the isolated Apex test, preparing the trusted root
and manifest as below (including the hash-bound guard), and setting the
preflight's `CAD_APEX_*` variables, run:

```sh
export CAD_APEX_MANAGED_SYNTHETIC_RUNTIME=1
go test -tags cad_synthetic_apex -count=1 -v ./launcher -run '^TestApexSystemdManagedSyntheticRuntime$'
```

By default the manager invokes `systemd-run --system` and `systemctl` as the
unprivileged operator with `--no-ask-password` and does not invoke sudo. On an
account with password-only sudo and no authorized systemd route, the operator
may explicitly opt into this **test-only** noninteractive management path:

```sh
sudo -v  # operator authenticates separately in this terminal
export CAD_APEX_MANAGED_SUDO=1 CAD_APEX_MANAGED_SYNTHETIC_RUNTIME=1
go test -tags cad_synthetic_apex -count=1 -v ./launcher -run '^TestApexSystemdManagedSyntheticRuntime$'
```

The test process remains unprivileged. The helper verifies and pins root-owned
`/usr/bin/sudo`, then invokes it with `-n` and only the pinned, verified manager
executables and exact bounded arguments for this synthetic unit. Sudo policy
must authorize the `/proc/<pid>/fd/<fd>` executable paths; timestamp scope,
terminal requirements, proc permissions or policy can prevent this. There is
no password piping, prompt, fallback, policy change or persistent polkit rule.
If authorization is unavailable or expires, the test fails closed. If start
or cleanup is uncertain, retain the logged unit name and investigate rather
than claiming teardown succeeded. This route has not been exercised on Apex;
it does not enable production launch.

### Optional privileged synthetic inspection

Only with separate operator approval, a build-tagged read-only helper can run
the existing supervisor inspection under `sudo -n`. It **runs as root with
potentially system-wide capabilities**, including `CAP_SYS_PTRACE`; its
operation and arguments are restricted in code, not by a per-PID kernel
sandbox. It is not setuid. The test and broker remain unprivileged. Its only
result is success or failure; it cannot start or manage units. Sudo policy and
the operator's existing authorization remain the security boundary for calling
it directly.

Build locally from `research/copilot-adapter`:

```sh
mkdir -p launcher/.managed-build launcher/.managed-cache
export TMPDIR="$PWD/launcher" GOTMPDIR="$PWD/launcher"
export GOCACHE="$PWD/launcher/.managed-cache" GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOAMD64=v1 go build -tags cad_synthetic_apex -trimpath -buildvcs=false -o launcher/.managed-build/apex-inspect ./launcher/apex-inspect
sha256sum launcher/.managed-build/apex-inspect
```

Separately stage the checked binary at an approved absolute path whose
components are root-owned and not group/world writable. The binary must be
root-owned, executable, readable, single-linked, non-setuid/non-setgid and
have no file capabilities. Independently verify its staged SHA-256. The
manifest must also be on a protected root-owned path. Then, with the
preflight variables set and from an authenticated operator terminal:

```sh
sudo -v  # operator authenticates; no password is supplied to the test
export CAD_APEX_INSPECTION_SUDO=1
export CAD_APEX_INSPECTOR=/approved/absolute/path/apex-inspect
export CAD_APEX_INSPECTOR_SHA256=<independently-checked-sha256>
export CAD_APEX_MANAGED_SYNTHETIC_RUNTIME=1
# Also set CAD_APEX_MANAGED_SUDO=1 if systemd management needs sudo.
go test -tags cad_synthetic_apex -count=1 -v ./launcher -run '^TestApexSystemdManagedSyntheticRuntime$'
```

The manager pins and verifies the helper and sudo binaries; sudo policy must
allow the helper's `/proc/<manager-pid>/fd/<fd>` path. The helper uses fixed
limits and checks the specified PID/UID, root manifest, guard, cgroup and
network isolation. The unprivileged manager retains its own pidfd and peer
checks, verifies the unit invocation and cgroup around each helper call, and
repeats them immediately before handoff. These remain snapshots: they cannot
rule out subsequent exec, migration, endpoint sharing or other changes.
The helper self-exits after 20 seconds; if sudo is interrupted, its child may
continue until that deadline. Repeated rootfs hashing may exceed the unit's
runtime. This route has not been exercised on Apex; failures or uncertain
cleanup must not be interpreted as a successful runtime test.

For reproducible local builds from `research/copilot-adapter`, with the
dependencies and Go 1.27.5 already installed, the following commands build
only into this worktree; they do not install or stage anything:

```sh
mkdir -p launcher/.managed-build launcher/.managed-cache
export TMPDIR="$PWD/launcher" GOTMPDIR="$PWD/launcher"
export GOCACHE="$PWD/launcher/.managed-cache" GOTOOLCHAIN=local
export GOPROXY=off GOSUMDB=off CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOAMD64=v1
export GOFLAGS= GOEXPERIMENT=
go version
go build -trimpath -buildvcs=false -o launcher/.managed-build/apex-bootstrap ./launcher/apex-bootstrap
go build -trimpath -buildvcs=false -o launcher/.managed-build/provider-supervisor ./cmd/provider-supervisor
go build -trimpath -buildvcs=false -o launcher/.managed-build/provider-adapter ./cmd/provider-adapter
sha256sum launcher/.managed-build/apex-bootstrap launcher/.managed-build/provider-supervisor launcher/.managed-build/provider-adapter
```

For source revision `4684ca3924cd82ee2d6eaf19e12ce77ec62a5dfd` plus the
uncommitted bootstrap source in this worktree (bootstrap source SHA-256
`35aff7b3be0c7fdc8e2ecd86919f2e37c0e3136da1612f892c5b35dc76e156dc`), those
commands produced:

```text
dd08e13fc97cb6cc58e9f6b38c11d1c55587b38906937ac547a0fdd30011e35d  apex-bootstrap
eae1564de0b08634be8bb766dba52c1a266a8ce10b63a0183c837d78a82e501f  provider-supervisor
f88121fe2b6d4fcc77223dc8c4be1ec1a98a2916113c1343ed5a4e6aeb4fa0a6  provider-adapter
```

The CLI must independently match
`d1eadd609a339dfd7131a677b375885dee1eeedf27fffe93c06a40d1db0a5bb3`;
the required cache hashes are in `apex_systemd_integration_linux_test.go`.
The manifest is a JSON array of `{"Path":"relative/path","SHA256":"lowercase
hex digest","Executable":true}` records for **every** root file, including
`opt/ctrlaltdek/{apex-bootstrap,provider-supervisor,provider-adapter,copilot}`
and the cache. Only appropriate executables have `Executable:true`.
`PreflightApexRoot` enforces ownership, metadata, mountpoint and whole-root
requirements. Do not copy artifacts or alter the host as part of this test.

After a separately approved offline target, pre-existing trusted root and
manifest, protected socket directory, and noninteractive system-manager
authorization are available, run as the unprivileged operator from
`research/copilot-adapter` (substitute the absolute target paths and the
independently checked manifest digest):

```sh
export TMPDIR="$PWD/launcher" GOTMPDIR="$PWD/launcher"
export GOCACHE="$PWD/launcher/.managed-cache" GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off CGO_ENABLED=0
export CAD_APEX_MANAGED_PREFLIGHT=1
export CAD_APEX_ROOT=/approved/root
export CAD_APEX_MANIFEST=/approved/manifest.json
export CAD_APEX_MANIFEST_SHA256=REPLACE_WITH_APPROVED_MANIFEST_SHA256
export CAD_APEX_SOCKET_DIR=/approved/socketdir
export CAD_APEX_SYSTEMD_RUN=/approved/systemd-run CAD_APEX_SYSTEMCTL=/approved/systemctl
export CAD_APEX_BOOTSTRAP_SHA256=dd08e13fc97cb6cc58e9f6b38c11d1c55587b38906937ac547a0fdd30011e35d
export CAD_APEX_SUPERVISOR_SHA256=eae1564de0b08634be8bb766dba52c1a266a8ce10b63a0183c837d78a82e501f
export CAD_APEX_ADAPTER_SHA256=f88121fe2b6d4fcc77223dc8c4be1ec1a98a2916113c1343ed5a4e6aeb4fa0a6
go test -count=1 -v ./launcher -run '^TestApexSystemdManagedPreflight$'
```

The socket directory must be owned by the operator, non-group/world-writable,
world-searchable, and beneath protected root-owned ancestors. The manager
binaries and all root files must meet the existing root-owned path checks.
Do not run the target command without separate authorization: it requests a
transient **system** unit, although it uses no sudo. If the manager reports an
unknown result, retain the logged unit name and investigate rather than
claiming it is stopped. Property formatting and all listed target-host checks
remain unvalidated; no target unit was started during this change.
