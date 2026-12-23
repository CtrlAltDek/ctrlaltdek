# Running CtrlAltDek

CtrlAltDek is pre-release. Every run uses exactly one **profile**. The default is the **fixture profile**: simulated sources and a simulated provider world, no credentials, no outbound network requests and no real provider effects. Every simulated element is labelled `SIMULATED`. The fixture profile is permanent: use it for offline demonstration, development and regression testing. The optional **live profile** reads only the sources the operator registers (see [Live profile](#live-profile-opt-in-read-only-sources)).

## Requirements

- Go 1.27.5 for parity with CI (`go.mod` minimum 1.27.3). Set `GOTOOLCHAIN=local` to use only the installed toolchain.
- Node.js 20+ for the web unit tests
- Docker for the container workflows (keyring checks, browser e2e, LAN-reachable dev instance)
- Git (optional) for the local Git read source

## Build and run locally

```sh
make build                    # bin/ctrlaltdek and bin/cadbench
./bin/ctrlaltdek doctor       # platform capabilities: credential store, runtime dir, agents
./bin/ctrlaltdek serve        # fixture profile on http://127.0.0.1:7317
```

`serve` prints the profile, its storage and key custody, then a single-use pairing link (`http://127.0.0.1:7317/#pair=…`). Open it in a browser to create a session; the token is removed from the address bar and cannot be reused. Use `--pairing-token-file` to also write the token to a 0600 file.

Useful flags:

| Flag | Default | Purpose |
|---|---|---|
| `--mode fixture\|live` | `fixture` | Profile to run. The value must match exactly. |
| `--listen` | `127.0.0.1:7317` | Listen address. Non-loopback addresses also need `--allow-nonloopback`. |
| `--allow-host host:port` | none | Extra exact `Host` header value to accept (repeatable). |
| `--tls-cert`, `--tls-key` | none | Certificate and private-key PEM paths; both are required together. Non-loopback live access requires TLS. |
| `--store memory\|disk` | `memory` | `memory` keeps nothing after exit. `disk` keeps encrypted state under the runtime directory and requires `--vault os` or the experimental `--vault local`. |
| `--runtime-dir dir` | per-user data directory | Base directory for `--store disk`. Each profile uses its own subdirectory (see below). |
| `--vault fixture\|memory\|os\|local` | `fixture` (fixture, memory store), `memory` (live, memory store), `os` (disk), `local` (live, disk; experimental) | Storage key custody. `fixture` is simulated and fixture-only. `memory` holds a random key in process memory and is live-only. `os` uses the OS credential store and fails closed if it is unavailable. `local` is an operator-unlocked encrypted file vault, restricted to live disk storage. |
| `--fixture-speed` | `1s` | Fixture profile only: collector interval unit. |
| `--fixture-sources n` | `0` | Fixture profile only: extra synthetic sources for benchmarks. |
| `--http-sources file` | none | Live profile only: registered read-only HTTP JSON/RSS/Atom sources. |
| `--enable-copilot-credential-setup` | false | Enable experimental HTTPS token setup for a persistent Linux live profile using OS key custody; does not enable inference. |
| `--inference-config file` | none | Configured user-requested inference on qualified Linux x64; no trial expiry or mandatory submission budget. |
| `--apex-trial-config file` | none | Legacy experimental Linux trial composition, retaining explicit expiry and budgets. Mutually exclusive with `--inference-config`. |
| `--git-repo path` | none | Live profile only: local Git commit metadata (repeatable; no network). |

A flag that belongs to the other profile is refused at startup (`mixed fixture and live inputs`), as is a simulated vault with disk storage. Use `./bin/ctrlaltdek routes --mode fixture|live` to print a profile's default route and egress manifest.

Direct TLS is experimental, not approval for public exposure. The certificate
must be trusted by the browser and match the actual IP address or hostname;
protect its private key. When TLS is enabled, `serve` prints a pairing code
rather than a localhost link. Enter that code in the browser's pairing form.
Certificate files are reloaded on each TLS handshake; an unreadable or invalid
renewal fails the handshake rather than serving a stale certificate.
TLS does not enable live Copilot, credential entry, or provider writes.

### Experimental headless local vault

The local vault removes the Linux Secret Service/D-Bus dependency for **application
data-key custody**. It is an experimental, operator-assisted backend, not a
production-ready credential manager: this build has no credentialed provider
connectors, and live operations remain disabled. The vault does not make an
agent or connector available.

Initialize a dedicated runtime directory, then start the live profile. Both
commands prompt for the passphrase without echo; it is not accepted from argv
or the environment:

```sh
./bin/ctrlaltdek vault init --runtime-dir "$HOME/.local/share/ctrlaltdek-live"
./bin/ctrlaltdek doctor --vault local --mode live --runtime-dir "$HOME/.local/share/ctrlaltdek-live" --json
./bin/ctrlaltdek serve --mode live --store disk --vault local \
  --runtime-dir "$HOME/.local/share/ctrlaltdek-live" --listen 127.0.0.1:7317
```

The encrypted vault is stored at `<runtime-dir>/live/vault.json`; runtime
databases and profile identity remain under the same live profile directory.
The fixture profile remains separate and in-memory. On every process restart,
unlock again at the trusted terminal. Ctrl+C or normal shutdown locks the
vault. `doctor` can inspect a locked vault without opening it; the broker and
trusted UI do not currently run in a locked state.

`vault change-passphrase` rewraps the vault master key,
`vault rotate-master-key` rotates it, and both require the current passphrase.
An encrypted vault-only export can be created with:

```sh
./bin/ctrlaltdek vault backup --runtime-dir "$HOME/.local/share/ctrlaltdek-live" \
  --output /path/on/separate-secure-media/ctrlaltdek-vault.backup
```

`vault restore --runtime-dir ... --input ...` accepts only a backup bound to
that same installation and live profile identity. **This is not a complete
runtime backup**: databases, audit/policy state and profile metadata are not
included, so full disaster recovery is not yet supported. Keep an independent
copy of the vault export; losing both the passphrase and that copy is
unrecoverable. Go cannot guarantee complete zeroisation of passphrases or keys
from process memory, runtime/GC copies, swap, core dumps or privileged host
inspection.

The current Argon2id setting is 64 MiB, 3 iterations, 1 lane. On the ARM64
development host (Raspberry Pi 4-class), a three-iteration sample measured
about 732 ms per derivation, 761 ms per vault unlock, 755 ms per full app
startup/close, and 109 us per scoped retrieval. Each unlock allocated about
67.1 MB. Linux reported a 200,568 KiB peak RSS for the vault unlock benchmark
process, including the Go test harness and runtime; this is not isolated
product-process memory or a production limit. These small samples are
indicative, not guarantees. Security review, broader low-power benchmarking,
complete consistent backup, crash/race verification and fresh CI remain
release gates. Do not use this experimental path for real provider
credentials.

## Profiles and the runtime directory

A disk runtime directory holds one installation and at most one store per profile:

```text
<runtime-dir>/installation.json      installation identity
<runtime-dir>/fixture/profile.json   fixture profile identity, then its encrypted store
<runtime-dir>/live/profile.json      live profile identity, then its encrypted store
```

- Each profile has its own databases, lock, root key entry in the OS credential store (`root/<profile id>`), cached observations, audit, grants and connection settings. A record from one profile does not decrypt in the other.
- Each run also has its own event stream. After a restart or a profile switch the browser reloads its snapshot instead of resuming from an old event ID.
- The fixture profile never registers live sources, and the live profile has no simulated world, fixture vault, fixture hooks, lab routes (`/v1/fixture/*`), fixture-seeded views or fixture agent.
- Memory storage creates a new identity on every start and keeps nothing.
- One local operator (`local`) owns every profile. Workspaces organise views and are not security boundaries.

Startup refuses, without writing anything:

- a runtime directory that is itself a profile directory or sits inside another installation;
- a new installation in a directory that already holds unrelated files (use an empty or dedicated directory);
- a profile directory with files but no `profile.json`, or with one that names another installation or mode;
- identity files with unknown fields or trailing data;
- a store created by the pre-profile layout (see below).

Disk mode refuses unsafe runtime paths. On Windows, an existing directory must restrict access to the user, SYSTEM and Administrators and pass private access to new files. If startup refuses an existing store, keep its data and vault entry intact and have the owner review the dedicated directory and files. Do not relax permissions on a shared parent or link state files to another location.

### Upgrading a pre-profile disk store

Disk stores created before profiles kept `install.json`, `runtime.db` and `policy.db` directly in the runtime directory. Such a store only ever ran in fixture mode. CtrlAltDek no longer opens it and never moves it automatically. Stop every broker that uses it, then run the migration explicitly against the directory you name:

```sh
./bin/ctrlaltdek migrate-profile --runtime-dir <runtime-dir>
```

The migration:

- holds the store's lock, and refuses if the directory already holds `installation.json`, `fixture/` or `live/`;
- requires the existing root key in the OS credential store, which is kept, so nothing is re-encrypted;
- moves the store files into `<runtime-dir>/fixture/` and adopts the old installation ID as the fixture profile ID;
- decrypts every retained view revision, audit record and policy record, and verifies the audit hash chain, before accepting the result;
- deletes the cached source observations, which collectors rebuild;
- writes `fixture/profile.json` last, so the profile only opens once verification has succeeded;
- prints a JSON report.

Any failure moves the files back. If the process is killed part-way, the directory is left in a state that startup and a second migration both refuse; restore it from the files in `fixture/` by hand. The live profile is never created from a pre-profile store.

Retained audit and policy records can include entries about opt-in live sources that earlier builds ran beside fixture data. They remain in the fixture profile's history but no longer affect anything there.

## Tests

```sh
make test        # go test ./...
make web-test    # node --test web/test/*.test.mjs
make lint        # gofmt, go vet, staticcheck
make vuln        # govulncheck
make secrets     # gitleaks over Git history
make test-race   # needs a 48-bit VMA host (x86_64); not supported on the Raspberry Pi kernel
```

Install the pinned tools with:

```sh
go install honnef.co/go/tools/cmd/staticcheck@v0.8.2
go install golang.org/x/vuln/cmd/govulncheck@v1.11.0
go install github.com/zricethezav/gitleaks/v8@v8.30.1
```

## Container workflows

Run these commands from the CtrlAltDek repository root (the directory containing `README.md` and `scripts/`). `scripts/container.sh` wraps Docker with images pinned by digest. Set `DOCKER="sudo docker"` if your user is not in the `docker` group. All containers and networks are named `ctrlaltdek-*`.

```sh
./scripts/container.sh build            # build the app image
./scripts/container.sh up               # run ctrlaltdek-dev (fixture mode), published on $CAD_BIND:$CAD_PORT
./scripts/container.sh token            # issue a fresh link without restarting the running app
./scripts/container.sh logs
./scripts/container.sh down
./scripts/container.sh keyring debian   # OS vault + encrypted disk store against GNOME Keyring (also: ubuntu)
./scripts/container.sh e2e              # Playwright desktop + mobile + axe suite against a fresh app container
```

The app container runs as uid 10001 with a read-only root filesystem, all capabilities dropped and `no-new-privileges`. In the e2e run the browser container sits on an internal network that can reach only the app.

### Pairing a browser

`up` and each `token` command request a new code from the running development broker. The links printed together are **alternatives for the same code**. Open just one, using a host reachable from your browser, or paste only the part after `#pair=` into the pairing form. The code expires after 24 hours, its first use, or a broker restart. Keep it private and bookmark the base URL, not the pairing link.

If you see **invalid or expired pairing token**, run `./scripts/container.sh token` again. It reads the host names and port from the running container; you don't need to repeat `CAD_ALLOW_HOSTS`. Existing browser sessions and views stay intact. Restarting the container instead clears its in-memory sessions and data.

When upgrading from the old startup-token file, run `up` once with the original bind, port and host settings to install the new image. The development container now uses a private Unix socket on tmpfs, not a token file or a public token-issuing endpoint.

### Ports

| Port | Container | Purpose |
|---|---|---|
| 7317 | `ctrlaltdek-dev` | Development instance (`up`) |
| 7318 | `ctrlaltdek-e2e-app` | App under test during `e2e` (removed afterwards unless `KEEP=1`) |

The default bind address is `127.0.0.1`. To reach the instance from another machine on a trusted LAN, bind all interfaces and list the exact host names browsers will use:

```sh
CAD_BIND=0.0.0.0 CAD_ALLOW_HOSTS="myhost:7317,192.168.1.20:7317" ./scripts/container.sh up
./scripts/container.sh token   # prints http://<host>:7317/#pair=…
```

This is **plain HTTP**. Pairing tokens and session cookies cross the network unencrypted. Do not expose this fixture workflow on a LAN; TLS termination for LAN use is planned (M2).

### Experimental persistent live container

The fixture `up` workflow above remains offline and memory-only. A separate
operator-assisted live-container wrapper is available for synthetic/read-only
evaluation; it does not start a container during build or setup:

```sh
DOCKER="sudo docker" ./scripts/container-live.sh build
DOCKER="sudo docker" ./scripts/container-live.sh init
DOCKER="sudo docker" ./scripts/container-live.sh doctor
CAD_LIVE_NETWORK=<existing-operator-managed-network> \
  CAD_LIVE_TLS_CERT=/absolute/path/server.crt \
  CAD_LIVE_TLS_KEY=/absolute/path/server.key \
  DOCKER="sudo docker" ./scripts/container-live.sh serve
```

`init` creates the distinct named volume `cad-live-data` and prompts to create
the encrypted live vault. `serve` is foreground and interactive: enter the
passphrase at startup, and use Ctrl+C to shut down and lock. There is no
restart policy or unattended unlock. The wrapper requires an existing network
selected explicitly through `CAD_LIVE_NETWORK`; it does not create networks or
set firewall/egress policy. The port defaults to host loopback (`127.0.0.1:7317`).
The app listens on the container interface, so `serve` requires HTTPS even
when Docker publishes only on loopback; the current live listener refuses
plain HTTP on that interface. Provide `CAD_LIVE_TLS_CERT` and
`CAD_LIVE_TLS_KEY` as absolute existing file paths (without commas).
Both are mounted read-only. For the container uid 10001, the wrapper requires
owner uid 10001 and mode 0444 for the certificate, 0400 for the key.
The app's existing TLS implementation checks and reloads certificate files;
no separate `--require-tls` flag or alternate TLS implementation is added.

For explicitly authorised LAN evaluation on Linux, set `CAD_LIVE_BIND` to one
RFC1918 IPv4 address assigned to the host. Wildcard, public and unassigned
addresses are refused. Only that `host:7317` is added to the app's Host/Origin
allowlist; pairing and secure session protections remain unchanged. The server
certificate must cover the selected address, and the client must trust its
issuer through a separately verified channel. Never bypass a certificate
warning. Binding a private address does not verify firewall rules or prevent
router forwarding; the operator must restrict ingress to the trusted LAN and
must not forward it to the WAN.

An optional
credential-free HTTP source file can be mounted read-only with
`CAD_HTTP_SOURCES=/absolute/path/to/sources.json`; it must be readable by the
container's uid 10001.

The application container runs as uid 10001, with a read-only root filesystem,
all capabilities dropped, `no-new-privileges`, a PID limit and only the
explicit runtime volume, read-only TLS files and optional read-only source file. It has no
Docker socket, host keychain, D-Bus or other host socket mount. The selected
Docker network remains an operator-managed boundary: verify its ingress,
egress, DNS, proxy and trust-root policy before running the container. Never
attach it to an unrestricted network to work around an egress denial. The
wrapper has not yet passed container-isolation CI and is not approved for
production credentials. Configurable LAN access is an operator-authorised
experimental option, not qualification of this container/local-vault profile
for production inference or network exposure.

Run the daemon-free wrapper contract tests with
`python3 scripts/test-container-live.py`. These test argument construction and
failure behavior, not Docker isolation or actual certificate trust.

## Live profile (opt-in read-only sources)

Without `--mode live` CtrlAltDek makes no outbound requests. `ctrlaltdek routes --mode live` shows the live profile's default manifest; use the paired broker's `GET /v1/manifest` for its actual configuration. The live profile is separate from the fixture profile: its own storage, keys, event stream, grants and connection settings. Use only explicitly approved non-sensitive inputs:

```sh
./bin/ctrlaltdek serve --mode live --http-sources examples/http-sources.example.json --git-repo ~/src/myproject
```

- HTTP sources are credential-free HTTPS GETs to explicitly registered hosts. They are refused if a proxy environment variable is set. See `examples/http-sources.example.json` and [ADR 0005](adr/0005-live-read-connectors.md) for the schema and guard rails.
- In the trusted **Connections** panel, a paired operator can add a public Atom, RSS or JSON source and approve its destination. Browser-registered URLs cannot contain credentials or query strings; JSON needs ID and title field mappings. Registration is audited, persists with disk storage, and starts collection without a restart. A source may be disabled using its connection; deletion and editing are not yet supported.
- Git sources run a hardened `git log` that cannot execute repository-configured programs.
- Live sources are labelled **LIVE**; each HTTP source has its own connection in the trusted panel that can be disabled.
- At startup, registered live sources create a **Live overview** in the personal workspace, with one read-only column per source, plus **Service status**, **Reading list** and **Repository activity** views for matching source types. These starter views are created only when that workspace has no view history; with disk storage they persist and are not recreated after deletion.
- Normal Linux x64 builds support configured user-requested inference; provider writes remain disabled. HTTPS credential setup uses OS custody and does not itself configure inference. A live profile without registered sources has no synthetic observations.

### Production inference (Linux x64)

Use the normal `make build` binary with `--inference-config /absolute/trusted/inference.json`.
The qualified deployment uses Linux x64, systemd and the existing pinned managed
runtime; other runtime deployments are not qualified. APEX is not a product
dependency: the borrowed Apex VM and historical file names are deployment details.
The runtime root, manifest, manager and exact destination allowlist must already
be installed and verified as described below. Disk storage, OS key custody,
HTTPS and a ready provider credential are required.

```json
{
  "version": 1,
  "production": true,
  "root": "/absolute/trusted/runtime-root",
  "manifest": "/absolute/trusted/runtime-manifest.json",
  "manifestSha256": "<sha256-of-exact-manifest-bytes>",
  "socketDir": "/absolute/trusted/socket-directory",
  "managerSocket": "/absolute/trusted/manager.sock",
  "destinations": ["<configured-provider-host>:443"],
  "selectedViewOnly": true,
  "includeSelectedViewData": false,
  "includeSelectedViewQuery": false,
  "includeSelectedPublicSourceMetadata": true,
  "acceptOpaqueNativeTraffic": true,
  "allowUnknownDownstream": true,
  "allowCredentialHandoff": true
}
```

Omit `consentId`, `approvedAt`, `ttlSeconds` and submission-budget fields.
A paired operator's explicit request initiates inference; there is no additional
time-bound approval or mandatory usage budget. Source/read policy, selected
revision, permitted fields, required hooks, revocation and durable audit still
control disclosure. Projection limits apply per request, not over the profile's
lifetime. One HTTP inference runs at a time, including cancellation cleanup;
overlapping requests are refused without submission. Model output cannot apply
a view change: review its proposal separately in **Needs you**.

Auto chooses the model and its downstream processor may be unknown; native
provider traffic is opaque. These are disclosed operator/provider trust choices,
not claims of operation-level TLS inspection or exact billing control. The
configuration records acceptance; refusing those choices leaves this provider
unavailable without blocking the independent core or other qualified providers.
Provider credential expiry and request/resource limits still apply.

Trusted configuration and manifest changes are checked before launch and
handoff. Apply changes with a controlled restart; editing a file does not cancel
an already-running request. Preserve encrypted data and historical trial audit
when switching modes. Restart requires browser re-pairing, not renewed inference
consent.

Production audit/grant records extend the persistent format. Before the first
upgrade, stop the service and take a private consistent snapshot of the encrypted
profile. Rolling back to an older binary requires that matching snapshot; do not
expect it to decode the new records. Provider credentials remain in OS custody.

### Apex Copilot trial (experimental)

This legacy mode deliberately retains root-owned, time-limited trial approval
and submission budgets. The qualified managed Linux x64 path works in normal
builds; `make build-apex-trial` remains for explicitly experimental builds, not
as a production requirement. Saving a credential does not configure inference.

The optional `--apex-trial-config` requires a Linux live profile, persistent
disk storage, OS key custody and HTTPS. First, start the normal HTTPS service
with `--enable-copilot-credential-setup` and provision the credential privately
through the paired browser. Never put tokens or passphrases in configuration,
command arguments, environment variables, logs or chat. Trial startup checks
that a credential is ready; it requires a controlled service restart.

After explicit operator approval, a root-owned
JSON configuration supplies the following fields. This is a schema sketch,
not an authorization or a ready-to-run configuration:

```json
{
  "version": 1,
  "root": "/absolute/trusted/runtime-root",
  "manifest": "/absolute/trusted/runtime-manifest.json",
  "manifestSha256": "<sha256-of-exact-manifest-bytes>",
  "socketDir": "/absolute/trusted/socket-directory",
  "managerSocket": "/absolute/trusted/manager.sock",
  "destinations": ["<explicit-approved-host>:443"],
  "consentId": "<unique-approval-id>",
  "approvedAt": "<approval-time-in-RFC3339-UTC>",
  "ttlSeconds": 3600,
  "maxTotalSubmissions": 5,
  "selectedViewOnly": false,
  "includeSelectedPublicSourceMetadata": false,
  "includeSelectedViewQuery": false,
  "acceptOpaqueNativeTraffic": true,
  "allowUnknownDownstream": true,
  "allowCredentialHandoff": true
}
```

The config and manifest must be root-owned regular files in trusted absolute
paths, without symlinks or group/other write permissions; they must be readable
by the service user. The manifest is a JSON array of `Path`, `SHA256` and
`Executable` entries describing the verified runtime root. Destinations must
be exact, explicitly approved hosts and ports, not guessed or wildcarded.
Approval expires at `approvedAt + ttlSeconds` (maximum 24 hours). Changes to
the configuration produce a different broker processor identity. The config
and manifest are rechecked before starting a trial unit and again before
capability handoff; changed, removed or expired files deny the request. They
are not continuously watched during a request: to revoke or change an active
trial, stop the service and apply the new configuration before restarting.
Do not assume editing or deleting a file cancels an in-flight request.

The root-owned approval sets a total limit of up to 10,000 broker-authorized
inference submissions (default five); earlier submissions remain counted when
approval changes. This is not a limit on underlying provider requests or cost.
By default, only synthetic, non-sensitive prompts and the dedicated **Synthetic
trial** view are authorized. An explicitly approved `selectedViewOnly: true`
instead permits prompts and selected-view metadata, but not source items or
unrelated source metadata. The separate
`includeSelectedPublicSourceMetadata: true` approval (also requiring
`selectedViewOnly: true` and a fresh consent ID) exposes only the operator-
selected registered Public/read-only source's ID, title and kind, solely for a
single `addColumn` proposal bound to that exact source. It never includes the
source's posts, URL or credentials; source registration and reads remain
independent. Normal read policy and the internal classification ceiling still
apply. The application cannot determine whether arbitrary text is sensitive. A
separate `includeSelectedViewQuery: true` approval is needed to transfer selected
column query filters, including free-text filters; it requires
`selectedViewOnly: true` and a fresh consent ID. Without it, selected views with
nonempty query filters are denied. Model proposals still need a separate trusted
decision and can be undone through view history.
Native provider traffic is opaque, downstream processors and costs may be
unknown, and a denied or unexpected destination must not be bypassed.

The socket directory is under `/run` and disappears on reboot. It must be
owned by the service user and searchable (mode `0711`), or the launcher refuses
it and reports the path, owner and mode. Recreate it at boot with a root-owned
`/etc/tmpfiles.d/ctrlaltdek-apex-trial.conf` (substitute the service user and
the configured `socketDir`):

```
d /run/ctrlaltdek-apex-trial-workers 0711 <service-user> <service-group> -
```

Apply it with `systemd-tmpfiles --create`. The manager socket and template
units must likewise be installed persistently (under `/etc/systemd/system`)
rather than `/run/systemd/system`, or they are lost on reboot. A rebuilt
keyring or store also loses registered sources and the submission ledger.

`deploy/apex/install-trial-units.sh` (root, `--dry-run` first) installs the
reviewed manager socket, template unit, live-service drop-in and tmpfiles entry
persistently. The units point at dated `/opt` paths and an expiring trial
config; they are experimental, and a restored service with an expired trial
must deny rather than transfer. After a reboot the OS keychain needs the
operator to unlock it before the broker can use credentials; the broker fails
closed until then.
While locked the service exits at startup and serves nothing, so there is no
browser state to show; it now prints a hint on stderr (visible in the journal)
saying the credential store is locked or unreachable and how to proceed. A
degraded browser-visible "locked" page is not implemented.

Unlocking the keyring on Apex: run exactly one `gnome-keyring-daemon` for the
service user. A second daemon (for example one activated over D-Bus while an
earlier one owns the control socket) holds the locked `login` collection while
`--unlock` reaches the other, so the unlock silently has no effect. Stop all of
them, then start one that unlocks as it starts, reading the password without
echo from a prompt:

```
read -rs -p "Keyring password: " KP; echo
printf %s "$KP" | gnome-keyring-daemon --daemonize --unlock --components=secrets >/dev/null 2>&1; unset KP
busctl --user get-property org.freedesktop.secrets /org/freedesktop/secrets/collection/login org.freedesktop.Secret.Collection Locked   # b false = unlocked
```

A wrong password gives exit 0 and a still-locked collection, with no error.
The store's root key lives in this keyring: if the password is lost, the only
recovery is a new keyring, which makes the existing encrypted store, sources,
audit history and ledger unreadable. Move them aside rather than deleting them,
then provision the credential again. Until it exists, start the service
without `--apex-trial-config` (a temporary `/run` drop-in), because trial
startup requires a ready credential.

Root-key recovery (OS key custody). While the keychain is unlocked, export the
store root key under a separate recovery passphrase (12 characters or more),
and keep the file and passphrase apart and offline:

```
ctrlaltdek vault export-root-key --runtime-dir <runtime-dir> --file /path/new-recovery-file
```

If the keychain is later lost but the store files survive, restore into a new
keychain and start the service; it refuses to overwrite an existing root key:

```
ctrlaltdek vault import-root-key --runtime-dir <runtime-dir> --file /path/recovery-file
```

Both commands need an interactive terminal (no argv, stdin or environment
passphrase) and run offline from the service, so they are not recorded in the
audit chain. They require the existing persistent live profile, verify its
identity without creating profile state, and hold the same profile lock as the
broker; stop the broker before running either command. Backup input is bounded
and must be a private regular file. Export requires an already-private parent
directory and never overwrites its destination or changes the parent permissions.
Export and import check, read-only, that the key unwraps every existing runtime
and policy partition key; both encrypted store databases must be present.
If a restore's keychain write has an ambiguous outcome, a private pending marker
blocks profile startup and further restores. Repeating the same restore
reconciles only if the keychain already contains the exact recovered key; if
the outcome remains unknown, do not remove the marker or retry with another
backup until the credential-store state has been independently resolved.
The file holds only the store root key, not the Copilot token or
other credentials, which must be provisioned again. Anyone with the file, the
passphrase and the store files can read the data. An isolated restore into a
real Linux Secret Service keychain was exercised on Apex on 22 December 2026:
wrong-passphrase refusal, successful store opening and preservation of all
19 original audit records were verified. See `docs/THREAT-MODEL.md` for the
scope and limitations. Export is only useful if done before the keychain is
lost.

### Moving opt-in feeds from earlier builds

Earlier builds accepted `--http-sources` and `--git-repo` in the default fixture runtime. The fixture profile now refuses them. To keep using them:

1. Add `--mode live` to the same command. The source file and repository paths are unchanged. `--fixture-speed` and `--fixture-sources` cannot be combined with it.
2. With `--store disk`, the live profile starts with empty state in `<runtime-dir>/live/` and a new root key entry. Nothing is copied from the fixture profile.
3. Settings made on the earlier runtime are not carried over: every registered source starts enabled. Remove a source from the file, or disable its connection again, before relying on it being off.
4. The `--fixture` flag no longer exists; use `--mode`.

Live GitHub reads and provider writes remain disabled. Configured managed Copilot inference is supported in normal builds on the qualified Linux x64 deployment; see [Production inference](#production-inference-linux-x64) and [ADR 0003](adr/0003-agent-transport.md).

The provider-neutral custody architecture and current experimental status are
tracked in [ADR 0009](adr/0009-headless-vault-and-provider-custody.md). Do not
mount host keychain, D-Bus or Docker sockets into the application container.

## Benchmarks

```sh
make bench   # writes bench-out/results.{json,md}
```

See [BENCHMARKS.md](BENCHMARKS.md) for recorded results and method.
