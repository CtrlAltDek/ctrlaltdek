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
| `--store memory\|disk` | `memory` | `memory` keeps nothing after exit. `disk` keeps encrypted state under the runtime directory and requires `--vault os`. |
| `--runtime-dir dir` | per-user data directory | Base directory for `--store disk`. Each profile uses its own subdirectory (see below). |
| `--vault fixture\|memory\|os` | `fixture` (fixture, memory store), `memory` (live, memory store), `os` (disk) | Storage key custody. `fixture` is simulated and fixture-only. `memory` holds a random key in process memory and is live-only. `os` uses the OS credential store and fails closed if it is unavailable. |
| `--fixture-speed` | `1s` | Fixture profile only: collector interval unit. |
| `--fixture-sources n` | `0` | Fixture profile only: extra synthetic sources for benchmarks. |
| `--http-sources file` | none | Live profile only: registered read-only HTTP JSON/RSS/Atom sources. |
| `--git-repo path` | none | Live profile only: local Git commit metadata (repeatable; no network). |

A flag that belongs to the other profile is refused at startup (`mixed fixture and live inputs`), as is a simulated vault with disk storage. Use `./bin/ctrlaltdek routes --mode fixture|live` to print a profile's default route and egress manifest.

## Profiles and the runtime directory

A disk runtime directory holds one installation and at most one store per profile:

```text
<runtime-dir>/installation.json      installation identity
<runtime-dir>/fixture/profile.json   fixture profile identity, then its encrypted store
<runtime-dir>/live/profile.json      live profile identity, then its encrypted store
```

- Each profile has its own databases, lock, root key entry in the OS credential store (`root/<profile id>`), cached observations, audit, grants and connection settings. A record from one profile does not decrypt in the other.
- Each run also has its own event stream. After a restart or a profile switch the browser reloads its snapshot instead of resuming from an old event ID.
- The fixture profile never registers live sources, and the live profile has no simulated world, fixture vault, fixture hooks, lab routes (`/v1/fixture/*`), seeded views or agent.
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

`scripts/container.sh` wraps Docker with images pinned by digest. Set `DOCKER="sudo docker"` if your user is not in the `docker` group. All containers and networks are named `ctrlaltdek-*`.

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

`up` and each `token` command request a new code from the running development broker. The links printed together are **alternatives for the same code**. Open just one, using a host reachable from your browser, or paste only the part after `#pair=` into the pairing form. The code expires after 15 minutes or its first use. Bookmark the base URL, not the pairing link.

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

This is **plain HTTP**. Pairing tokens and session cookies cross the network unencrypted, so use it only on a network you trust, for fixture-mode evaluation. TLS termination for LAN use is planned (M2).

## Live profile (opt-in read-only sources)

Without `--mode live` CtrlAltDek makes no outbound requests. `ctrlaltdek routes --mode live` shows the live profile's default manifest; use the paired broker's `GET /v1/manifest` for its actual configuration. The live profile is separate from the fixture profile: its own storage, keys, event stream, grants and connection settings. Use only explicitly approved non-sensitive inputs:

```sh
./bin/ctrlaltdek serve --mode live --http-sources examples/http-sources.example.json --git-repo ~/src/myproject
```

- HTTP sources are fixed, credential-free HTTPS GETs to the exact hosts in the file. They are refused if a proxy environment variable is set. See `examples/http-sources.example.json` and [ADR 0005](adr/0005-live-read-connectors.md) for the schema and guard rails.
- Git sources run a hardened `git log` that cannot execute repository-configured programs.
- Live sources are labelled **LIVE**; each HTTP source has its own connection in the trusted panel that can be disabled.
- The live profile has no agent, no provider writes, no credential vault for providers and no simulated data. A live profile with no registered sources is empty.

### Moving opt-in feeds from earlier builds

Earlier builds accepted `--http-sources` and `--git-repo` in the default fixture runtime. The fixture profile now refuses them. To keep using them:

1. Add `--mode live` to the same command. The source file and repository paths are unchanged. `--fixture-speed` and `--fixture-sources` cannot be combined with it.
2. With `--store disk`, the live profile starts with empty state in `<runtime-dir>/live/` and a new root key entry. Nothing is copied from the fixture profile.
3. Settings made on the earlier runtime are not carried over: every registered source starts enabled. Remove a source from the file, or disable its connection again, before relying on it being off.
4. The `--fixture` flag no longer exists; use `--mode`.

Live GitHub reads, provider writes and the Copilot adapter are **not enabled** in this build (see [ADR 0003](adr/0003-agent-transport.md) and the [roadmap](../ROADMAP.md)).

Headless encrypted persistence without Secret Service is under design in
[ADR 0009](adr/0009-headless-vault-and-provider-custody.md). No persistent
headless/Docker live deployment is supported yet; do not mount host keychain,
D-Bus or Docker sockets into the application container as a workaround.

## Benchmarks

```sh
make bench   # writes bench-out/results.{json,md}
```

See [BENCHMARKS.md](BENCHMARKS.md) for recorded results and method.
