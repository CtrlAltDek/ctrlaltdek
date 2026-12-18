# Running CtrlAltDek

CtrlAltDek is pre-release. The default mode is **fixture mode**: simulated sources and a simulated provider world, no outbound network requests, and no real provider effects. Every simulated element is labelled `SIMULATED`.

## Requirements

- Go 1.27.5 for parity with CI (`go.mod` minimum 1.27.3). Set `GOTOOLCHAIN=local` to use only the installed toolchain.
- Node.js 20+ for the web unit tests
- Docker for the container workflows (keyring checks, browser e2e, LAN-reachable dev instance)
- Git (optional) for the local Git read source

## Build and run locally

```sh
make build                    # bin/ctrlaltdek and bin/cadbench
./bin/ctrlaltdek doctor       # platform capabilities: credential store, runtime dir, agents
./bin/ctrlaltdek serve        # fixture mode on http://127.0.0.1:7317
```

`serve` prints a single-use pairing link (`http://127.0.0.1:7317/#pair=…`). Open it in a browser to create a session; the token is removed from the address bar and cannot be reused. Use `--pairing-token-file` to also write the token to a 0600 file.

Useful flags:

| Flag | Default | Purpose |
|---|---|---|
| `--listen` | `127.0.0.1:7317` | Listen address. Non-loopback addresses also need `--allow-nonloopback`. |
| `--allow-host host:port` | none | Extra exact `Host` header value to accept (repeatable). |
| `--store memory\|disk` | `memory` | `disk` keeps encrypted state in the per-user data directory and requires `--vault os`. |
| `--vault fixture\|os` | `fixture` for memory | Key custody. `os` uses the OS credential store and fails closed if it is unavailable. |
| `--fixture-speed` | `1s` | Fixture collector interval unit. |
| `--http-sources file` | none | Opt-in live read-only HTTP JSON/RSS/Atom sources (see below). |
| `--git-repo path` | none | Opt-in local Git commit metadata (repeatable; no network). |

Disk mode refuses unsafe runtime paths. On Windows, an existing directory must restrict access to the user, SYSTEM and Administrators and pass private access to new files. If startup refuses an existing store, keep its data and vault entry intact and have the owner review the dedicated directory and files. Do not relax permissions on a shared parent or link state files to another location.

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

## Live read-only sources (opt-in)

Without flags CtrlAltDek makes no outbound requests. `ctrlaltdek routes` shows the default fixture manifest; use the paired broker's `GET /v1/manifest` for its actual configuration. The flags below add live sources to the fixture runtime, not a separate security domain. Use only explicitly approved non-sensitive inputs:

```sh
./bin/ctrlaltdek serve --http-sources examples/http-sources.example.json --git-repo ~/src/myproject
```

- HTTP sources are fixed, credential-free HTTPS GETs to the exact hosts in the file. They are refused if a proxy environment variable is set. See `examples/http-sources.example.json` and [ADR 0005](adr/0005-live-read-connectors.md) for the schema and guard rails.
- Git sources run a hardened `git log` that cannot execute repository-configured programs.
- Live sources are labelled **LIVE**; each HTTP source has its own connection in the trusted panel that can be disabled.

Live GitHub reads, provider writes and the Copilot adapter are **not enabled** in this build (see [ADR 0003](adr/0003-agent-transport.md) and the [roadmap](../ROADMAP.md)).

## Benchmarks

```sh
make bench   # writes bench-out/results.{json,md}
```

See [BENCHMARKS.md](BENCHMARKS.md) for recorded results and method.
