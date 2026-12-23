#!/usr/bin/env bash
# Container workflows for CtrlAltDek development and testing. Every container,
# image, network and volume created here is prefixed "ctrlaltdek-".
#
#   scripts/container.sh build            build images (app, keyring, keyring-ubuntu)
#   scripts/container.sh up               run the fixture app, port published (see CAD_BIND)
#   scripts/container.sh token            issue a fresh pairing link without restarting the app
#   scripts/container.sh logs | down      follow logs / stop and remove the app
#   scripts/container.sh keyring [debian|ubuntu]   OS-vault + encrypted disk-store checks
#   scripts/container.sh e2e              Playwright browser tests against an isolated app
#   scripts/container.sh clean            remove every ctrlaltdek-* container, network and volume
#
# Environment:
#   DOCKER           container CLI (default "docker"; e.g. DOCKER="sudo -n docker")
#   CAD_BIND         host address for published ports (default 127.0.0.1; use 0.0.0.0 to expose on the LAN)
#   CAD_PORT         host port for "up" (default 7317); CAD_E2E_PORT for the e2e app (default 7318)
#   CAD_ALLOW_HOSTS  comma-separated extra Host values accepted by the app, e.g. "gaia:7317,192.168.1.5:7317"
set -euo pipefail
cd "$(dirname "$0")/.."

read -r -a DOCKER <<<"${DOCKER:-docker}"
BIND=${CAD_BIND:-127.0.0.1}
PORT=${CAD_PORT:-7317}
E2E_PORT=${CAD_E2E_PORT:-7318}
ALLOW=${CAD_ALLOW_HOSTS:-}
TAG=dev
VERSION=$(git describe --tags --always --dirty 2>/dev/null || echo 0.0.0-dev)
COMMIT=$(git rev-parse HEAD 2>/dev/null || true)
# mcr.microsoft.com/playwright:v1.66.1-noble (multi-arch index digest)
PW_IMAGE=mcr.microsoft.com/playwright:v1.66.1-noble@sha256:6e51ecafc37cbc4a35e851b5610767561f89e7f0de7d2e91032b74a24f854199
PAIR_SOCKET=/shared/pairing.sock

d() { "${DOCKER[@]}" "$@"; }

host_flags() {
  local port=$1
  local out=(--allow-host "127.0.0.1:$port" --allow-host "localhost:$port") h
  IFS=',' read -r -a extra <<<"$ALLOW"
  for h in "${extra[@]}"; do [ -n "$h" ] && out+=(--allow-host "$h"); done
  printf '%s\n' "${out[@]}"
}

build() {
  local target
  for target in "${@:-app keyring keyring-ubuntu}"; do
    for t in $target; do
      d build -f deploy/container/Dockerfile --target "$t" --build-arg VERSION="$VERSION" --build-arg COMMIT="$COMMIT" -t "ctrlaltdek-$t:$TAG" .
    done
  done
}

up() {
  build app
  d rm -f ctrlaltdek-dev >/dev/null 2>&1 || true
  local hf
  hf=$(host_flags "$PORT") || return 1
  mapfile -t hf <<<"$hf"
  d run -d --name ctrlaltdek-dev --restart unless-stopped \
    --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges \
    --tmpfs /shared:rw,noexec,nosuid,nodev,mode=0700,uid=10001 \
    -p "$BIND:$PORT:7317" \
    "ctrlaltdek-app:$TAG" serve --listen 0.0.0.0:7317 --allow-nonloopback "${hf[@]}" \
    --pairing-socket "$PAIR_SOCKET" >/dev/null
  for _ in $(seq 50); do
    if d exec ctrlaltdek-dev test -S "$PAIR_SOCKET" 2>/dev/null; then
      echo "ctrlaltdek-dev running: published on $BIND:$PORT (fixture mode, memory store)"
      token
      return
    fi
    sleep 0.2
  done
  echo "ctrlaltdek-dev did not start its pairing socket; check 'scripts/container.sh logs'" >&2
  return 1
}

token() {
  local args tok arg
  # Use the running container's actual host allowlist, including its published port.
  args=$(d inspect --format '{{range .Args}}{{println .}}{{end}}' ctrlaltdek-dev)
  if ! tok=$(d exec ctrlaltdek-dev ctrlaltdek pairing-token "$PAIR_SOCKET"); then
    echo "Could not issue a code. For a pre-upgrade container, run 'up' once with your original network settings." >&2
    return 1
  fi
  echo "Fresh pairing code (single use, 24 hours or until restart). Open ONE of these links:"
  while IFS= read -r arg; do
    if [ "$arg" = --allow-host ]; then
      IFS= read -r arg
      printf '  http://%s/#pair=%s\n' "$arg" "$tok"
    fi
  done <<<"$args"
  echo "Run 'scripts/container.sh token' again for another browser or if the link expires."
}

keyring() {
  local flavour=${1:-debian} target=keyring
  [ "$flavour" = ubuntu ] && target=keyring-ubuntu
  build "$target"
  d run --rm --name "ctrlaltdek-$target-check" --tmpfs /tmp:exec --security-opt no-new-privileges "ctrlaltdek-$target:$TAG"
}

e2e() {
  build app
  d rm -f ctrlaltdek-e2e-app >/dev/null 2>&1 || true
  d volume rm ctrlaltdek-e2e-shared >/dev/null 2>&1 || true
  d network inspect ctrlaltdek-e2e >/dev/null 2>&1 || d network create --internal ctrlaltdek-e2e >/dev/null
  d network inspect ctrlaltdek-pub >/dev/null 2>&1 || d network create ctrlaltdek-pub >/dev/null
  d volume create ctrlaltdek-e2e-shared >/dev/null
  local hf
  hf=$(host_flags "$E2E_PORT") || return 1
  mapfile -t hf <<<"$hf"
  d create --name ctrlaltdek-e2e-app --network ctrlaltdek-pub \
    --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges \
    -v ctrlaltdek-e2e-shared:/shared -p "$BIND:$E2E_PORT:7317" \
    "ctrlaltdek-app:$TAG" serve --listen 0.0.0.0:7317 --allow-nonloopback --allow-host cad-e2e:7317 "${hf[@]}" \
    --pairing-token-file /shared/token --log-level warn >/dev/null
  d network connect --alias cad-e2e ctrlaltdek-e2e ctrlaltdek-e2e-app
  d start ctrlaltdek-e2e-app >/dev/null
  echo "e2e app published on $BIND:$E2E_PORT; browser runner is on the internal network only"

  # Clear output from any interrupted earlier run (files may be owned by the container's root).
  d run --rm -v "$PWD/web/e2e:/e2e" "$PW_IMAGE" rm -rf /e2e/out
  mkdir -p web/e2e/out
  # Dependencies are installed with network access, then tests run on the internal network
  # so the browser can reach nothing except the app. (The alias avoids "app", an HSTS-preloaded TLD.)
  d run --rm --name ctrlaltdek-e2e-deps -v "$PWD/web/e2e:/e2e" -w /e2e "$PW_IMAGE" \
    sh -c "npm ci --no-audit --no-fund --loglevel=error && chown -R $(id -u):$(id -g) node_modules package-lock.json"
  local rc=0
  d run --rm --name ctrlaltdek-e2e-runner --network ctrlaltdek-e2e --shm-size 1g \
    -e CI=1 -e CAD_BASE_URL=http://cad-e2e:7317 -e CAD_E2E_OUT=/e2e/out \
    -v ctrlaltdek-e2e-shared:/shared:ro -v "$PWD/web/e2e:/e2e" -w /e2e "$PW_IMAGE" \
    sh -c "trap 'chown -R $(id -u):$(id -g) out' EXIT; npx playwright test ${E2E_ARGS:-}" || rc=$?
  d logs ctrlaltdek-e2e-app >web/e2e/out/app.log 2>&1 || true
  if [ "${KEEP:-0}" != 1 ]; then d rm -f ctrlaltdek-e2e-app >/dev/null; fi
  echo "e2e exit code $rc; report in web/e2e/out/report, app log in web/e2e/out/app.log"
  return $rc
}

clean() {
  d ps -a --format '{{.Names}}' | grep '^ctrlaltdek-' | xargs -r "${DOCKER[@]}" rm -f
  d network ls --format '{{.Name}}' | grep '^ctrlaltdek-' | xargs -r "${DOCKER[@]}" network rm
  d volume ls --format '{{.Name}}' | grep '^ctrlaltdek-' | xargs -r "${DOCKER[@]}" volume rm
}

cmd=${1:-help}
shift || true
case "$cmd" in
  build) build "$@" ;;
  up) up ;;
  token) token ;;
  logs) d logs -f ctrlaltdek-dev ;;
  down) d rm -f ctrlaltdek-dev ;;
  keyring) keyring "$@" ;;
  e2e) e2e ;;
  clean) clean ;;
  *) sed -n '2,20p' "$0"; exit 2 ;;
esac
