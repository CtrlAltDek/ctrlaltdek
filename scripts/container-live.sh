#!/usr/bin/env bash
# Operator-assisted, persistent live-profile container. This script never
# creates a network or starts a detached/restarting service.
set -euo pipefail
cd "$(dirname "$0")/.."

read -r -a DOCKER <<<"${DOCKER:-sudo docker}"
IMAGE=ctrlaltdek-app:dev
VOLUME=cad-live-data
RUNTIME_DIR=/var/lib/ctrlaltdek
NETWORK=${CAD_LIVE_NETWORK:-}
HOST_BIND=${CAD_LIVE_BIND:-127.0.0.1}
TLS_CERT=${CAD_LIVE_TLS_CERT:-}
TLS_KEY=${CAD_LIVE_TLS_KEY:-}

d() { "${DOCKER[@]}" "$@"; }

require_volume() {
  if ! d volume inspect "$VOLUME" >/dev/null 2>&1; then
    echo "Persistent volume '$VOLUME' is missing; run '$0 init' first." >&2
    return 1
  fi
}

require_network() {
  if [ -z "$NETWORK" ]; then
    echo "Set CAD_LIVE_NETWORK to an existing operator-managed network." >&2
    return 1
  fi
  d network inspect "$NETWORK" >/dev/null
}

require_safe_bind() {
  if [[ "$HOST_BIND" != "127.0.0.1" ]]; then
    if ! awk -v ip="$HOST_BIND" 'BEGIN {
      if (split(ip, o, ".") != 4) exit 1
      for (i=1; i<=4; i++) if (o[i] !~ /^[0-9]+$/ || o[i] > 255) exit 1
      exit !(o[1] == 10 || (o[1] == 172 && o[2] >= 16 && o[2] <= 31) || (o[1] == 192 && o[2] == 168))
    }'; then
      echo "CAD_LIVE_BIND must be 127.0.0.1 or one exact private IPv4 address; wildcard and WAN binds are refused." >&2
      return 1
    fi
    if ! ip -4 -o address show | awk -v wanted="$HOST_BIND" '{ split($4, cidr, "/"); if (cidr[1] == wanted) found=1 } END { exit !found }'; then
      echo "CAD_LIVE_BIND must be an IPv4 address assigned to this host." >&2
      return 1
    fi
  fi
  if [[ -z "$TLS_CERT" || -z "$TLS_KEY" ]]; then
    echo "Live containers require HTTPS, including loopback publication; set both CAD_LIVE_TLS_CERT and CAD_LIVE_TLS_KEY." >&2
    return 1
  fi
  if [[ "$TLS_CERT" != /* || "$TLS_KEY" != /* || "$TLS_CERT" == *,* || "$TLS_KEY" == *,* || ! -f "$TLS_CERT" || ! -f "$TLS_KEY" ]]; then
    echo "TLS certificate and key must be existing absolute file paths without commas." >&2
    return 1
  fi
  if [[ "$(stat -c '%u:%a' "$TLS_CERT")" != "10001:444" || "$(stat -c '%u:%a' "$TLS_KEY")" != "10001:400" ]]; then
    echo "TLS files must be owned by uid 10001 with modes 0444 (certificate) and 0400 (key)." >&2
    return 1
  fi
}

run_local() {
  d run --rm --interactive --tty \
    --network none --read-only \
    --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m,mode=1777 \
    --cap-drop ALL --security-opt no-new-privileges:true --pids-limit 128 \
    --mount "type=volume,source=$VOLUME,target=$RUNTIME_DIR" \
    "$IMAGE" "$@"
}

cmd=${1:-help}
shift || true
case "$cmd" in
  build)
    d build -f deploy/container/Dockerfile --target app -t "$IMAGE" .
    ;;
  init)
    d volume create "$VOLUME" >/dev/null
    run_local vault init --runtime-dir "$RUNTIME_DIR"
    ;;
  doctor)
    require_volume
    d run --rm --network none --read-only \
      --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m,mode=1777 \
      --cap-drop ALL --security-opt no-new-privileges:true --pids-limit 128 \
      --mount "type=volume,source=$VOLUME,target=$RUNTIME_DIR,readonly" \
      "$IMAGE" doctor --vault local --mode live --runtime-dir "$RUNTIME_DIR" "$@"
    ;;
  serve)
    require_safe_bind
    require_volume
    require_network
    DOCKER_SOURCE_ARGS=()
    APP_SOURCE_ARGS=()
    DOCKER_TLS_ARGS=(
      --mount "type=bind,source=$TLS_CERT,target=/home/cad/tls-cert.pem,readonly"
      --mount "type=bind,source=$TLS_KEY,target=/home/cad/tls-key.pem,readonly"
    )
    if [ -n "${CAD_HTTP_SOURCES:-}" ]; then
      if [[ "$CAD_HTTP_SOURCES" != /* || ! -f "$CAD_HTTP_SOURCES" ]]; then
        echo "CAD_HTTP_SOURCES must name an existing absolute file path." >&2
        exit 1
      fi
      DOCKER_SOURCE_ARGS=(--mount "type=bind,source=$CAD_HTTP_SOURCES,target=/home/cad/http-sources.json,readonly")
      APP_SOURCE_ARGS=(--http-sources /home/cad/http-sources.json)
    fi
    d run --rm --interactive --tty --name cad-live --network "$NETWORK" \
      --publish "$HOST_BIND:7317:7317" --read-only \
      --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m,mode=1777 \
      --cap-drop ALL --security-opt no-new-privileges:true --pids-limit 128 \
      --mount "type=volume,source=$VOLUME,target=$RUNTIME_DIR" \
      "${DOCKER_SOURCE_ARGS[@]}" \
      "${DOCKER_TLS_ARGS[@]}" \
      "$IMAGE" serve --mode live --store disk --vault local \
      --runtime-dir "$RUNTIME_DIR" --listen 0.0.0.0:7317 --allow-nonloopback \
      --allow-host "$HOST_BIND:7317" --tls-cert /home/cad/tls-cert.pem --tls-key /home/cad/tls-key.pem \
      "${APP_SOURCE_ARGS[@]}"
    ;;
  *)
    echo "Usage: $0 build|init|doctor|serve"
    echo "  init    create the persistent volume and initialize the live vault"
    echo "  doctor  inspect the locked live profile without starting the broker"
    echo "  serve   foreground run; requires CAD_LIVE_NETWORK and operator unlock"
    exit 2
    ;;
esac
