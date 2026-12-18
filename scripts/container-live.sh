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
    require_volume
    require_network
    DOCKER_SOURCE_ARGS=()
    APP_SOURCE_ARGS=()
    if [ -n "${CAD_HTTP_SOURCES:-}" ]; then
      if [[ "$CAD_HTTP_SOURCES" != /* || ! -f "$CAD_HTTP_SOURCES" ]]; then
        echo "CAD_HTTP_SOURCES must name an existing absolute file path." >&2
        exit 1
      fi
      DOCKER_SOURCE_ARGS=(--mount "type=bind,source=$CAD_HTTP_SOURCES,target=/home/cad/http-sources.json,readonly")
      APP_SOURCE_ARGS=(--http-sources /home/cad/http-sources.json)
    fi
    d run --rm --interactive --tty --name cad-live --network "$NETWORK" \
      --publish 127.0.0.1:7317:7317 --read-only \
      --tmpfs /tmp:rw,noexec,nosuid,nodev,size=16m,mode=1777 \
      --cap-drop ALL --security-opt no-new-privileges:true --pids-limit 128 \
      --mount "type=volume,source=$VOLUME,target=$RUNTIME_DIR" \
      "${DOCKER_SOURCE_ARGS[@]}" \
      "$IMAGE" serve --mode live --store disk --vault local \
      --runtime-dir "$RUNTIME_DIR" --listen 0.0.0.0:7317 --allow-nonloopback "${APP_SOURCE_ARGS[@]}"
    ;;
  *)
    echo "Usage: $0 build|init|doctor|serve"
    echo "  init    create the persistent volume and initialize the live vault"
    echo "  doctor  inspect the locked live profile without starting the broker"
    echo "  serve   foreground run; requires CAD_LIVE_NETWORK and operator unlock"
    exit 2
    ;;
esac
