#!/bin/sh
# OS-vault and encrypted disk-store checks. Runs inside the keyring test container
# (deploy/container/Dockerfile target "keyring"), which provides a private D-Bus
# session and an ephemeral, unlocked GNOME Keyring. Never run this against a
# personal keyring.
set -eu

[ -n "${DBUS_SESSION_BUS_ADDRESS:-}" ] || { echo "no D-Bus session; run via the keyring container" >&2; exit 2; }

say() { printf '\n== %s\n' "$*"; }
BIN=/tmp/cad-bin/ctrlaltdek
RUN="$HOME/cad-runtime"
TOK="$HOME/token"
PORT=7317
B="http://127.0.0.1:$PORT"
SENTINEL="SENTINEL-$(od -An -N6 -tx1 /dev/urandom | tr -d ' \n')"
PID=

cleanup() { [ -n "$PID" ] && kill "$PID" 2>/dev/null || true; }
trap cleanup EXIT

say "platform"
. /etc/os-release && echo "$PRETTY_NAME $(uname -m) $(go version)"

say "build"
mkdir -p /tmp/cad-bin
CGO_ENABLED=0 go build -trimpath -o "$BIN" ./cmd/ctrlaltdek
"$BIN" version

say "doctor (expects Secret Service available)"
"$BIN" doctor | tee /tmp/doctor.txt
grep -q "OS credential store : .*secret-service — available" /tmp/doctor.txt

say "OS vault and store tests against the real Secret Service"
CAD_TEST_OS_VAULT=1 go test -count=1 ./internal/vault/ ./internal/store/

start() {
  rm -f "$TOK"
  "$BIN" serve --store disk --vault os --runtime-dir "$RUN" --pairing-token-file "$TOK" --listen "127.0.0.1:$PORT" >/tmp/serve.log 2>&1 &
  PID=$!
  i=0
  until [ -s "$TOK" ] && curl -fsS "$B/healthz" >/dev/null 2>&1; do
    i=$((i + 1))
    if [ $i -gt 100 ] || ! kill -0 "$PID" 2>/dev/null; then cat /tmp/serve.log; return 1; fi
    sleep 0.1
  done
  head -3 /tmp/serve.log
}
stop() { kill "$PID"; wait "$PID" 2>/dev/null || true; PID=; }
pair() {
  rm -f /tmp/jar
  curl -fsS -c /tmp/jar -H "Origin: $B" -H 'Content-Type: application/json' -d "{\"token\":\"$(cat "$TOK")\"}" "$B/v1/session/pair" |
    sed -n 's/.*"csrf":"\([0-9a-f]*\)".*/\1/p'
}

say "disk store: first start creates an encrypted store and a root key in the keyring"
start
CSRF=$(pair)
curl -fsS -b /tmp/jar -H "Origin: $B" -H 'Content-Type: application/json' -H "X-CAD-CSRF: $CSRF" \
  -d "{\"workspaceId\":\"personal\",\"view\":{\"id\":\"persisted\",\"title\":\"$SENTINEL\",\"lifetime\":\"persistent\",\"columns\":[{\"id\":\"c\",\"title\":\"$SENTINEL col\",\"renderer\":\"list\",\"sourceIds\":[\"forge-prs\"],\"query\":{},\"width\":\"normal\"}]}}" \
  "$B/v1/view/create" >/dev/null
echo "created view with sentinel title"
stop
ls -la "$RUN"

say "clean shutdown leaves no write-ahead log behind"
for f in "$RUN"/*-wal; do
  [ -e "$f" ] || continue
  if [ -s "$f" ]; then echo "FAIL: $f still holds $(wc -c <"$f") bytes after shutdown" >&2; exit 1; fi
done
echo "ok: no non-empty WAL files"

say "no plaintext sentinel in runtime files"
if grep -rl "$SENTINEL" "$RUN"; then echo "FAIL: plaintext sentinel found on disk" >&2; exit 1; fi
echo "ok: sentinel absent from $(find "$RUN" -type f | wc -l) files"

say "keyring holds the root key entry (value not printed)"
INSTALL=$(sed -n 's/.*"installId": *"\([^"]*\)".*/\1/p' "$RUN/install.json")
[ -n "$INSTALL" ] || { echo "no installId in install.json" >&2; exit 1; }
secret-tool search --all service ctrlaltdek 2>&1 | grep -E '^(label|attribute\.)' | grep -v secret || true
secret-tool lookup service ctrlaltdek username "root/$INSTALL" >/dev/null && echo "ok: root key present for install $INSTALL"

say "restart: view persists and decrypts"
start
pair >/dev/null
curl -fsS -b /tmp/jar "$B/v1/read/snapshot?workspace=personal" | grep -q "$SENTINEL" && echo "ok: view restored after restart"
stop

say "fail closed when the root key is missing"
secret-tool clear service ctrlaltdek username "root/$INSTALL"
if "$BIN" serve --store disk --vault os --runtime-dir "$RUN" --listen "127.0.0.1:$PORT" >/tmp/serve2.log 2>&1; then
  echo "FAIL: started without its root key" >&2
  exit 1
fi
cat /tmp/serve2.log
grep -qi "root key" /tmp/serve2.log && echo "ok: refused to start without the root key"

say "keyring checks passed"
