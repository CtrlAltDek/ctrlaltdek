#!/usr/bin/env bash
# Installs the reviewed Apex trial manager units persistently (root only).
# The units are experimental and bound to dated /opt paths; review them first.
# Usage: install-trial-units.sh [--dry-run]
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
dry=0
[ "${1:-}" = "--dry-run" ] && dry=1
[ "$dry" = 1 ] || [ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
run() { if [ "$dry" = 1 ]; then echo "+ $*"; else "$@"; fi; }
for f in ctrlaltdek-apex-trial-manager.socket ctrlaltdek-apex-trial-manager@.service; do
	run install -m 0644 -o root -g root "$here/$f" "/etc/systemd/system/$f"
done
run install -m 0644 -o root -g root "$here/ctrlaltdek-apex-trial.tmpfiles.conf" /etc/tmpfiles.d/ctrlaltdek-apex-trial.conf
run install -d -m 0755 -o root -g root /etc/systemd/system/ctrlaltdek-apex-live.service.d
run install -m 0644 -o root -g root "$here/ctrlaltdek-apex-live.99-apex-trial.conf" /etc/systemd/system/ctrlaltdek-apex-live.service.d/99-apex-trial.conf
run systemd-tmpfiles --create /etc/tmpfiles.d/ctrlaltdek-apex-trial.conf
run systemctl daemon-reload
run systemctl enable ctrlaltdek-apex-trial-manager.socket
echo "installed; now remove the /run/systemd/system copies (manager units and live drop-in), then daemon-reload"
