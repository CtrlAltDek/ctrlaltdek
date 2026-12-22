#!/bin/bash
# Evidence helper for the experimental Apex Copilot trial. It observes and
# reports only; it never prints matched secret text, only file paths and counts.
# Usage (as root, on the Apex host):
#   apex-trial-evidence.sh sample-start <outdir>   # before one live submission
#   apex-trial-evidence.sh sample-stop  <outdir> <trial.json> [journal-since]
#   apex-trial-evidence.sh scan <since-timestamp> [extra-dir ...]
# Limits: a polling sampler (0.1 s) can miss short-lived sockets, and an
# unmatched pattern is not proof of absence. This is not a containment proof.
set -u
umask 077

cmd=${1:-}
case "$cmd" in
sample-start)
	out=${2:?outdir}
	mkdir -p "$out"
	(
		while :; do
			now=$(date +%s.%N)
			ss -H -tunap 2>/dev/null | sed "s/^/$now /"
			for p in /proc/[0-9]*; do
				pid=${p#/proc/}
				comm=$(cat "$p/comm" 2>/dev/null) || continue
				cg=$(cat "$p/cgroup" 2>/dev/null | head -1)
				ns=$(readlink "$p/ns/net" 2>/dev/null)
				echo "P $now $pid $comm $cg $ns"
			done >>"$out/procs.log"
			sleep 0.1
		done >>"$out/sockets.log"
	) &
	echo $! >"$out/sampler.pid"
	echo "sampler started: $(cat "$out/sampler.pid")"
	;;
sample-stop)
	out=${2:?outdir}
	cfg=${3:?trial.json}
	since=${4:-}
	[ -f "$out/sampler.pid" ] && kill "$(cat "$out/sampler.pid")" 2>/dev/null
	echo "== trial processes seen (name, transient/unit cgroup class, network namespace differs from host)"
	host_ns=$(readlink /proc/1/ns/net)
	awk -v h="$host_ns" '$1=="P" && ($4 ~ /^(ctrlaltdek|copilot|node|apex-|provider-|\(sd-)/ || $5 ~ /ctrlaltdek|run-/) {
		cls = ($NF==h) ? "host-netns" : "private-netns"; sub(/.*\//, "", $5); print $4, $5, cls}' "$out/procs.log" | sort | uniq -c | sort -rn | head -20
	echo "== resolved addresses of approved destinations"
	allowed=$(mktemp)
	python3 - "$cfg" <<'E' | while read -r h; do getent ahosts "$h" | awk '{print $1}'; done | sort -u >"$allowed"
import json, sys
for d in json.load(open(sys.argv[1]))["destinations"]:
    print(d.rsplit(":", 1)[0])
E
	wc -l <"$allowed"
	echo "== remote peers seen for ctrlaltdek/node/copilot processes, not in allowed set"
	grep -E 'ctrlaltdek|node|copilot|adapter|supervisor' "$out/sockets.log" |
		awk '$3=="ESTAB" || $3=="SYN-SENT" {print $6, $7}' | grep -Ev ':(443|8443) ' | awk '{print $2}' | sed -E 's/:[0-9]+$//; s/^\[//; s/\]$//' | sort -u |
		grep -vxFf "$allowed" | grep -Ev '^(127\.|::1$|\*$|0\.0\.0\.0$|\[::\]$|::$)' || echo "(none)"
	if [ -n "$since" ]; then
		echo "== broker peers with no matching egress log line since $since (needs a build with internal/egress)"
		journalctl -u ctrlaltdek-apex-live.service --since "$since" --no-pager -o cat 2>/dev/null |
			grep ' egress purpose=' | sed -nE 's/.*remote=\[?([0-9a-fA-F.:]+)\]?:[0-9]+.*/\1/p' | sort -u >"$out/egress-peers.txt"
		echo "egress log peers: $(wc -l <"$out/egress-peers.txt")"
		grep -E 'ctrlaltdek' "$out/sockets.log" | awk '$3=="ESTAB" || $3=="SYN-SENT" {print $6, $7}' | grep -Ev ':(443|8443) ' |
			awk '{print $2}' | sed -E 's/:[0-9]+$//; s/^\[//; s/\]$//' | sort -u | grep -vxFf "$out/egress-peers.txt" || echo "(none)"
	fi
	echo "== distinct ESTAB/SYN remote ports for those processes"
	grep -E 'ctrlaltdek|node|copilot|adapter|supervisor' "$out/sockets.log" |
		awk '$3=="ESTAB" || $3=="SYN-SENT" {print $6, $7}' | grep -Ev ':(443|8443) ' | awk '{print $2}' | sed -E 's/.*:([0-9]+)$/\1/' | sort | uniq -c | sort -rn | head
	rm -f "$allowed"
	;;
scan)
	since=${2:?since}
	shift 2
	pat='(gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,}|[Bb]earer [A-Za-z0-9._-]{30,})'
	dirs=(/run/ctrlaltdek-apex-live /run/ctrlaltdek-apex-trial-workers /tmp /var/tmp
		/home/deks/.local/share/ctrlaltdek-apex-live /opt/ctrlaltdek-apex-sourcebound-20261221
		/opt/ctrlaltdek-apex-trial-20261221 /var/lib/systemd/coredump "$@")
	echo "== file scan (paths and counts only)"
	for d in "${dirs[@]}"; do
		[ -e "$d" ] || continue
		grep -rIlE --binary-files=without-match "$pat" "$d" 2>/dev/null | sed 's/^/MATCH file: /'
	done
	echo "== journal scan since $since"
	n=$(journalctl --since "$since" --no-pager -o cat 2>/dev/null | grep -cE "$pat")
	echo "journal lines matching token patterns: $n"
	echo "== unexpected leftovers"
	systemctl list-units --all --no-legend 'run-*' 'ctrlaltdek-apex-trial*' 2>/dev/null | head
	find /run/ctrlaltdek-apex-trial-workers -mindepth 1 2>/dev/null | head
	;;
*)
	echo "usage: $0 sample-start|sample-stop|scan" >&2
	exit 2
	;;
esac
