#!/bin/bash
# Safe, local emulation of a multi-stage intrusion, for testing PHIPS with ground truth.
#
#   attack/run_attack.sh prepare     once, any time BEFORE: creates the decoy "secret" files
#   attack/run_attack.sh run [NAME]  the attack; ~2-3 minutes; writes ~/phips-attacks/NAME/manifest.json
#
# Run it as your normal user (not root), with the collector service running, on a day you will
# use as a TEST day (not a training day). Then label it:
#   python3 attack/label_attack.py ~/phips-attacks/NAME/manifest.json /var/lib/phips/*.jsonl.gz
#
# What it does: starts a C2 server on 127.0.0.1, downloads a payload from it with curl, runs it
# (discovery, reading decoy secrets, a DISABLED autostart entry, exfiltration of a tar archive,
# beacons), then removes everything it created. No real malware, nothing leaves the machine.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
DECOY="$HOME/Documents/phips-decoy"

case "${1:-}" in
prepare)
  mkdir -p "$DECOY"
  printf 'aws_access_key_id = AKIAFAKEFAKEFAKE0000\naws_secret_access_key = fake/decoy/not/real\n' > "$DECOY/aws_credentials"
  printf 'vpn user: decoy\nvpn password: not-a-real-password\n' > "$DECOY/vpn.txt"
  echo "decoy files created in $DECOY (leave them there; the attack reads them)"
  exit 0 ;;
run) ;;
*) echo "usage: $0 prepare | run [NAME]"; exit 1 ;;
esac

[ "$(id -u)" -ne 0 ] || echo "warning: running as root; a user-level attack is more realistic"
[ -d "$DECOY" ] || { echo "run '$0 prepare' first (ideally a day before)"; exit 1; }
command -v curl >/dev/null || { echo "curl is needed"; exit 1; }

NAME="${2:-attack-$(date -u +%Y%m%d-%H%M%S)}"
OUT="$HOME/phips-attacks/$NAME"
mkdir -p "$OUT"
PORT=$((20000 + RANDOM % 20000))
C2="127.0.0.1:$PORT"
WORK=$(mktemp -d /tmp/.X11-cache.XXXXXX)   # hidden-looking staging dir, like real droppers
trap 'rm -rf "$WORK"' EXIT

read -r BOOT_ID < /proc/sys/kernel/random/boot_id
START_NS=$(date +%s%N)

# The attack runs as a separate process (stage1.sh). Its identity (boot id, pid, start time) is
# recorded: every process of the attack descends from it, which is how label_attack.py finds them.
# This script's own bookkeeping (date, mkdir, the manifest) stays outside the attack.
echo "[$(date +%T)] attack started (download, execution, discovery, collection, persistence, exfiltration, beacons)"
"$HERE/stage1.sh" "$PORT" "$WORK" "$HERE" &
ATTACK_PID=$!
START_TICKS=$(awk '{sub(/.*\) /, ""); print $20}' /proc/$ATTACK_PID/stat)
wait $ATTACK_PID
END_NS=$(date +%s%N)
echo "[$(date +%T)] attack finished"

cat > "$OUT/manifest.json" <<JSON
{"name": "$NAME", "boot_id": "$BOOT_ID", "root_pid": $ATTACK_PID, "root_start_ticks": $START_TICKS,
 "start_ns": $START_NS, "end_ns": $END_NS, "c2": "$C2", "user": "$(id -un)"}
JSON
echo "manifest: $OUT/manifest.json"
echo "label it after the collector has written it out (a minute later):"
echo "  sudo python3 $HERE/label_attack.py $OUT/manifest.json /var/lib/phips/*.jsonl.gz"
