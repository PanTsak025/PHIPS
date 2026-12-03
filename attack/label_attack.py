"""
Ground truth for an attack played by attack/run_attack.sh, in PIDSMaker's format.

    sudo python3 attack/label_attack.py ~/phips-attacks/NAME/manifest.json /var/lib/phips/*.jsonl.gz

Writes next to the manifest:
    ground_truth.csv   one malicious node per line: node_uuid,label,type   (PIDSMaker's 3 columns)
    window.json        start/end of the attack (attack_to_time_window)
    labels.txt         the same nodes, readable: check them!

Which nodes are malicious (the usual convention for provenance ground truth, as in the DARPA
labels Orthrus is evaluated with):
  * every process of the attack: the script's process and everything it started (via CLONE)
  * every file or pipe those processes WROTE (payload copies, staging files, persistence entry)
  * files they read/opened/executed that NO benign process touched in these captures
    (the downloaded payload, the decoy secrets), excluding shared system paths
  * sockets they used that no benign process used (the C2), excluding shared ones (e.g. DNS)
Shared nodes (libc, /etc/passwd, /usr/bin/curl) are not labelled: benign activity uses them all
the time, and a detector flagging them would be flagging normal behaviour.
"""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from provenance import Translator, node_uuid, read_events  # noqa: E402

SYSTEM_PREFIXES = ("/usr/", "/lib", "/bin/", "/sbin/", "/etc/ld.so", "/proc/", "/sys/", "/dev/",
                   "/run/", "/var/cache/", "/var/lib/")
MARGIN_NS = 1_000_000_000  # events can be stamped slightly before START_NS / after END_NS


def main():
    if len(sys.argv) < 3:
        raise SystemExit(__doc__)
    manifest_path, captures = sys.argv[1], sys.argv[2:]
    with open(manifest_path) as f:
        m = json.load(f)
    lo, hi = m["start_ns"] - MARGIN_NS, m["end_ns"] + 60_000_000_000

    root = ("process", m["boot_id"], m["root_pid"], m["root_start_ticks"])
    attack_procs = {root}
    labels = {}             # node key -> (type, label)
    touched = {}            # object key -> set of edge types the attack used on it
    written = set()

    # ---------------- pass 1: the attack's process tree and what it touched ----------------
    tr = Translator()
    for path in captures:
        for e in read_events(path):
            for rec in tr.feed(e):
                if rec[0] == "node":
                    _, key, node_type, a = rec
                    if node_type == "process":
                        label = f"{a.get('exe') or a.get('comm', '')} {a.get('cmdline', '')}".strip()
                    elif node_type == "file":
                        label = a["path"]
                    else:
                        label = f"{a['remote_addr']}:{a['port']}/{a['proto']}"
                    if key in labels and node_type == "process" and not label:
                        continue
                    labels[key] = (node_type, label)
                    continue
                if rec[0] != "edge":
                    continue
                _, src, dst, etype, ts = rec
                if not (lo <= ts <= hi):
                    continue
                if etype == "clone" and src in attack_procs:
                    if ts >= m["start_ns"] - MARGIN_NS:  # only processes started by the attack
                        attack_procs.add(dst)
                elif src in attack_procs and dst[0] != "process":
                    touched.setdefault(dst, set()).add(etype)
                    if etype == "write":
                        written.add(dst)
                elif dst in attack_procs and src[0] != "process":
                    touched.setdefault(src, set()).add(etype)

    if len(attack_procs) == 1 and root not in labels:
        raise SystemExit("the attack's root process is not in these captures: wrong files, or the "
                         "collector was not running during the attack (check boot_id/time)")

    # ---------------- pass 2: which of those objects benign processes also used ----------------
    shared = set()
    tr = Translator()
    for path in captures:
        for e in read_events(path):
            for rec in tr.feed(e):
                if rec[0] != "edge":
                    continue
                _, src, dst, etype, ts = rec
                for proc, obj in ((src, dst), (dst, src)):
                    if proc[0] == "process" and proc not in attack_procs and obj in touched:
                        shared.add(obj)

    malicious = set(attack_procs)
    for obj, how in touched.items():
        ntype, label = labels.get(obj, ("file" if obj[0] == "file" else "socket", ""))
        if "/phips-attacks/" in label:
            continue  # the harness's own manifest, not part of the attack
        if obj in written and not label.startswith("/dev/"):
            malicious.add(obj)  # created/modified by the attack
        elif obj in shared:
            continue
        elif ntype == "file" and label.startswith(SYSTEM_PREFIXES):
            continue
        else:
            malicious.add(obj)  # attack-specific: payload, decoy secrets, C2 socket

    # ---------------- output ----------------
    out_dir = os.path.dirname(os.path.abspath(manifest_path))
    rows = sorted(malicious, key=lambda k: (k[0], labels.get(k, ("", ""))[1]))
    with open(os.path.join(out_dir, "ground_truth.csv"), "w") as f, \
            open(os.path.join(out_dir, "labels.txt"), "w") as txt:
        for key in rows:
            ntype, label = labels.get(key, (key[0], ""))
            ptype = {"process": "subject", "file": "file", "socket": "netflow"}[key[0]]
            f.write(f"{node_uuid(key)},\"{{'{ptype}': '{label.replace(chr(34), '')}'}}\",{ptype}\n")
            txt.write(f"{ptype:8} {label}\n")
    with open(os.path.join(out_dir, "window.json"), "w") as f:
        json.dump({"name": m["name"], "start_ns": m["start_ns"], "end_ns": m["end_ns"]}, f)

    kinds = {t: sum(1 for k in malicious if k[0] == t) for t in ("process", "file", "socket")}
    print(f"attack '{m['name']}': {len(malicious)} malicious nodes "
          f"({kinds['process']} processes, {kinds['file']} files, {kinds['socket']} sockets); "
          f"{len(shared)} shared nodes left out")
    print(f"wrote ground_truth.csv, window.json and labels.txt in {out_dir}")
    print("look at labels.txt: every line should be something the attack did")


if __name__ == "__main__":
    main()
