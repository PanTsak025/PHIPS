"""TEST UTILITY: move a capture to another day, as if recorded then (for multi-day pipeline tests
built from short captures). Never use it on real data.

    python3 tests/shift_capture.py IN.jsonl.gz OUT.jsonl.gz --to 2026-11-04 [--manifest IN OUT]

Shifts every timestamp so the capture starts on that UTC date (same time of day), and gives it a
new boot_id (as if the machine rebooted), so processes of different "days" never collide.
--manifest shifts an attack manifest the same way, so its ground truth matches.
"""
import argparse
import gzip
import json
import uuid
from datetime import datetime, timezone

ap = argparse.ArgumentParser()
ap.add_argument("inp")
ap.add_argument("out")
ap.add_argument("--to", required=True)
ap.add_argument("--manifest", nargs=2)
a = ap.parse_args()

opener = lambda p, m: gzip.open(p, m) if p.endswith(".gz") else open(p, m)  # noqa: E731
lines = [json.loads(l) for l in opener(a.inp, "rt") if l.strip()]
first = lines[0]["ts_ns"]
start = datetime.fromtimestamp(first / 1e9, timezone.utc)
target = datetime.strptime(a.to, "%Y-%m-%d").replace(
    hour=start.hour, minute=start.minute, second=start.second, tzinfo=timezone.utc)
delta = int(target.timestamp() * 1e9) - (first - first % 1_000_000_000)
old_boot = lines[0]["boot_id"]
new_boot = str(uuid.uuid5(uuid.NAMESPACE_OID, old_boot + a.to))
with opener(a.out, "wt") as f:
    for e in lines:
        e["ts_ns"] += delta
        if e["type"] == "META":
            e["boot_id"] = new_boot
        f.write(json.dumps(e) + "\n")
if a.manifest:
    m = json.load(open(a.manifest[0]))
    assert m["boot_id"] == old_boot, "manifest is from another boot than the capture"
    m.update(boot_id=new_boot, start_ns=m["start_ns"] + delta, end_ns=m["end_ns"] + delta)
    json.dump(m, open(a.manifest[1], "w"))
print(f"{a.inp} -> {a.out}: shifted by {delta / 86400e9:+.2f} days, boot_id {new_boot}")
