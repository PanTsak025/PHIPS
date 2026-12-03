"""
The provenance-graph rules of PHIPS, in ONE place.

graph_builder.py (NetworkX graph), adapters/to_pidsmaker.py (PIDSMaker/Orthrus database) and
attack/label_attack.py (ground truth) all turn collector events into nodes and edges through the
Translator below, so they can never disagree on what a node is. That matters: ground truth lists
node UUIDs, and a UUID computed differently by the labeller and by the adapter would silently
match nothing.

Nodes (and what makes two events refer to the SAME node):
    process  (boot_id, pid, start_ticks)   pid reuse gives a new node
    file     (dev, ino, gen)               survives rename / mv
             /proc/<pid>/... files are keyed by their normalised path /proc/[pid]/...
    socket   (remote ip, service port, protocol)

Edges follow the flow of information (same directions as Orthrus / DARPA CDM):
    clone    parent  -> child          exec     file    -> process
    open     file    -> process        read     file    -> process
    write    process -> file           connect  process -> socket
    send     process -> socket         recv     socket  -> process
    accept   socket  -> process
"""
import gzip
import json
import re
import sys
import uuid
from collections import OrderedDict

MIN_SCHEMA = 3

# Fixed namespace: the same node always gets the same UUID, in every tool and on every run.
PHIPS_NAMESPACE = uuid.UUID("5f0c1d2e-8a4b-4c3d-9e7f-50484950530a")

EDGE_TYPES = ["clone", "exec", "open", "read", "write", "connect", "accept", "send", "recv"]

_PROC_PID = re.compile(r"^/proc/\d+(/task/\d+)?(?=/|$)")


def normalize_proc(path):
    """/proc/1234/stat -> /proc/[pid]/stat ; /proc/1/task/2/status -> /proc/[pid]/task/[tid]/status.
    ps/top read these for EVERY process each time they run; as separate nodes they flooded the
    graph (~18,000 throwaway file nodes in 22 minutes of the first trial)."""
    return _PROC_PID.sub(lambda m: "/proc/[pid]" + ("/task/[tid]" if m.group(1) else ""), path)


def node_uuid(key):
    """Deterministic UUID of a node key, e.g. ('process', boot_id, 4101, 132726)."""
    return str(uuid.uuid5(PHIPS_NAMESPACE, "|".join(str(k) for k in key)))


def read_events(path, on_problem=None):
    """Yield the events of one capture file (.jsonl or .jsonl.gz).

    Tolerates what real collection produces: a gzip file cut short (collector killed, power loss,
    or still being written) and a half-written last line. `on_problem(message)` is told about it.
    """
    report = on_problem or (lambda msg: print(msg, file=sys.stderr))
    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, "rt") as f:
        n = 0
        try:
            for n, line in enumerate(f, 1):
                line = line.strip()
                if not line:
                    continue
                try:
                    yield json.loads(line)
                except json.JSONDecodeError as err:
                    report(f"{path}:{n}: skipping unreadable line ({err})")
        except EOFError:
            report(f"{path}: ends abruptly after line {n}; using the events before the cut")


class Translator:
    """Turns collector events into graph records.

    feed(event) returns a list of records:
        ("node", key, node_type, attrs)        a node exists / its attributes changed (latest wins)
        ("edge", src_key, dst_key, edge_type, ts_ns)
        ("exit", key, attrs)                   a process ended (attrs: exit_ts_ns, exit_code, ...)

    Memory stays bounded over weeks of data: it only remembers the processes still running
    (for fork inheritance) and a bounded cache of recently announced nodes.
    """

    def __init__(self, announce_cache=2_000_000):
        self.boot_id = None
        self.meta = []
        self.skipped = {"udp_probe": 0, "unknown_event": 0}
        self._live = {}                 # running process key -> {"exe", "cmdline"}
        self._announced = OrderedDict() # LRU of node keys already announced
        self._cache_size = announce_cache

    # ------------------------------------------------------------------ keys
    def process_key(self, pid, start_ticks):
        return ("process", self.boot_id, pid, start_ticks)

    @staticmethod
    def file_key(e):
        if e["filename"].startswith("/proc/"):
            # procfs inodes are invented per process: identify these by normalised path
            return ("file", "proc", normalize_proc(e["filename"]))
        return ("file", e["dev"], e["ino"], e["gen"])

    @staticmethod
    def socket_key(e):
        # The "service" port identifies the conversation: 443 for a browser talking to a web
        # server, 22 for clients of our sshd. The other side's port is random (ephemeral).
        lport, rport = e.get("lport", 0), e.get("rport", 0)
        port = lport if (lport and lport < rport) else rport
        return ("socket", e["raddr"], port, e.get("proto", ""))

    # ------------------------------------------------------------------ helpers
    def _announce(self, out, key, node_type, attrs, force=False, fingerprint=True):
        """Emit a node record the first time a node is seen, when its fingerprint changed
        (a file's name after a rename), or when forced (a process's program after exec)."""
        if not force and self._announced.get(key) == fingerprint:
            self._announced.move_to_end(key)
            return
        self._announced[key] = fingerprint
        self._announced.move_to_end(key)
        if len(self._announced) > self._cache_size:
            self._announced.popitem(last=False)
        out.append(("node", key, node_type, attrs))

    def _process(self, out, pid, start_ticks, comm, e=None):
        key = self.process_key(pid, start_ticks)
        attrs = {"pid": pid, "comm": comm or ""}
        if e is not None:
            attrs.update(uid=e.get("uid"), euid=e.get("euid"))
        live = self._live.get(key)
        if live:
            attrs.update(exe=live["exe"], cmdline=live["cmdline"])
        self._announce(out, key, "process", attrs)
        return key

    def _file(self, out, e):
        key = self.file_key(e)
        if key[1] == "proc":
            attrs = {"path": key[2], "kind": "proc"}
        else:
            attrs = {"path": e["filename"], "kind": e.get("kind", "file")}
        # a renamed inode: the new name differs from the announced one, so it is announced again
        # and its label becomes the newest name
        self._announce(out, key, "file", attrs, fingerprint=attrs["path"])
        return key

    def _socket(self, out, e):
        key = self.socket_key(e)
        attrs = {"remote_addr": e["raddr"], "port": key[2], "proto": key[3],
                 "local_addr": e.get("laddr", ""), "local_port": e.get("lport", 0)}
        self._announce(out, key, "socket", attrs)
        return key

    # ------------------------------------------------------------------ main entry
    def feed(self, e):
        out = []
        t = e["type"]

        if t == "META":
            if e.get("schema_version", 0) < MIN_SCHEMA:
                raise SystemExit(f"capture schema v{e.get('schema_version')} is too old: "
                                 f"re-record it with collector v{MIN_SCHEMA}")
            if e["boot_id"] != self.boot_id:
                self._live.clear()  # new boot: no process of the previous boot is running
            self.boot_id = e["boot_id"]
            self.meta.append(e)
            return out

        if self.boot_id is None:
            raise SystemExit("no META header before the first event: not a collector v3 capture "
                             "(the old testsession*.jsonl / overnight.jsonl files are v1)")

        if t == "PROC":
            # snapshot of a process already running when the file started
            key = self.process_key(e["pid"], e["start_ticks"])
            self._live[key] = {"exe": e["filename"], "cmdline": e["args"]}
            self._announce(out, key, "process",
                           {"pid": e["pid"], "comm": e["comm"], "exe": e["filename"],
                            "cmdline": e["args"], "uid": e["uid"], "euid": e["euid"]}, force=True)
            return out

        ts = e["ts_ns"]

        if t == "CLONE":
            parent = self._process(out, e["ppid"], e["parent_start_ticks"], e["comm"])
            child = self.process_key(e["pid"], e["start_ticks"])
            # fork() copies the parent: until it calls exec, the child runs the same program
            inherited = self._live.get(parent, {"exe": "", "cmdline": ""})
            self._live[child] = dict(inherited)
            self._announce(out, child, "process",
                           {"pid": e["pid"], "comm": e["comm"], "exe": inherited["exe"],
                            "cmdline": inherited["cmdline"], "uid": e["uid"], "euid": e["euid"],
                            "born_in_capture": True}, force=True)
            out.append(("edge", parent, child, "clone", ts))
            return out

        subject = self._process(out, e["pid"], e["start_ticks"], e.get("comm"), e)

        if t == "EXEC":
            self._live[subject] = {"exe": e["filename"], "cmdline": e["args"]}
            self._announce(out, subject, "process",
                           {"pid": e["pid"], "comm": e["comm"], "exe": e["filename"],
                            "cmdline": e["args"], "uid": e["uid"], "euid": e["euid"]}, force=True)
            out.append(("edge", self._file(out, e), subject, "exec", ts))
        elif t == "OPEN":
            out.append(("edge", self._file(out, e), subject, "open", ts))
        elif t == "READ":
            out.append(("edge", self._file(out, e), subject, "read", ts))
        elif t == "WRITE":
            out.append(("edge", subject, self._file(out, e), "write", ts))
        elif t == "CONNECT":
            if e["rport"] == 0:
                # UDP connect() to port 0: glibc probing which source address it would use
                # during a name lookup. No traffic, so no edge (it stays in the raw capture).
                self.skipped["udp_probe"] += 1
            else:
                out.append(("edge", subject, self._socket(out, e), "connect", ts))
        elif t == "SEND":
            out.append(("edge", subject, self._socket(out, e), "send", ts))
        elif t == "RECV":
            out.append(("edge", self._socket(out, e), subject, "recv", ts))
        elif t == "ACCEPT":
            out.append(("edge", self._socket(out, e), subject, "accept", ts))
        elif t == "EXIT":
            self._live.pop(subject, None)
            out.append(("exit", subject, {"exit_ts_ns": ts, "exit_code": e.get("exit_code"),
                                          "exit_signal": e.get("signal")}))
        else:
            self.skipped["unknown_event"] += 1
        return out
