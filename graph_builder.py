"""
Build a provenance graph (NetworkX) from PHIPS collector captures (schema v3).

    python3 graph_builder.py capture.jsonl [more.jsonl.gz ...]

The rules (what a node is, which way edges point) live in provenance.py, shared with the
PIDSMaker adapter and the ground-truth labeller. See that file for the full description.

So "curl downloads x.sh, sh runs it" is the directed path
    socket(203.0.113.7:80) -recv-> curl -write-> x.sh -read-> sh
"""
import sys
from collections import Counter

import networkx as nx

from provenance import Translator, normalize_proc, read_events  # noqa: F401 (re-exported)


class GraphBuilder:
    def __init__(self):
        self.graph = nx.MultiDiGraph()
        self.translator = Translator()
        self.stats = Counter()

    @property
    def meta(self):
        return self.translator.meta

    def process_event(self, e):
        for rec in self.translator.feed(e):
            kind = rec[0]
            if kind == "node":
                _, key, node_type, attrs = rec
                if key in self.graph:
                    # keep earlier values where the new record has none (e.g. comm-only updates)
                    node = self.graph.nodes[key]
                    node.update({k: v for k, v in attrs.items() if v not in (None, "") or k not in node})
                else:
                    defaults = {"exe": "", "cmdline": "", "born_in_capture": False} \
                        if node_type == "process" else {}
                    self.graph.add_node(key, node_type=node_type, **{**defaults, **attrs})
            elif kind == "edge":
                _, src, dst, edge_type, ts = rec
                self.graph.add_edge(src, dst, edge_type=edge_type, ts_ns=ts)
                self.stats[edge_type] += 1
            elif kind == "exit":
                _, key, attrs = rec
                self.graph.nodes[key].update(attrs)

    def load_jsonl(self, path):
        for e in read_events(path):
            try:
                self.process_event(e)
            except KeyError as err:
                print(f"{path}: skipping event with missing field {err}", file=sys.stderr)

    # ------------------------------------------------------------------ report
    @staticmethod
    def label(attrs):
        t = attrs["node_type"]
        if t == "process":
            return attrs.get("exe") or attrs.get("comm", "?")
        if t == "file":
            return attrs.get("path", "?")
        return f"{attrs.get('remote_addr')}:{attrs.get('port')}/{attrs.get('proto')}"

    def summarize(self):
        types = Counter(a["node_type"] for _, a in self.graph.nodes(data=True))
        print(f"total nodes: {self.graph.number_of_nodes()}")
        for t, c in sorted(types.items()):
            print(f"  {t}: {c}")
        print(f"total edges: {self.graph.number_of_edges()}")
        for t, c in sorted(self.stats.items()):
            print(f"  {t}: {c}")
        print(f"UDP port-0 connect probes skipped (name lookups, no traffic): "
              f"{self.translator.skipped['udp_probe']}")

        procs = [(n, a) for n, a in self.graph.nodes(data=True) if a["node_type"] == "process"]
        no_label = sum(1 for _, a in procs if not a.get("exe"))
        print(f"processes without program path (comm only): {no_label}")
        print(f"processes with no edges: {sum(1 for n, _ in procs if self.graph.degree(n) == 0)}")

        print("\nmost active processes (edges in + out):")
        ranked = sorted(procs, key=lambda na: self.graph.degree(na[0]), reverse=True)
        for n, a in ranked[:10]:
            print(f"  pid={a['pid']:<8} edges={self.graph.degree(n):<7} {self.label(a)}")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        raise SystemExit(__doc__)
    gb = GraphBuilder()
    for p in sys.argv[1:]:
        gb.load_jsonl(p)
    gb.summarize()
