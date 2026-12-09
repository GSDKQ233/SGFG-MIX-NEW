"""Local, synthetic cost of SGFG's connection-evidence collector, not network latency.

Run: python desktop/windows/tests/bench_trace.py [--compare path/to/old-management.py]
No cores, socket I/O, private profiles, or disk snapshots are used.
"""
import argparse
import gc
import json
import os
from pathlib import Path
import statistics
import subprocess  # Import before temporarily supplying Windows-only import on Unix.
import sys
import time
import types
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


def load(path):
    module = types.ModuleType("sgfg_trace_perf")
    with patch.dict(sys.modules, {} if os.name == "nt" else {"msvcrt": types.ModuleType("msvcrt")}):
        exec(compile(path.read_bytes(), str(path), "exec"), module.__dict__)
    return module


def config(n):
    vals = [f"service-{i:03d}.example.invalid" for i in range(n)]
    return {"route": {"rules": [{}, {"action": "route", "outbound": "omhy", "domain_suffix": vals}]}}


def corpus(flows):
    rows = []
    for i in range(flows):
        start = f"INFO[0000] [{i} 1ms] "
        dest = f"service-{i % 16:03d}.example.invalid:443"
        rows.append(tuple(start + msg for msg in (
            f"inbound/mixed[apps]: inbound connection from 127.0.0.1:{45000 + i % 10000}",
            "inbound/mixed[apps]: inbound connection to " + dest,
            "router: found process: toy-browser.exe",
            "router: match[1] domain_suffix => route(omhy)",
            "outbound/socks[omhy]: outbound connection to " + dest,
            "connection closed",
        )))
    return rows


def exercise(mod, rows, n):
    trace = mod.Connections()
    trace.configure(config(n), False)
    t0 = time.process_time_ns()
    for flow in rows:
        for msg in flow:
            trace.accept(msg)
    elapsed = time.process_time_ns() - t0
    # Confirm this exercised attribution and kept the same capped public history.
    seq, hist = trace.snapshot()
    assert len(hist) == min(len(rows), 45)
    assert all(r["outbound"] == "omhy" and r["result"] == "连接已结束" and r["rule"].startswith("#1  domain_suffix  ")
               and r["process"] == "toy-browser.exe" and r["sourcePort"] for r in hist)
    return elapsed / 1e3 / len(rows)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--compare", type=Path, help="optional baseline management.py; alternates test order")
    p.add_argument("--flows", type=int, default=5000)
    p.add_argument("--repeat", type=int, default=9)
    a = p.parse_args()
    if not (100 <= a.flows <= 20000 and 3 <= a.repeat <= 25):
        p.error("use 100..20000 flows and 3..25 rounds")
    modules = {"current": load(ROOT / "management.py")}
    if a.compare:
        modules["baseline"] = load(a.compare)
    rows = corpus(a.flows)
    results = {}
    for n in (1, 16, 256):
        costs = {label: [] for label in modules}
        for mod in modules.values():
            exercise(mod, rows[:100], n)
        for i in range(a.repeat):
            order = list(modules) if i % 2 == 0 else list(reversed(modules))
            for name in order:
                gc.collect()
                costs[name].append(round(exercise(modules[name], rows, n), 4))
        results[str(n)] = {label: {"process_cpu_us_per_flow_median": round(statistics.median(samples), 4),
                                    "min": min(samples), "max": max(samples), "samples": samples}
                           for label, samples in costs.items()}
    print(json.dumps({"python": sys.version.split()[0], "flows_per_run": len(rows), "lines_per_flow": 6,
                      "rounds": a.repeat, "suffixes_per_selected_rule": results}, indent=2))


if __name__ == "__main__":
    main()
