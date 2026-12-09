"""Local, synthetic cost of an unchanged custom policy on the supervisor's five-second check."""
import argparse
import gc
import json
from pathlib import Path
import statistics
import tempfile
import time

from bench_trace import ROOT, load


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--compare", type=Path)
    ap.add_argument("--repeat", type=int, default=11)
    args = ap.parse_args()
    if not 3 <= args.repeat <= 25:
        ap.error("use 3..25 rounds")
    modules = {"current": load(ROOT / "management.py")}
    if args.compare:
        modules["baseline"] = load(args.compare)
    m = modules["current"]
    out = []
    with tempfile.TemporaryDirectory() as d:
        for count, size in ((85, 1), (85, 32), (100, 240)):
            policy = {"final": "omhy", "rules": [
                {"domain_suffix": [f"service-{i}-{j}.example.invalid" for j in range(size)],
                 "action": "route", "outbound": "omhy"} for i in range(count)]}
            encoded = m.encode({"current": policy})
            (Path(d) / "policy.json").write_bytes(encoded)
            expected = m.digest(policy)[:16]
            variants = {}
            for label, lib in modules.items():
                profile = lib.Profile(d, d, d)
                getter = getattr(profile, "poll_policy_revision", None)
                if getter is None:
                    getter = lambda lib=lib,p=profile: lib.digest(p.policy())[:16]
                if getter() != expected:  # warm; cold first check always validates
                    raise RuntimeError("unexpected warm-up revision")
                variants[label] = getter
            samples = {label: [] for label in variants}
            for i in range(args.repeat):
                order = list(variants) if not i % 2 else list(reversed(variants))
                for label in order:
                    gc.collect()
                    start = time.process_time_ns()
                    revision = variants[label]()
                    elapsed = time.process_time_ns() - start
                    if revision != expected:
                        raise RuntimeError("revision mismatch")
                    samples[label].append(round(elapsed / 1e6, 4))
            out.append({"file_bytes": len(encoded), "ms_process_cpu_per_check": {
                label: {"median": round(statistics.median(vals), 4), "samples": vals} for label, vals in samples.items()}})
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
