#!/usr/bin/env python3
"""Measure rule-deployment latency on the real pfSense Snort instance.

Each trial generates a line-command rule for an unused test port (5099),
deploys it with ``PfSenseDeployer`` (merge, snort -T, SIGHUP, config.xml)
and then removes it again. Existing Capstone rules are left in place and
checked at the end.

    ./dt-venv/bin/python validation/run_deploy_latency.py --trials 10 --out validation/deploy-latency
"""
from __future__ import annotations

import argparse
import json
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from pfsense_deployer import PfSenseDeployer, managed_rules  # noqa: E402
from snort_integration import SnortRuleManager  # noqa: E402

TEST_PORT = 5099


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--trials", type=int, default=10)
    ap.add_argument("--config", default=str(ROOT / "pfsense-deployment.json"))
    ap.add_argument("--instance", default="snort_23719_em0")
    ap.add_argument("--out", default="validation/deploy-latency")
    args = ap.parse_args()

    deployer = PfSenseDeployer.from_config(args.config, args.instance)
    before = managed_rules(deployer.read_rules_file())
    generator = SnortRuleManager(blocking=True)

    # Split the deploy into "active in Snort" and "saved to config" times.
    persist_times = []
    original_persist = deployer._persist_to_config

    def timed_persist():
        t = time.perf_counter()
        original_persist()
        persist_times.append(time.perf_counter() - t)

    deployer._persist_to_config = timed_persist

    trials = []
    for i in range(args.trials):
        signature = {"line_commands": [{"command": "PUMP ON", "duration_s": 1000 + i,
                                        "dst_port": TEST_PORT}]}
        t0 = time.perf_counter()
        rules = generator.rules_from_signature(signature)
        t_gen = time.perf_counter()
        block = deployer.deploy(rules)
        t_dep = time.perf_counter()
        active = rules[0] in block
        sid = int(rules[0].split("sid:")[1].split(";")[0])
        t_rm0 = time.perf_counter()
        deployer.remove([sid])
        t_rm = time.perf_counter()
        persist = persist_times[-2]  # the deploy's persist (remove adds one more)
        trials.append({
            "trial": i + 1, "sid": sid, "active_after_deploy": active,
            "persist_error": deployer.last_persist_error,
            "generate_ms": round((t_gen - t0) * 1000, 2),
            "deploy_total_s": round(t_dep - t_gen, 3),
            "active_in_snort_s": round(t_dep - t_gen - persist, 3),
            "persist_config_s": round(persist, 3),
            "remove_total_s": round(t_rm - t_rm0, 3),
        })
        print(trials[-1], flush=True)

    after = managed_rules(deployer.read_rules_file())

    def stats(key):
        values = [t[key] for t in trials]
        return {"mean": round(statistics.mean(values), 3),
                "median": round(statistics.median(values), 3),
                "min": min(values), "max": max(values)}

    summary = {
        "trials": len(trials),
        "all_active": all(t["active_after_deploy"] for t in trials),
        "persist_errors": sum(bool(t["persist_error"]) for t in trials),
        "existing_rules_unchanged": before == after,
        "active_in_snort_s": stats("active_in_snort_s"),
        "persist_config_s": stats("persist_config_s"),
        "deploy_total_s": stats("deploy_total_s"),
        "remove_total_s": stats("remove_total_s"),
        "generate_ms": stats("generate_ms"),
    }
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "trials.json").write_text(json.dumps(trials, indent=2))
    (out / "summary.json").write_text(json.dumps(summary, indent=2))
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
