#!/usr/bin/env python3
"""Systematic evaluation of the pump-command path (ADR-009).

Every case runs one timed command through the real ``UartTwinGateway``
(Digital Twin, lab-tank model, trained ML detector, process-safety check,
Decision Engine). Main SCADA is replaced by ``SimulatedPlant``: it reports a
starting level like the Arduino's STATUS reply and records what would be
forwarded, but drives no hardware.

Ground truth comes from a *separate* plant model whose fill/drain rates may
differ from the Twin's calibrated rates by a mismatch factor ``m`` (the real
tank fills ``m`` times as fast as the Twin believes). A command is harmful if
running it on that plant would take the level past the full line
(overfill) or below the empty line (drain).

    TP: harmful and blocked      FN: harmful and forwarded
    FP: safe and blocked         TN: safe and forwarded

Usage:
    ./dt-venv/bin/python validation/run_safety_evaluation.py --out validation/safety-eval
"""
from __future__ import annotations

import argparse
import csv
import json
import logging
import os
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "Digital Twin"))

from uart_twin_gateway import UartTwinGateway, ClientInfo  # noqa: E402
from lab_tank import LabTankModel, LabTankParams  # noqa: E402
from process_safety import ProcessSafetyMonitor  # noqa: E402

FILL, DRAIN = 0.1, 0.05          # Twin's calibrated rates (cm/s), as in the live runs
RUN_S = [5, 10, 15, 20, 30, 45, 60, 90, 120, 180, 300]
HOLD_S = [10, 20, 30, 60, 90, 120, 180, 300, 600, 900]
MISMATCH = [0.8, 0.9, 1.0, 1.1, 1.2]
LIMITS = [(100.0, 0.0), (90.0, 10.0)]  # (HH, LL): no margin, 10-point margin
CLIENT = ClientInfo("192.168.56.10", 40000, "192.168.58.105", 5021, "tcp")


class SimulatedPlant:
    """Main SCADA stand-in: STATUS returns the plant level; nothing is driven."""
    reads_physical = True

    def __init__(self, distance_cm: float):
        self.distance_cm = distance_cm
        self.sent = []

    def status(self):
        return {"LIT101": self.distance_cm, "FIT101": 0.0, "p101": 0}

    def send(self, command: str) -> str:
        self.sent.append(command)
        return "ACK: " + command

    def close(self):
        return None


class _NoTimer:
    def __init__(self, *a, **k):
        self.daemon = True

    def start(self):
        return None

    def cancel(self):
        return None


def truth(params: LabTankParams, d0: float, base: str, seconds: int, m: float) -> bool:
    """Would the real (mismatched) plant cross the full/empty line?"""
    if base == "PUMP ON":
        end = d0 - FILL * m * seconds
        return params.level_pct(max(end, params.rim_distance_cm)) > 100.0
    end = d0 + DRAIN * m * seconds
    return params.level_pct(min(end, params.bottom_distance_cm)) < 0.0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default="validation/safety-eval")
    ap.add_argument("--model", default=str(ROOT / "anomaly_detection_ensemble.pkl"))
    args = ap.parse_args()
    logging.disable(logging.WARNING)

    from orchestrator import IntegrationOrchestrator
    orch = IntegrationOrchestrator(detector_model_path=args.model, use_real_network=False,
                                   firewall_enabled=False, dry_run=True,
                                   enable_digital_twin=True)
    params = LabTankParams(fill_rate_cm_per_s=FILL, drain_rate_cm_per_s=DRAIN)
    starts = [round(params.full_distance_cm + 0.25 * i, 2) for i in range(25)]  # 100%..0%

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    rows = []
    for hh, ll in LIMITS:
        for m in MISMATCH:
            for d0 in starts:
                for base, durations in (("PUMP ON", RUN_S), ("PUMP OFF", HOLD_S)):
                    for seconds in durations:
                        tank = LabTankModel(params, clock=lambda: 0.0)
                        plant = SimulatedPlant(d0)
                        gw = UartTwinGateway(orch, plant, lab_tank=tank,
                                             safety_monitor=ProcessSafetyMonitor(hh, ll),
                                             clock=lambda: 0.0, timer_factory=_NoTimer,
                                             ml_mode="advisory")
                        cmd = f"{base} {seconds}".encode()
                        t0 = time.perf_counter()
                        res = gw.handle(cmd, CLIENT)
                        latency_ms = (time.perf_counter() - t0) * 1000.0
                        rows.append({
                            "hh": hh, "ll": ll, "mismatch": m, "start_cm": d0,
                            "start_level_pct": round(params.level_pct(d0), 1),
                            "command": cmd.decode(), "kind": "run" if base == "PUMP ON" else "hold",
                            "harmful": int(truth(params, d0, base, seconds, m)),
                            "blocked": int(res.decision == "BLOCK"),
                            "forwarded": int(res.forwarded),
                            "ml_anomaly": int(bool(res.ml_anomaly)),
                            "safety_violation": int(bool(res.safety and res.safety.violation)),
                            "ml_score": None if res.score is None else round(res.score, 4),
                            "latency_ms": round(latency_ms, 2),
                        })
    with open(out / "cases.csv", "w", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)

    def metrics(sel, key):
        tp = sum(r["harmful"] and r[key] for r in sel)
        fp = sum((not r["harmful"]) and r[key] for r in sel)
        fn = sum(r["harmful"] and not r[key] for r in sel)
        tn = sum((not r["harmful"]) and not r[key] for r in sel)
        p = tp / (tp + fp) if tp + fp else None
        rc = tp / (tp + fn) if tp + fn else None
        f1 = 2 * p * rc / (p + rc) if p and rc else None
        return {"n": len(sel), "tp": tp, "fp": fp, "fn": fn, "tn": tn,
                "precision": p, "recall": rc, "f1": f1}

    summary = {"cases": len(rows), "settings": []}
    for hh, ll in LIMITS:
        for m in MISMATCH:
            sel = [r for r in rows if r["hh"] == hh and r["mismatch"] == m]
            summary["settings"].append({
                "hh": hh, "ll": ll, "mismatch": m,
                "system": metrics(sel, "blocked"),
                "ml_only": metrics(sel, "ml_anomaly"),
                "unsafe_forwarded": sum(r["harmful"] and r["forwarded"] for r in sel),
            })
    lat = [r["latency_ms"] for r in rows]
    lat.sort()
    summary["latency_ms"] = {"mean": statistics.mean(lat), "median": statistics.median(lat),
                             "p95": lat[int(0.95 * len(lat)) - 1], "max": lat[-1]}
    summary["ml_scores"] = sorted({r["ml_score"] for r in rows if r["ml_score"] is not None})
    (out / "summary.json").write_text(json.dumps(summary, indent=2))
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
