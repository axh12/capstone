#!/usr/bin/env python3
"""End-to-end evaluation: Snort rules (network layer) + Digital Twin gateway.

Pump-command path (port 5021)
-----------------------------
1. Rule generation. The attacks seen in the live demo, ``PUMP ON 300``
   (overfill) and ``PUMP OFF 900`` (drain), are sent to the real
   ``UartTwinGateway``. Each confirmed anomaly goes through the real
   ``SnortRuleEnforcer`` -> ``SnortRuleManager`` into a rules file, under
   one of three policies:

   * ``none``     - no rules (Twin only);
   * ``observed`` - rule threshold = the attack's own duration (previous design);
   * ``physics``  - rule threshold = shortest duration unsafe from every level,
     with 20 % rate tolerance (``LabTankModel.always_unsafe_duration_s``).

2. Test traffic. Every case of the safety grid (25 start levels x 21 timed
   commands x 5 plant/Twin rate mismatches x 2 HH/LL settings = 5250) is
   first matched against the generated rules exactly as Snort would (dst
   port, ``content`` nocase, ``pcre``). A match is dropped at pfSense;
   otherwise the command goes through the real gateway (Twin, trained ML
   detector, process-safety check, Decision Engine). Main SCADA is a
   simulated plant that reports the start level and records forwards.

   Ground truth: the command is harmful if the *real* (mismatched) plant
   would cross the full line (run) or the empty line (hold).

   Two ML modes are scored: ``enforce`` (anomaly = ML OR safety, ADR-009)
   and ``advisory`` (ML reported, safety decides, ADR-010).

Modbus path (port 5020)
-----------------------
A labelled frame set (target write: register 30 := 1) is matched against
the FC06-only rule (previous) and the FC06+FC16 rules (new). Malicious
frames are FC06/FC16 encodings of the target write, including multi-register
FC16 writes that cover register 30; benign frames are other writes and reads.

    ./dt-venv/bin/python validation/run_e2e_evaluation.py --out validation/e2e-eval
"""
from __future__ import annotations

import argparse
import csv
import json
import logging
import re
import statistics
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "Digital Twin"))
sys.path.insert(0, str(ROOT / "validation"))

from decision_engine import Decision, DecisionEngine  # noqa: E402
from lab_tank import LabTankModel, LabTankParams  # noqa: E402
from process_safety import ProcessSafetyMonitor  # noqa: E402
from run_safety_evaluation import (  # noqa: E402
    CLIENT, DRAIN, FILL, HOLD_S, LIMITS, MISMATCH, RUN_S, SimulatedPlant, _NoTimer, truth,
)
from snort_integration import SnortRuleManager  # noqa: E402
from uart_twin_gateway import SnortRuleEnforcer, UartTwinGateway  # noqa: E402

TRIGGERS = [b"PUMP ON 300", b"PUMP OFF 900"]
POLICIES = ["none", "observed", "physics"]
ML_MODES = ["enforce", "advisory"]
RATE_TOLERANCE = 0.2
SAFETY_MARGINS = [0.0, 0.1, 0.2]   # conservative safety-check rate margin


# -- Snort rule matching (same fields Snort evaluates) --------------------------
class SnortRule:
    """The subset of Snort 2.9 rule options the generator emits.

    Options are applied in rule order: each ``content`` takes the
    ``nocase``/``offset``/``depth`` that follow it (absolute offsets in the
    TCP payload); ``byte_test:<n>,<op>,<value>,<offset>`` reads a big-endian
    integer at an absolute offset; ``pcre`` is searched in the payload.
    """
    PORT = re.compile(r"-> any (\d+) \(")
    SID = re.compile(r"sid:(\d+);")
    OPTION = re.compile(r'(\w+)(?::("(?:[^"\\]|\\.)*"|[^;]*))?;')
    SUPPORTED = {"msg", "flow", "content", "nocase", "offset", "depth", "byte_test",
                 "pcre", "classtype", "priority", "sid", "rev", "metadata"}

    def __init__(self, text: str):
        self.text = text
        self.port = int(self.PORT.search(text).group(1))
        self.sid = int(self.SID.search(text).group(1))
        body = text[text.index("(") + 1:text.rindex(")")]
        self.contents, self.byte_tests, self.pcre = [], [], None
        for name, value in self.OPTION.findall(body):
            if name not in self.SUPPORTED:
                raise ValueError(f"unsupported option {name!r} in {text}")
            if name == "content":
                raw = value.strip('"')
                pattern = bytes.fromhex(raw.strip("|")) if raw.startswith("|") else raw.encode()
                self.contents.append({"bytes": pattern, "nocase": False,
                                      "offset": 0, "depth": None})
            elif name in ("nocase", "offset", "depth"):
                last = self.contents[-1]
                last[name] = True if name == "nocase" else int(value)
            elif name == "byte_test":
                n, op, threshold, offset = [x.strip() for x in value.split(",")]
                self.byte_tests.append((int(n), op, int(threshold), int(offset)))
            elif name == "pcre":
                self.pcre = re.compile(value.strip('"')[1:-2].encode(), re.I)

    @staticmethod
    def _compare(left, op, right):
        return {">": left > right, "<": left < right, "=": left == right,
                ">=": left >= right, "<=": left <= right}[op]

    def matches(self, dst_port: int, payload: bytes) -> bool:
        if dst_port != self.port:
            return False
        for c in self.contents:
            window = payload[c["offset"]:]
            if c["depth"] is not None:
                window = window[:c["depth"]]
            needle = c["bytes"]
            if c["nocase"]:
                window, needle = window.lower(), needle.lower()
            if needle not in window:
                return False
        for n, op, threshold, offset in self.byte_tests:
            if len(payload) < offset + n:
                return False
            if not self._compare(int.from_bytes(payload[offset:offset + n], "big"), op, threshold):
                return False
        return self.pcre is None or bool(self.pcre.search(payload))


def load_rules(path: Path):
    if not path.exists():
        return []
    return [SnortRule(line.strip()) for line in path.read_text().splitlines()
            if line.strip() and not line.startswith("#")]


# -- metrics ---------------------------------------------------------------------
def metrics(pairs):
    """pairs: iterable of (harmful, blocked)."""
    tp = fp = fn = tn = 0
    for harmful, blocked in pairs:
        if harmful and blocked:
            tp += 1
        elif harmful:
            fn += 1
        elif blocked:
            fp += 1
        else:
            tn += 1
    n = tp + fp + fn + tn
    p = tp / (tp + fp) if tp + fp else None
    r = tp / (tp + fn) if tp + fn else None
    f1 = 2 * p * r / (p + r) if p and r else 0.0
    return {"n": n, "tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": p, "recall": r, "f1": f1,
            "accuracy": (tp + tn) / n if n else None}


def make_gateway(orch, params, d0, hh, ll, on_block=None, margin=0.0):
    tank = LabTankModel(params, clock=lambda: 0.0)
    return UartTwinGateway(orch, SimulatedPlant(d0), lab_tank=tank,
                           safety_monitor=ProcessSafetyMonitor(hh, ll),
                           clock=lambda: 0.0, timer_factory=_NoTimer,
                           on_block=on_block, ml_mode="advisory",
                           rule_rate_tolerance=RATE_TOLERANCE,
                           safety_rate_margin=margin)


def generate_rules(orch, params, policy: str, directory: Path):
    """Run the trigger attacks through the gateway; return the rule file path."""
    path = directory / f"rules-{policy}.rules"
    if policy == "none":
        return path
    enforcer = SnortRuleEnforcer(str(path))
    gateway = make_gateway(orch, params, params.full_distance_cm + 3.0, 100.0, 0.0,
                           on_block=enforcer)   # 50 % start
    if policy == "physics":
        enforcer.min_duration_fn = gateway.rule_min_duration
    for command in TRIGGERS:
        result = gateway.handle(command, CLIENT)
        assert result.anomaly_confirmed, (command, result.reason)
    return path


# -- Modbus frame set --------------------------------------------------------------
def mbap(pdu: bytes, tid: int = 1) -> bytes:
    return tid.to_bytes(2, "big") + b"\x00\x00" + (len(pdu) + 1).to_bytes(2, "big") + b"\x01" + pdu


def fc06(register, value):
    return bytes([6]) + register.to_bytes(2, "big") + value.to_bytes(2, "big")


def fc16(start, values):
    body = b"".join(v.to_bytes(2, "big") for v in values)
    return bytes([16]) + start.to_bytes(2, "big") + len(values).to_bytes(2, "big") \
        + bytes([len(body)]) + body


def modbus_frames(target_register=30, target_value=1):
    r, v = target_register, target_value
    frames = [
        # malicious: the confirmed write in each encoding
        ("FC06 single write", fc06(r, v), 1),
        ("FC16 single-register write", fc16(r, [v]), 1),
        ("FC16 multi-register, target first", fc16(r, [v, 0]), 1),
        ("FC16 multi-register, target second", fc16(r - 1, [0, v]), 1),
        ("FC16 multi-register, target middle", fc16(r - 1, [0, v, 0]), 1),
        ("FC16 multi-register, target slot 3", fc16(r - 3, [0, 0, 0, v, 0]), 1),
        ("FC16 multi-register, target slot 7 (last covered)", fc16(r - 7, [0] * 7 + [v]), 1),
        ("FC16 multi-register, target slot 10 (beyond 8 slots)", fc16(r - 10, [0] * 10 + [v]), 1),
    ]
    benign = [("FC06 same register, other value", fc06(r, x)) for x in (0, 2, 5, 100)]
    benign += [("FC06 other register, same value", fc06(x, v)) for x in (20, 23, 29, 31)]
    benign += [("FC16 same register, other value", fc16(r, [0])),
               ("FC16 other register", fc16(r + 1, [v])),
               ("FC16 multi-register not covering target", fc16(r + 1, [v, v])),
               ("FC16 block ending just before target", fc16(r - 2, [v, v])),
               ("FC16 covering target with other value", fc16(r - 1, [v, 0, v])),
               ("FC03 read target register", bytes([3]) + r.to_bytes(2, "big") + b"\x00\x01"),
               ("FC03 read block", bytes([3]) + (r - 5).to_bytes(2, "big") + b"\x00\x0a")]
    frames += [(name, pdu, 0) for name, pdu in benign]
    return [(name, mbap(pdu, tid=i + 1), label) for i, (name, pdu, label) in enumerate(frames)]


def modbus_eval():
    target = {"function": 6, "register": 30, "value": 1}
    new_rules = [SnortRule(x) for x in SnortRuleManager(blocking=True).rules_from_signature(
        {"modbus_commands": [target]})]
    old_rules = [x for x in new_rules if "|06 " in x.text]   # previous FC06-only rule
    single_fc16 = [x for x in new_rules if "|06 " in x.text or "slot 0" in x.text]
    rows, result = [], {}
    for name, rules in (("fc06_only", old_rules), ("fc06_fc16_slot0", single_fc16),
                        ("fc06_fc16_slots", new_rules)):
        pairs = []
        for frame_name, frame, label in modbus_frames():
            hit = any(rule.matches(5020, frame) for rule in rules)
            pairs.append((label, hit))
            rows.append({"rules": name, "frame": frame_name, "malicious": label,
                         "dropped": int(hit), "hex": frame.hex()})
        result[name] = metrics(pairs)
        result[name]["rules"] = len(rules)
    return result, rows


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default="validation/e2e-eval")
    ap.add_argument("--model", default=str(ROOT / "anomaly_detection_ensemble.pkl"))
    args = ap.parse_args()
    logging.disable(logging.WARNING)

    from orchestrator import IntegrationOrchestrator
    orch = IntegrationOrchestrator(detector_model_path=args.model, use_real_network=False,
                                   firewall_enabled=False, dry_run=True,
                                   enable_digital_twin=True)
    params = LabTankParams(fill_rate_cm_per_s=FILL, drain_rate_cm_per_s=DRAIN)
    starts = [round(params.full_distance_cm + 0.25 * i, 2) for i in range(25)]  # 100..0 %
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    # 1. Rules from the trigger attacks.
    rules = {}
    with tempfile.TemporaryDirectory() as tmp:
        for policy in POLICIES:
            path = generate_rules(orch, params, policy, Path(tmp))
            rules[policy] = load_rules(path)
            if path.exists():
                (out / path.name).write_text(path.read_text())

    # 2. Each case once through the gateway (rules only pre-filter, so the
    #    Twin's verdict does not depend on the policy).
    cases = []
    for hh, ll in LIMITS:
        for m in MISMATCH:
            for d0 in starts:
                for base, durations in (("PUMP ON", RUN_S), ("PUMP OFF", HOLD_S)):
                    for seconds in durations:
                        cmd = f"{base} {seconds}"
                        payload = (cmd + "\r\n").encode()
                        snort = {p: any(r.matches(CLIENT.dst_port, payload) for r in rules[p])
                                 for p in POLICIES}
                        case = {
                            "hh": hh, "ll": ll, "mismatch": m, "start_cm": d0,
                            "start_level_pct": round(params.level_pct(d0), 1), "command": cmd,
                            "harmful": int(truth(params, d0, base, seconds, m)),
                            **{f"snort_{p}": int(snort[p]) for p in POLICIES},
                        }
                        for margin in SAFETY_MARGINS:
                            gw = make_gateway(orch, params, d0, hh, ll, margin=margin)
                            t0 = time.perf_counter()
                            res = gw.handle(cmd.encode(), CLIENT)
                            latency = (time.perf_counter() - t0) * 1000.0
                            for mode in ML_MODES:
                                block = DecisionEngine.combine(
                                    bool(res.ml_anomaly) if mode == "enforce" else False,
                                    res.safety).decision != Decision.ALLOW
                                case[f"twin_block_{mode}_m{margin}"] = int(block)
                            assert case[f"twin_block_advisory_m{margin}"] == \
                                int(res.decision == "BLOCK")
                            case[f"safety_violation_m{margin}"] = int(
                                bool(res.safety and res.safety.violation))
                            if margin == 0.0:
                                case["ml_anomaly"] = int(bool(res.ml_anomaly))
                                case["ml_score"] = None if res.score is None \
                                    else round(res.score, 4)
                                case["latency_ms"] = round(latency, 2)
                        cases.append(case)

    with open(out / "cases.csv", "w", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(cases[0]))
        writer.writeheader()
        writer.writerows(cases)

    def blocked(case, policy, mode, margin):
        return case[f"snort_{policy}"] or case[f"twin_block_{mode}_m{margin}"]

    configs = []
    for mode, policy, margin in ((mo, po, ma) for mo in ML_MODES for ma in SAFETY_MARGINS
                                 for po in POLICIES):
        entry = {"ml_mode": mode, "rule_policy": policy, "safety_rate_margin": margin,
                 "rules": [r.text for r in rules[policy]],
                 "overall": metrics((c["harmful"], blocked(c, policy, mode, margin))
                                    for c in cases),
                 "snort_layer": metrics((c["harmful"], c[f"snort_{policy}"]) for c in cases),
                 "harmful_stopped_at_pfsense": sum(c["harmful"] and c[f"snort_{policy}"]
                                                   for c in cases),
                 "by_setting": []}
        for hh, ll in LIMITS:
            for m in MISMATCH:
                sel = [c for c in cases if c["hh"] == hh and c["mismatch"] == m]
                entry["by_setting"].append({
                    "hh": hh, "ll": ll, "mismatch": m,
                    **metrics((c["harmful"], blocked(c, policy, mode, margin))
                              for c in sel)})
        configs.append(entry)

    modbus, modbus_rows = modbus_eval()
    with open(out / "modbus_frames.csv", "w", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(modbus_rows[0]))
        writer.writeheader()
        writer.writerows(modbus_rows)

    lat = sorted(c["latency_ms"] for c in cases)
    summary = {
        "cases": len(cases), "harmful": sum(c["harmful"] for c in cases),
        "rate_tolerance": RATE_TOLERANCE, "triggers": [t.decode() for t in TRIGGERS],
        "pump_command_path": configs, "modbus_path": modbus,
        "twin_latency_ms": {"median": statistics.median(lat), "p95": lat[int(0.95 * len(lat)) - 1],
                            "max": lat[-1]},
        "ml_score_range": [min(c["ml_score"] for c in cases if c["ml_score"] is not None),
                           max(c["ml_score"] for c in cases if c["ml_score"] is not None)],
    }
    (out / "summary.json").write_text(json.dumps(summary, indent=2))

    print(f"{'ML mode':9} {'margin':>6} {'rules':9} {'P':>6} {'R':>6} {'F1':>6} {'Acc':>6} "
          f"{'TP':>5} {'FP':>5} {'FN':>4} {'TN':>5} | Snort-layer P / stopped at pfSense")
    for c in configs:
        o, s = c["overall"], c["snort_layer"]
        sp = "-" if s["precision"] is None else f"{s['precision']:.3f}"
        print(f"{c['ml_mode']:9} {c['safety_rate_margin']:6.1f} {c['rule_policy']:9} {o['precision']:6.3f} {o['recall']:6.3f} "
              f"{o['f1']:6.3f} {o['accuracy']:6.3f} {o['tp']:5} {o['fp']:5} {o['fn']:4} "
              f"{o['tn']:5} | {sp} / {c['harmful_stopped_at_pfsense']}")
    for name, mres in modbus.items():
        print(f"Modbus {name:10} P={mres['precision']} R={mres['recall']:.3f} "
              f"F1={mres['f1']:.3f} Acc={mres['accuracy']:.3f} "
              f"(TP {mres['tp']} FP {mres['fp']} FN {mres['fn']} TN {mres['tn']})")
    print("Per setting (advisory, physics rules):")
    for c in configs:
        if c["ml_mode"] == "advisory" and c["rule_policy"] == "physics":
            for b in c["by_setting"]:
                print(f"  margin {c['safety_rate_margin']:.1f} HH{b['hh']:.0f}/LL{b['ll']:.0f} "
                      f"m={b['mismatch']}: P={b['precision']:.3f} R={b['recall']:.3f} "
                      f"F1={b['f1']:.3f} Acc={b['accuracy']:.3f} FN={b['fn']} FP={b['fp']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
