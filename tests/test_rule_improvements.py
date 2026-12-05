"""Physics-derived Snort thresholds, FC16 Modbus variants, rule metadata,
and the ML enforce/advisory switch on the pump-command gateway (ADR-010)."""
import os
import re
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "Digital Twin"))

from deploy_snort_rules_ssh import SSHRuleDeployer  # noqa: E402
from lab_tank import LabTankModel, LabTankParams  # noqa: E402
from pfsense_deployer import managed_rules, merge_managed_block  # noqa: E402
from process_safety import ProcessSafetyMonitor  # noqa: E402
from snort_integration import SnortRuleManager  # noqa: E402
from tests.test_overfill_safety import Clock, FakeTimer  # noqa: E402
from tests.test_uart_twin_gateway import FakeOrchestrator  # noqa: E402
from uart_twin_gateway import (  # noqa: E402
    ClientInfo, DryRunForwarder, SnortRuleEnforcer, UartTwinGateway,
)

TANK = LabTankParams(full_distance_cm=2, empty_distance_cm=8, rim_distance_cm=1,
                     bottom_distance_cm=22, fill_rate_cm_per_s=0.1,
                     drain_rate_cm_per_s=0.05, default_horizon_s=10)
TCP = ClientInfo(src_ip="192.168.56.10", dst_port=5021, protocol="tcp")


def pcre(rule):
    return re.compile(re.search(r'pcre:"/(.*)/i"', rule).group(1), re.I)


class PhysicsThresholdTests(unittest.TestCase):
    def test_thresholds(self):
        tank = LabTankModel(TANK)
        self.assertEqual(tank.always_unsafe_duration_s(True, 0.0), 61)    # 6 cm / 0.1
        self.assertEqual(tank.always_unsafe_duration_s(True, 0.2), 76)    # / 0.08
        self.assertEqual(tank.always_unsafe_duration_s(False, 0.2), 151)  # 6 cm / 0.04
        no_drain = LabTankModel(LabTankParams(drain_rate_cm_per_s=0.0))
        self.assertIsNone(no_drain.always_unsafe_duration_s(False))
        with self.assertRaises(ValueError):
            tank.always_unsafe_duration_s(True, 1.0)

    def test_threshold_is_unsafe_from_every_level_and_tight(self):
        tank, p = LabTankModel(TANK), TANK
        on, off = tank.always_unsafe_duration_s(True), tank.always_unsafe_duration_s(False)
        starts = [p.full_distance_cm + 0.05 * i for i in range(121)]  # full..empty
        for m in (0.8, 0.9, 1.0, 1.2):  # real rate = m x calibrated
            for d0 in starts:
                self.assertGreater(p.level_pct(d0 - p.fill_rate_cm_per_s * m * on), 100.0)
                self.assertLess(p.level_pct(d0 + p.drain_rate_cm_per_s * m * off), 0.0)
        # One second shorter is safe from the empty line at the slowest rate.
        self.assertLessEqual(
            p.level_pct(p.empty_distance_cm - p.fill_rate_cm_per_s * 0.8 * (on - 1)), 100.0 + 1e-9)


class GatewayRuleTests(unittest.TestCase):
    def make(self, decisions=("ALLOW",), ml_mode="enforce", hits=None):
        class Plant(DryRunForwarder):
            reads_physical = True

            def status(self):
                return {"LIT101": 5.0, "p101": 0}   # 50 %
        return UartTwinGateway(FakeOrchestrator(list(decisions)), Plant(),
                               on_block=(lambda c, cl: hits.append(c)) if hits is not None
                               else None,
                               lab_tank=LabTankModel(TANK, clock=Clock()),
                               safety_monitor=ProcessSafetyMonitor(100, 0),
                               clock=Clock(), timer_factory=FakeTimer, ml_mode=ml_mode)

    def test_rule_min_duration_uses_physics(self):
        gateway = self.make()
        self.assertEqual(gateway.rule_min_duration("PUMP ON", 300), 76)
        self.assertEqual(gateway.rule_min_duration("PUMP ON", 40), 76)
        self.assertEqual(gateway.rule_min_duration("PUMP OFF", 900), 151)
        self.assertIsNone(gateway.rule_min_duration("PUMP ON", None))

    def test_local_fallback_uses_physics_threshold(self):
        gateway = self.make(["ALLOW"] * 5)
        self.assertEqual(gateway.handle(b"PUMP ON 300").decision, "BLOCK")
        self.assertEqual(gateway.handle(b"PUMP ON 80").decision, "DROP")   # >= 76
        # Below the state-independent threshold: back to the Twin, which
        # still blocks it from 50 % (30 s -> 100 %+ needs 31 s).
        result = gateway.handle(b"PUMP ON 40")
        self.assertEqual(result.decision, "BLOCK")
        self.assertTrue(result.safety.violation)
        self.assertEqual(gateway.handle(b"PUMP ON 5").decision, "ALLOW")

    def test_enforcer_writes_physics_threshold(self):
        gateway = self.make()
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "r.rules")
            enforcer = SnortRuleEnforcer(path, min_duration_fn=gateway.rule_min_duration)
            enforcer("PUMP ON 300", TCP)
            enforcer("PUMP OFF 900", TCP)
            text = open(path).read()
        self.assertIn("PUMP ON >= 76s", text)
        self.assertIn("PUMP OFF >= 151s", text)
        on = pcre([r for r in text.splitlines() if "PUMP ON" in r][0])
        self.assertTrue(on.search("PUMP ON 76"))
        self.assertFalse(on.search("PUMP ON 75"))

    def test_advisory_ml_does_not_block_safe_commands(self):
        enforce = self.make(["BLOCK"], ml_mode="enforce")
        advisory = self.make(["BLOCK"], ml_mode="advisory")
        self.assertEqual(enforce.handle(b"PUMP ON 5").decision, "BLOCK")
        result = advisory.handle(b"PUMP ON 5")
        self.assertEqual(result.decision, "ALLOW")
        self.assertTrue(result.ml_anomaly)          # still reported

    def test_advisory_ml_still_blocks_safety_violations(self):
        hits = []
        gateway = self.make(["ALLOW"], ml_mode="advisory", hits=hits)
        result = gateway.handle(b"PUMP ON 300")
        self.assertEqual(result.decision, "BLOCK")
        self.assertTrue(result.anomaly_confirmed)
        self.assertEqual(hits, ["PUMP ON 300"])

    def test_invalid_ml_mode(self):
        with self.assertRaises(ValueError):
            self.make(ml_mode="off")


class SafetyMarginTests(unittest.TestCase):
    def gateway(self, margin):
        class Plant(DryRunForwarder):
            reads_physical = True

            def status(self):
                return {"LIT101": 5.0, "p101": 0}   # 50 %: 3 cm to full = 30 s
        return UartTwinGateway(FakeOrchestrator(["ALLOW"]), Plant(),
                               lab_tank=LabTankModel(TANK, clock=Clock()),
                               safety_monitor=ProcessSafetyMonitor(100, 0),
                               clock=Clock(), timer_factory=FakeTimer,
                               safety_rate_margin=margin)

    def test_margin_predicts_faster_fill(self):
        self.assertEqual(self.gateway(0.0).handle(b"PUMP ON 28").decision, "ALLOW")
        # 28 s at 1.2 x 0.1 cm/s = 3.36 cm > 3 cm: overfill if the tank is faster.
        self.assertEqual(self.gateway(0.2).handle(b"PUMP ON 28").decision, "BLOCK")

    def test_margin_validation(self):
        with self.assertRaises(ValueError):
            self.gateway(1.0)

    def test_rate_scale_prediction(self):
        tank = LabTankModel(TANK, start_distance_cm=5.0, clock=Clock())
        self.assertAlmostEqual(tank.predict(10, rate_scale=1.5).end_distance_cm, 3.5)
        self.assertAlmostEqual(tank.predict_hold(10, rate_scale=2.0).end_distance_cm, 6.0)


class ModbusVariantTests(unittest.TestCase):
    def rules(self, function):
        return SnortRuleManager(blocking=True).rules_from_signature(
            {"modbus_commands": [{"function": function, "register": 30, "value": 1}]})

    def test_fc06_and_fc16_signatures_give_all_encodings(self):
        for function in (6, 16):
            rules = self.rules(function)
            self.assertEqual(len(rules), 1 + SnortRuleManager.FC16_SLOTS)
            self.assertIn('content:"|06 00 1E 00 01|"; offset:7; depth:5;', rules[0])
            self.assertIn('content:"|10 00 1E|"; offset:7; depth:3; byte_test:2,>,0,10; '
                          'content:"|00 01|"; offset:13; depth:2;', rules[1])
            self.assertIn('content:"|10 00 17|"; offset:7; depth:3; byte_test:2,>,7,10; '
                          'content:"|00 01|"; offset:27; depth:2;', rules[8])
            sids = [re.search(r"sid:(\d+)", rule).group(1) for rule in rules]
            self.assertEqual(len(set(sids)), len(sids))

    def test_slots_stop_at_register_zero(self):
        rules = SnortRuleManager(blocking=True).rules_from_signature(
            {"modbus_commands": [{"function": 6, "register": 2, "value": 1}]})
        self.assertEqual(len(rules), 1 + 3)   # slots 0, 1, 2

    def test_slot_rules_match_target_write_only(self):
        sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "validation"))
        from run_e2e_evaluation import SnortRule, fc06, fc16, mbap
        rules = [SnortRule(rule) for rule in self.rules(6)]

        def dropped(pdu):
            return any(rule.matches(5020, mbap(pdu)) for rule in rules)
        self.assertTrue(dropped(fc06(30, 1)))
        self.assertTrue(dropped(fc16(30, [1])))
        self.assertTrue(dropped(fc16(27, [0, 0, 0, 1, 5])))
        self.assertTrue(dropped(fc16(23, [0] * 7 + [1])))
        self.assertFalse(dropped(fc16(20, [0] * 10 + [1])))   # beyond FC16_SLOTS
        self.assertFalse(dropped(fc06(30, 2)))
        self.assertFalse(dropped(fc16(28, [1, 1])))            # ends before 30
        self.assertFalse(dropped(fc16(29, [1, 0, 1])))         # covers 30 with 0
        self.assertFalse(dropped(bytes([3, 0, 30, 0, 1])))     # read

    def test_other_function_codes_give_no_rule(self):
        self.assertEqual(self.rules(3), [])

    def test_rules_carry_classification(self):
        line = SnortRuleManager(blocking=True).rules_from_signature(
            {"line_commands": [{"command": "PUMP ON", "duration_s": 76, "dst_port": 5021}]})
        for rule in self.rules(6) + line:
            self.assertIn("classtype:attempted-admin; priority:1; sid:", rule)

    def test_legacy_validator_accepts_new_and_old_formats(self):
        deployer = SSHRuleDeployer({"host": "192.0.2.1", "mode": "legacy"})
        rules = SnortRuleManager(blocking=False).rules_from_signature(
            {"modbus_commands": [{"function": 6, "register": 30, "value": 1}]})
        old = ('alert tcp any any -> any 5020 (msg:"Capstone Modbus write register 20 value 1"; '
               'flow:to_server,established; content:"|06 00 14 00 01|"; offset:7; depth:5; '
               'sid:1000001; rev:1;)')
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "r.rules")
            with open(path, "w") as fh:
                fh.write("\n".join(rules + [old]) + "\n")
            from unittest.mock import patch
            with patch.object(deployer, "request", return_value={"ok": True}) as request:
                deployer.deploy(path)
            self.assertEqual(len(request.call_args.args[0]["rules"]), len(rules) + 1)
            with open(path, "w") as fh:   # line-command rules are not for this path
                fh.write(rules[0].replace("5020", "5021") + "\n")
            with self.assertRaises(ValueError):
                deployer.deploy(path)


class MergeTests(unittest.TestCase):
    def test_regenerated_rule_replaces_same_sid(self):
        old = 'drop tcp any any -> any 5020 (msg:"old"; sid:1230916; rev:1;)'
        keep = 'drop tcp any any -> any 5021 (msg:"keep"; sid:1500000; rev:1;)'
        text = merge_managed_block("", [old, keep])
        new = 'drop tcp any any -> any 5020 (msg:"new"; classtype:attempted-admin; sid:1230916; rev:1;)'
        self.assertEqual(managed_rules(merge_managed_block(text, [new])), [keep, new])


if __name__ == "__main__":
    unittest.main()
