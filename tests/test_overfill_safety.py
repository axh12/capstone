"""ADR-009: overfill commands are caught by the Twin's process-safety check,
run only in the Digital Twin, and become duration-aware Snort rules."""
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "Digital Twin"))

from decision_engine import Decision, DecisionEngine  # noqa: E402
from lab_tank import LabTankModel, LabTankParams  # noqa: E402
from process_safety import ProcessSafetyMonitor, SafetyVerdict  # noqa: E402
from snort_integration import SnortRuleManager  # noqa: E402
from tests.test_uart_twin_gateway import FakeOrchestrator  # noqa: E402
from uart_twin_gateway import (  # noqa: E402
    ClientInfo, DryRunForwarder, SnortRuleEnforcer, UartTwinGateway, parse_command,
)

PARAMS = LabTankParams(full_distance_cm=2, empty_distance_cm=8, rim_distance_cm=1,
                       fill_rate_cm_per_s=0.1, default_horizon_s=10)


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


class FakeTimer:
    created = []

    def __init__(self, interval, fn, args=()):
        self.interval, self.fn, self.args = interval, fn, args
        self.cancelled = False
        self.daemon = False
        FakeTimer.created.append(self)

    def start(self):
        pass

    def cancel(self):
        self.cancelled = True

    def fire(self):
        if not self.cancelled:
            self.fn(*self.args)


class PhysicalForwarder(DryRunForwarder):
    """Dry-run Main SCADA with a readable physical tank distance."""

    def __init__(self, distance_cm=5.0, pump=0):
        super().__init__()
        self.distance_cm, self.pump = distance_cm, pump
        self.status_reads = 0

    def status(self):
        self.status_reads += 1
        return {"LIT101": self.distance_cm, "p101": self.pump}


class LabTankTests(unittest.TestCase):
    def test_level_mapping(self):
        self.assertAlmostEqual(PARAMS.level_pct(8), 0)
        self.assertAlmostEqual(PARAMS.level_pct(2), 100)
        self.assertAlmostEqual(PARAMS.level_pct(5), 50)

    def test_prediction_does_not_change_state(self):
        tank = LabTankModel(PARAMS, start_distance_cm=5, clock=Clock())
        pred = tank.predict(60)
        self.assertGreater(pred.peak_level_pct, 100)
        self.assertTrue(pred.spills)
        self.assertAlmostEqual(pred.seconds_to_full, 30)
        self.assertEqual(tank.state.distance_cm, 5)

    def test_short_run_stays_below_full(self):
        pred = LabTankModel(PARAMS, start_distance_cm=5, clock=Clock()).predict(5)
        self.assertAlmostEqual(pred.peak_level_pct, (5 - 4.5) / 6 * 100 + 50)
        self.assertIsNone(pred.seconds_to_full)
        self.assertFalse(pred.spills)

    def test_timed_run_advances_and_stops(self):
        clock = Clock()
        tank = LabTankModel(PARAMS, start_distance_cm=5, clock=clock)
        tank.apply_pump(True, 10)
        clock.t += 30
        snap = tank.snapshot()
        self.assertAlmostEqual(snap["tank_distance_cm"], 4.0)
        self.assertEqual(snap["tank_pump_on"], 0)

    def test_overfill_clamps_at_rim_and_flags_overflow(self):
        clock = Clock()
        tank = LabTankModel(PARAMS, start_distance_cm=5, clock=clock)
        tank.apply_pump(True, 100)
        clock.t += 100
        snap = tank.snapshot()
        self.assertEqual(snap["tank_distance_cm"], 1.0)
        self.assertEqual(snap["tank_overflow"], 1)

    def test_bad_geometry_rejected(self):
        with self.assertRaises(ValueError):
            LabTankParams(full_distance_cm=9, empty_distance_cm=8)


class SafetyAndDecisionTests(unittest.TestCase):
    def test_overfill_is_violation_and_short_run_is_not(self):
        tank = LabTankModel(PARAMS, start_distance_cm=5, clock=Clock())
        monitor = ProcessSafetyMonitor(hh_level_pct=100)
        self.assertTrue(monitor.evaluate(tank.predict(60)).violation)
        self.assertFalse(monitor.evaluate(tank.predict(5)).violation)
        self.assertFalse(monitor.evaluate(None).violation)

    def test_combine_is_ml_or_safety(self):
        bad = SafetyVerdict(True, "overfill")
        ok = SafetyVerdict(False, "fine")
        self.assertEqual(DecisionEngine.combine(False, ok).decision, Decision.ALLOW)
        self.assertEqual(DecisionEngine.combine(False, None).decision, Decision.ALLOW)
        self.assertEqual(DecisionEngine.combine(True, ok).decision, Decision.BLOCK)
        self.assertEqual(DecisionEngine.combine(False, bad).decision, Decision.BLOCK)
        self.assertIn("process-safety", DecisionEngine.combine(False, bad).reason)


class CommandParsingTests(unittest.TestCase):
    def test_timed_pump_on(self):
        self.assertEqual(parse_command(b" pump  on  60 \r").text, "PUMP ON 60")
        self.assertEqual(parse_command(b"PUMP ON 060").duration_s, 60)
        self.assertEqual(parse_command(b"STATUS").base, "STATUS")
        self.assertEqual(parse_command(b"pump off 600").text, "PUMP OFF 600")
        for bad in (b"PUMP ON 0", b"PUMP ON 3601", b"PUMP ON -5", b"PUMP OFF 0",
                    b"PUMP ON 5 6", b"PUMP ON 1e3", b"STATUS 5"):
            self.assertIsNone(parse_command(bad), bad)


class OverfillGatewayTests(unittest.TestCase):
    def make(self, *ml_decisions, distance=5.0):
        FakeTimer.created = []
        clock = Clock()
        forwarder = PhysicalForwarder(distance)
        hits = []
        gateway = UartTwinGateway(
            FakeOrchestrator(ml_decisions), forwarder,
            on_block=lambda cmd, client: hits.append(cmd),
            lab_tank=LabTankModel(PARAMS, clock=clock),
            safety_monitor=ProcessSafetyMonitor(100), twin_hold_s=300,
            clock=clock, timer_factory=FakeTimer)
        return gateway, forwarder, hits, clock

    def test_overfill_blocked_by_safety_even_when_ml_says_normal(self):
        gateway, forwarder, hits, _ = self.make("ALLOW")
        result = gateway.handle(b"PUMP ON 60")
        self.assertEqual(result.decision, "BLOCK")
        self.assertTrue(result.anomaly_confirmed)
        self.assertTrue(result.safety.violation)
        self.assertEqual(result.reply, "ACK: PUMP ON")      # deception
        self.assertEqual(forwarder.sent, [])                # never reached Main SCADA
        self.assertEqual(hits, ["PUMP ON 60"])               # rule hook activated
        self.assertEqual(gateway.lab_tank.state.pump_on, True)  # Twin runs it

    def test_twin_simulates_overflow_while_real_tank_is_untouched(self):
        gateway, forwarder, _, clock = self.make("ALLOW")
        gateway.handle(b"PUMP ON 60")
        clock.t += 60
        status = gateway.handle(b"STATUS")
        self.assertEqual(status.decision, "STATUS")
        self.assertIn("Distance: 1 cm", status.reply)       # Twin at the rim
        self.assertEqual(status.twin_state["tank_overflow"], 1)
        self.assertEqual(forwarder.distance_cm, 5.0)         # real tank unchanged
        self.assertEqual(forwarder.sent, [])

    def test_twin_resyncs_after_hold(self):
        gateway, _, _, clock = self.make("ALLOW")
        gateway.handle(b"PUMP ON 60")
        clock.t += 60 + 301
        status = gateway.handle(b"STATUS")
        self.assertIn("Distance: 5 cm", status.reply)

    def test_short_timed_run_reaches_real_pump_and_auto_stops(self):
        gateway, forwarder, hits, _ = self.make("ALLOW")
        result = gateway.handle(b"PUMP ON 5")
        self.assertEqual(result.decision, "ALLOW")
        self.assertFalse(result.safety.violation)
        self.assertEqual(forwarder.sent, ["PUMP ON"])
        timer = FakeTimer.created[-1]
        self.assertEqual(timer.interval, 5)
        timer.fire()
        self.assertEqual(forwarder.sent, ["PUMP ON", "PUMP OFF"])
        self.assertEqual(hits, [])

    def test_newer_command_cancels_pending_auto_stop(self):
        gateway, forwarder, _, _ = self.make("ALLOW", "ALLOW")
        gateway.handle(b"PUMP ON 5")
        first = FakeTimer.created[-1]
        gateway.handle(b"PUMP OFF")
        self.assertTrue(first.cancelled)
        first.fire()
        self.assertEqual(forwarder.sent, ["PUMP ON", "PUMP OFF"])

    def test_same_command_is_overfill_only_when_tank_is_high(self):
        gateway, _, _, _ = self.make("ALLOW", distance=7.5)  # nearly empty
        self.assertEqual(gateway.handle(b"PUMP ON 30").decision, "ALLOW")
        gateway, _, _, _ = self.make("ALLOW", distance=3.0)  # nearly full
        self.assertEqual(gateway.handle(b"PUMP ON 30").decision, "BLOCK")

    def test_local_fallback_drops_longer_runs_but_not_shorter(self):
        gateway, forwarder, _, _ = self.make("ALLOW", "ALLOW")
        gateway.handle(b"PUMP ON 60")
        self.assertEqual(gateway.handle(b"PUMP ON 120").decision, "DROP")
        self.assertEqual(gateway.handle(b"PUMP ON 2").decision, "ALLOW")
        self.assertEqual(forwarder.sent, ["PUMP ON"])

    def test_safety_violation_still_confirmed_when_ml_fails(self):
        gateway, forwarder, hits, _ = self.make(RuntimeError("model down"))
        result = gateway.handle(b"PUMP ON 60")
        self.assertEqual(result.decision, "BLOCK")
        self.assertTrue(result.anomaly_confirmed)
        self.assertEqual(forwarder.sent, [])
        self.assertEqual(hits, ["PUMP ON 60"])


class NoLevelReadingTests(unittest.TestCase):
    def make(self, reading):
        class Fwd(DryRunForwarder):
            reads_physical = True

            def status(self):
                if isinstance(reading, Exception):
                    raise reading
                return reading
        forwarder, hits = Fwd(), []
        gateway = UartTwinGateway(FakeOrchestrator(["ALLOW"]), forwarder,
                                  on_block=lambda c, cl: hits.append(c),
                                  lab_tank=LabTankModel(PARAMS, clock=Clock()),
                                  safety_monitor=ProcessSafetyMonitor(100),
                                  clock=Clock(), timer_factory=FakeTimer)
        return gateway, forwarder, hits

    def test_no_echo_fails_closed_without_rule(self):
        for reading in ({"p101": 0}, TimeoutError("no reply")):
            gateway, forwarder, hits = self.make(reading)
            result = gateway.handle(b"PUMP ON 5")
            self.assertEqual(result.decision, "BLOCK")
            self.assertFalse(result.anomaly_confirmed)
            self.assertEqual(forwarder.sent, [])
            self.assertEqual(hits, [])

    def test_attack_without_level_is_confirmed_from_twin_estimate(self):
        gateway, forwarder, hits = self.make({"p101": 0})   # NO ECHO: no LIT101
        result = gateway.handle(b"PUMP ON 300")
        self.assertEqual(result.decision, "BLOCK")
        self.assertTrue(result.anomaly_confirmed)
        self.assertIn("Twin estimate", result.safety.reason)
        self.assertEqual(hits, ["PUMP ON 300"])              # rule hook fired
        self.assertEqual(forwarder.sent, [])

    def test_drain_without_level_is_confirmed_from_twin_estimate(self):
        class Fwd(DryRunForwarder):
            reads_physical = True

            def status(self):
                return {"p101": 0}
        hits = []
        gateway = UartTwinGateway(FakeOrchestrator(["ALLOW"]), Fwd(),
                                  on_block=lambda c, cl: hits.append(c),
                                  lab_tank=LabTankModel(DRAIN, clock=Clock()),
                                  safety_monitor=ProcessSafetyMonitor(100, 0),
                                  clock=Clock(), timer_factory=FakeTimer)
        result = gateway.handle(b"PUMP OFF 900")
        self.assertTrue(result.anomaly_confirmed)
        self.assertEqual(hits, ["PUMP OFF 900"])

    def test_stop_still_forwarded_without_level(self):
        gateway, forwarder, _ = self.make({"p101": 1})
        self.assertEqual(gateway.handle(b"PUMP OFF").decision, "ALLOW")
        self.assertEqual(forwarder.sent, ["PUMP OFF"])


class DurationRuleTests(unittest.TestCase):
    def rule(self, duration):
        return SnortRuleManager(blocking=True).rules_from_signature(
            {"line_commands": [{"command": "PUMP ON", "duration_s": duration, "dst_port": 5021}]})[0]

    def pcre(self, rule):
        return re.compile(re.search(r'pcre:"/(.*)/i"', rule).group(1), re.I)

    def test_rule_matches_equal_or_longer_runs_only(self):
        rule = self.rule(60)
        self.assertTrue(rule.startswith("drop tcp any any -> any 5021 ("))
        self.assertIn("PUMP ON >= 60s", rule)
        pattern = self.pcre(rule)
        for value in range(0, 4000):
            self.assertEqual(bool(pattern.search(f"PUMP ON {value}\r\n")), value >= 60, value)
        self.assertTrue(pattern.search("pump  on 0090\n"))
        self.assertFalse(pattern.search("PUMP ON\n"))

    def test_plain_pump_on_rule_does_not_match_timed_runs(self):
        rule = SnortRuleManager(blocking=True).rules_from_signature(
            {"line_commands": [{"command": "PUMP ON", "dst_port": 5021}]})[0]
        pattern = self.pcre(rule)
        self.assertTrue(pattern.search("PUMP ON\r\n"))
        self.assertFalse(pattern.search("PUMP ON 5\r\n"))

    def test_invalid_durations_give_no_rule(self):
        manager = SnortRuleManager(blocking=True)
        for bad in (0, 3601, "x"):
            self.assertEqual(manager.rules_from_signature(
                {"line_commands": [{"command": "PUMP ON", "duration_s": bad,
                                    "dst_port": 5021}]}), [])
        self.assertEqual(manager.rules_from_signature(
            {"line_commands": [{"command": "STATUS", "duration_s": 5, "dst_port": 5021}]}), [])

    def test_enforcer_puts_duration_in_signature(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            enforcer = SnortRuleEnforcer(os.path.join(tmp, "r.rules"))
            enforcer("PUMP ON 60", ClientInfo(src_ip="192.168.56.10", dst_port=5021,
                                              protocol="tcp"))
            text = open(os.path.join(tmp, "r.rules")).read()
        self.assertIn("PUMP ON >= 60s", text)
        self.assertNotIn("192.168.56.10", text)


DRAIN = LabTankParams(full_distance_cm=2, empty_distance_cm=8, rim_distance_cm=1,
                      bottom_distance_cm=20, fill_rate_cm_per_s=0.1,
                      drain_rate_cm_per_s=0.05, default_horizon_s=10)


class DrainModelTests(unittest.TestCase):
    def test_hold_prediction(self):
        tank = LabTankModel(DRAIN, start_distance_cm=5, clock=Clock())
        pred = tank.predict_hold(100)            # 5 + 0.05*100 = 10 cm
        self.assertAlmostEqual(pred.end_distance_cm, 10)
        self.assertAlmostEqual(pred.min_level_pct, (8 - 10) / 6 * 100)
        self.assertAlmostEqual(pred.seconds_to_empty, 60)
        self.assertFalse(pred.runs_dry)
        self.assertTrue(tank.predict_hold(400).runs_dry)  # 5 + 20 > 20 cm
        self.assertEqual(tank.state.distance_cm, 5)        # prediction only

    def test_short_hold_stays_above_empty(self):
        pred = LabTankModel(DRAIN, start_distance_cm=5, clock=Clock()).predict_hold(20)
        self.assertGreater(pred.min_level_pct, 0)
        self.assertIsNone(pred.seconds_to_empty)

    def test_hold_then_auto_refill(self):
        clock = Clock()
        tank = LabTankModel(DRAIN, start_distance_cm=5, clock=clock)
        tank.apply_pump(False, 20)               # hold 20 s: 5 -> 6 cm
        clock.t += 20
        self.assertAlmostEqual(tank.snapshot()["tank_distance_cm"], 6)
        self.assertEqual(tank.state.auto, True)
        clock.t += 50                            # drains to 8 cm (40 s), then auto refill
        snap = tank.snapshot()
        self.assertEqual(snap["tank_pump_on"], 1)
        self.assertLess(snap["tank_distance_cm"], 8)

    def test_long_hold_runs_dry_in_twin(self):
        clock = Clock()
        tank = LabTankModel(DRAIN, start_distance_cm=5, clock=clock)
        tank.apply_pump(False, 600)
        clock.t += 400
        snap = tank.snapshot()
        self.assertEqual(snap["tank_distance_cm"], 20)
        self.assertEqual(snap["tank_low"], 1)

    def test_drain_violation_and_limits(self):
        tank = LabTankModel(DRAIN, start_distance_cm=5, clock=Clock())
        monitor = ProcessSafetyMonitor(100, ll_level_pct=0)
        bad = monitor.evaluate(tank.predict_hold(100))
        self.assertTrue(bad.violation)
        self.assertEqual(bad.limit_name, "LL")
        self.assertIn("drain", bad.reason)
        self.assertFalse(monitor.evaluate(tank.predict_hold(20)).violation)


class DrainGatewayTests(unittest.TestCase):
    def make(self, *ml_decisions, distance=5.0):
        FakeTimer.created = []
        clock = Clock()
        forwarder = PhysicalForwarder(distance)
        hits = []
        gateway = UartTwinGateway(
            FakeOrchestrator(ml_decisions), forwarder,
            on_block=lambda cmd, client: hits.append(cmd),
            lab_tank=LabTankModel(DRAIN, clock=clock),
            safety_monitor=ProcessSafetyMonitor(100, 0), twin_hold_s=300,
            clock=clock, timer_factory=FakeTimer)
        return gateway, forwarder, hits, clock

    def test_drain_hold_blocked_and_simulated_in_twin_only(self):
        gateway, forwarder, hits, clock = self.make("ALLOW")
        result = gateway.handle(b"PUMP OFF 600")
        self.assertEqual(result.decision, "BLOCK")
        self.assertTrue(result.safety.violation)
        self.assertEqual(result.reply, "ACK: REMOTE ENABLED; PUMP OFF")  # deception
        self.assertEqual(forwarder.sent, [])
        self.assertEqual(hits, ["PUMP OFF 600"])
        clock.t += 400
        status = gateway.handle(b"STATUS")
        self.assertIn("Distance: 20 cm", status.reply)   # Twin ran dry
        self.assertEqual(forwarder.distance_cm, 5.0)      # real tank untouched

    def test_short_hold_forwarded_then_auto_mode(self):
        gateway, forwarder, hits, _ = self.make("ALLOW", "ALLOW")
        result = gateway.handle(b"PUMP OFF 20")
        self.assertEqual(result.decision, "ALLOW")
        self.assertEqual(forwarder.sent, ["PUMP OFF"])
        timer = FakeTimer.created[-1]
        self.assertEqual((timer.interval, timer.args[1]), (20, "REMOTE DISABLE"))
        timer.fire()
        self.assertEqual(forwarder.sent, ["PUMP OFF", "REMOTE DISABLE"])
        # next PUMP ON takes control back from auto mode first
        gateway.handle(b"PUMP ON 2")
        self.assertEqual(forwarder.sent[-2:], ["REMOTE ENABLE", "PUMP ON"])
        self.assertEqual(hits, [])

    def test_plain_stop_is_never_vetoed_by_safety(self):
        gateway, forwarder, _, _ = self.make("ALLOW", distance=7.9)
        result = gateway.handle(b"PUMP OFF")
        self.assertEqual(result.decision, "ALLOW")
        self.assertIsNone(result.safety)
        self.assertEqual(forwarder.sent, ["PUMP OFF"])

    def test_fallback_drops_longer_holds_only(self):
        gateway, forwarder, _, _ = self.make("ALLOW", "ALLOW", "ALLOW")
        gateway.handle(b"PUMP OFF 600")
        self.assertEqual(gateway.handle(b"PUMP OFF 900").decision, "DROP")
        self.assertEqual(gateway.handle(b"PUMP OFF").decision, "ALLOW")
        self.assertEqual(gateway.handle(b"PUMP ON 600").decision, "BLOCK")  # overfill, separate


class DrainRuleTests(unittest.TestCase):
    def test_hold_rule_matches_equal_or_longer_holds_only(self):
        rule = SnortRuleManager(blocking=True).rules_from_signature(
            {"line_commands": [{"command": "PUMP OFF", "duration_s": 600, "dst_port": 5021}]})[0]
        self.assertIn("PUMP OFF >= 600s", rule)
        pattern = re.compile(re.search(r'pcre:"/(.*)/i"', rule).group(1), re.I)
        self.assertTrue(pattern.search("PUMP OFF 600\r\n"))
        self.assertTrue(pattern.search("pump off 1200\n"))
        self.assertFalse(pattern.search("PUMP OFF 599\n"))
        self.assertFalse(pattern.search("PUMP OFF\n"))       # emergency stop passes
        self.assertFalse(pattern.search("PUMP ON 900\n"))

    def test_plain_stop_rule_does_not_match_holds(self):
        rule = SnortRuleManager(blocking=True).rules_from_signature(
            {"line_commands": [{"command": "PUMP OFF", "dst_port": 5021}]})[0]
        pattern = re.compile(re.search(r'pcre:"/(.*)/i"', rule).group(1), re.I)
        self.assertTrue(pattern.search("PUMP OFF\r\n"))
        self.assertFalse(pattern.search("PUMP OFF 20\r\n"))


if __name__ == "__main__":
    unittest.main()
