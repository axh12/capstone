import logging
import os
import tempfile
import threading
import unittest
from datetime import datetime

from orchestrator import IntegrationOrchestrator
from realtime_anomaly_detector import AnomalyDetectionResult

MODBUS_SIGNATURE = {
    "attack_type": "UNKNOWN",
    "modbus_commands": [{"function": 6, "register": 30, "value": 1}],
}


class FakeDeployer:
    def __init__(self, fail=False):
        self.calls = []
        self.fail = fail
        self.done = threading.Event()

    def deploy(self, rules):
        self.calls.append(list(rules))
        self.done.set()
        if self.fail:
            raise RuntimeError("pfSense unreachable")
        return list(rules)


def detection(anomaly):
    return AnomalyDetectionResult(datetime.now(), anomaly, 0.9 if anomaly else 0.1, {}, 0.9,
                                  "UNKNOWN" if anomaly else None)


class SnifferDeploymentTests(unittest.TestCase):
    def setUp(self):
        logging.disable(logging.CRITICAL)
        self.tmp = tempfile.TemporaryDirectory()
        self.rules_path = os.path.join(self.tmp.name, "rules")

    def tearDown(self):
        logging.disable(logging.NOTSET)
        self.tmp.cleanup()

    def make(self, deployer):
        return IntegrationOrchestrator(
            detector_model_path=None, use_real_network=False, firewall_enabled=False,
            enable_digital_twin=False, snort_rules_path=self.rules_path,
            snort_blocking=True, rule_deployer=deployer)

    def test_confirmed_anomaly_rules_are_deployed(self):
        deployer = FakeDeployer()
        orchestrator = self.make(deployer)
        orchestrator._handle_anomaly(detection(True), packets=None, signature=dict(MODBUS_SIGNATURE))
        self.assertTrue(deployer.done.wait(5))
        orchestrator.stop()
        self.assertEqual(len(deployer.calls), 1)
        rule = deployer.calls[0][0]
        self.assertTrue(rule.startswith("drop tcp any any -> any 5020"))
        self.assertIn("|06 00 1E 00 01|", rule)
        self.assertEqual(orchestrator.deployment_history[-1]["status"], "deployed")

    def test_signature_without_command_deploys_nothing(self):
        deployer = FakeDeployer()
        orchestrator = self.make(deployer)
        orchestrator._handle_anomaly(detection(True), packets=None,
                                     signature={"attack_type": "UNKNOWN"})
        orchestrator.stop()
        self.assertEqual(deployer.calls, [])

    def test_normal_batch_never_deploys(self):
        deployer = FakeDeployer()
        orchestrator = self.make(deployer)
        orchestrator.anomaly_detector.predict = lambda vector: detection(False)
        orchestrator._extract_candidate_signature = lambda t, p=None: dict(MODBUS_SIGNATURE)
        from network_integration import PacketEvent
        packet = PacketEvent("192.168.56.10", "192.168.58.105", 40000, 5020, "tcp", 12, datetime.now())
        summary = orchestrator.process_packet_batch([packet])
        orchestrator.stop()
        self.assertEqual(summary["decision"], "ALLOW")
        self.assertEqual(deployer.calls, [])

    def test_deploy_failure_is_recorded_not_raised(self):
        deployer = FakeDeployer(fail=True)
        orchestrator = self.make(deployer)
        orchestrator._handle_anomaly(detection(True), packets=None, signature=dict(MODBUS_SIGNATURE))
        orchestrator.stop()
        self.assertEqual(orchestrator.deployment_history[-1]["status"], "failed")
        self.assertIn("unreachable", orchestrator.deployment_history[-1]["error"])


if __name__ == "__main__":
    unittest.main()


class SnifferModbusDecodeTests(unittest.TestCase):
    def test_live_captured_frame_yields_modbus_signature_and_rule(self):
        import struct
        from scapy.all import Ether, IP, TCP, Raw
        from network_integration import NetworkSniffer
        from snort_integration import SnortRuleManager

        modbus = struct.pack(">HHHBBHH", 1, 0, 6, 1, 6, 20, 1)  # FC06 reg 20 = 1
        frame = (Ether(src="08:00:27:00:00:01", dst="08:00:27:00:00:02")
                 / IP(src="192.168.56.10", dst="192.168.58.105")
                 / TCP(sport=40000, dport=5020, flags="PA") / Raw(modbus))
        sniffer = NetworkSniffer(interface="lo")
        sniffer._packet_callback(frame)
        packet = sniffer.packet_queue[-1]

        logging.disable(logging.CRITICAL)
        try:
            orchestrator = IntegrationOrchestrator(
                detector_model_path=None, use_real_network=False,
                firewall_enabled=False, enable_digital_twin=False)
            signature = orchestrator._extract_attack_signature(detection(True), [packet])
        finally:
            logging.disable(logging.NOTSET)
        self.assertEqual(signature["modbus_commands"][0]["register"], 20)
        rules = SnortRuleManager(blocking=True).rules_from_signature(signature)
        self.assertIn("|06 00 14 00 01|", rules[0])
