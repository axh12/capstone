import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "Digital Twin"))

from physics_engine import PhysicsEngine  # noqa: E402
from state_manager import StateManager  # noqa: E402
from uart_twin_gateway import (  # noqa: E402
    DryRunForwarder,
    UartTwinGateway,
    normalize_command,
)


class FakeDetection:
    def __init__(self, score):
        self.ensemble_score = score


class FakeDetector:
    threshold = 0.5


class FakeOrchestrator:
    """Minimal orchestrator: real Twin + State Manager, scripted decisions."""

    def __init__(self, decisions):
        self.digital_twin = PhysicsEngine()
        self.state_manager = StateManager()
        self.anomaly_detector = FakeDetector()
        self.detection_history = []
        self.batches = []
        self._decisions = list(decisions)

    def process_packet_batch(self, packets):
        self.batches.append(packets)
        decision = self._decisions.pop(0)
        if isinstance(decision, Exception):
            raise decision
        self.detection_history.append(FakeDetection(0.9 if decision == "BLOCK" else 0.1))
        return {"decision": decision}


class UartTwinGatewayTests(unittest.TestCase):
    def make(self, *decisions):
        orchestrator = FakeOrchestrator(decisions)
        forwarder = DryRunForwarder()
        return UartTwinGateway(orchestrator, forwarder), orchestrator, forwarder

    def test_normalize_only_accepts_allowlisted_commands(self):
        self.assertEqual(normalize_command(b"  pump   on \r"), "PUMP ON")
        self.assertEqual(normalize_command(b"PUMP OFF"), "PUMP OFF")
        self.assertIsNone(normalize_command(b"REMOTE DISABLE"))
        self.assertIsNone(normalize_command(b"PUMP ON; PUMP OFF"))

    def test_normal_command_updates_twin_then_forwards(self):
        gateway, orchestrator, forwarder = self.make("ALLOW")
        result = gateway.handle(b"PUMP ON")
        self.assertEqual(result.decision, "ALLOW")
        self.assertTrue(result.forwarded)
        self.assertEqual(forwarder.sent, ["PUMP ON"])
        self.assertEqual(orchestrator.digital_twin.state.p101, 1)
        self.assertEqual(orchestrator.state_manager.snapshot()["p101"], 1)
        self.assertEqual(orchestrator.batches[0][0].protocol, "uart")

    def test_anomaly_is_absorbed_by_twin_and_never_forwarded(self):
        gateway, orchestrator, forwarder = self.make("BLOCK")
        result = gateway.handle(b"PUMP ON")
        self.assertEqual(result.decision, "BLOCK")
        self.assertFalse(result.forwarded)
        self.assertEqual(forwarder.sent, [])
        # Deceptive reply: looks like the real Arduino acknowledgement.
        self.assertEqual(result.reply, "ACK: PUMP ON")
        self.assertEqual(orchestrator.digital_twin.state.p101, 1)

    def test_repeat_of_blocked_signature_is_dropped_before_twin(self):
        gateway, orchestrator, forwarder = self.make("BLOCK")
        gateway.handle(b"PUMP ON")
        result = gateway.handle(b"PUMP ON")
        self.assertEqual(result.decision, "DROP")
        self.assertIsNone(result.reply)
        self.assertEqual(len(orchestrator.batches), 1)
        self.assertEqual(forwarder.sent, [])

    def test_anomalous_stop_is_not_forwarded(self):
        gateway, _, forwarder = self.make("BLOCK")
        result = gateway.handle(b"PUMP OFF")
        self.assertEqual(result.decision, "BLOCK")
        self.assertEqual(forwarder.sent, [])

    def test_detection_failure_fails_closed_for_start(self):
        gateway, _, forwarder = self.make(RuntimeError("model unavailable"))
        result = gateway.handle(b"PUMP ON")
        self.assertEqual(result.decision, "BLOCK")
        self.assertEqual(forwarder.sent, [])

    def test_detection_failure_still_forwards_safe_stop(self):
        gateway, _, forwarder = self.make(RuntimeError("model unavailable"))
        result = gateway.handle(b"PUMP OFF")
        self.assertEqual(result.decision, "SAFE_STOP")
        self.assertEqual(forwarder.sent, ["PUMP OFF"])

    def test_unknown_command_reaches_nothing(self):
        gateway, orchestrator, forwarder = self.make()
        result = gateway.handle(b"REMOTE DISABLE")
        self.assertEqual(result.decision, "INVALID")
        self.assertEqual(orchestrator.batches, [])
        self.assertEqual(forwarder.sent, [])

    def test_frame_window_reflects_command_rate(self):
        gateway, orchestrator, _ = self.make("ALLOW", "ALLOW", "ALLOW")
        for _ in range(3):
            gateway.handle(b"PUMP ON")
        self.assertEqual([len(b) for b in orchestrator.batches], [1, 2, 3])


if __name__ == "__main__":
    unittest.main()
