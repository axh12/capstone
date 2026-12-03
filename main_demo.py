#!/usr/bin/env python3
"""Local mock-SCADA pump, digital-twin, anomaly and firewall demonstration.

Run with ``python main_demo.py``. Everything is simulated in this process; the
generated Snort rule is written for review and is not installed on a firewall.
"""

from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Optional

from snort_integration import SnortRuleManager


# Demo-only register contract. Register 20 is the existing Twin.py P101 pump
# command. Register 23 is reserved here as a mock flow setpoint in 0.1 m3/h.
PUMP_REGISTER = 20
FLOW_SETPOINT_REGISTER = 23
FLOW_ALARM_M3H = 5.0


@dataclass
class MockWaterTwin:
    """Small mock-SCADA plant model with pump and flow setpoint controls."""

    pump_on: bool = False
    flow_setpoint_m3h: float = 2.5
    flow_m3h: float = 0.0
    tank_level_l: float = 500.0

    def apply(self, register: int, value: int) -> None:
        if register == PUMP_REGISTER:
            if value not in (0, 1):
                raise ValueError("P101 accepts only 0 (OFF) or 1 (ON)")
            self.pump_on = bool(value)
        elif register == FLOW_SETPOINT_REGISTER:
            self.flow_setpoint_m3h = value / 10.0
        else:
            raise ValueError(f"Unsupported mock-SCADA register: {register}")
        self.step(seconds=1.0)

    def step(self, seconds: float) -> None:
        self.flow_m3h = self.flow_setpoint_m3h if self.pump_on else 0.0
        # One litre = 0.001 m3. This simple volume balance makes the twin's
        # level respond to simulated flow without claiming plant calibration.
        self.tank_level_l += self.flow_m3h * seconds / 3.6

    def snapshot(self) -> Dict[str, float | bool]:
        return {
            "P101": self.pump_on,
            "FIT101_m3h": round(self.flow_m3h, 2),
            "LIT101_l": round(self.tank_level_l, 2),
        }


class FlowAnomalyDetector:
    """Mock process detector that flags commanded flow above its safe limit."""

    @staticmethod
    def detect(command: Dict[str, int]) -> Optional[Dict[str, object]]:
        requested_flow = command["value"] / 10.0
        if command["register"] == FLOW_SETPOINT_REGISTER and requested_flow > FLOW_ALARM_M3H:
            return {
                "is_anomaly": True,
                "attack_type": "UNUSUAL_FLOW_COMMAND",
                "requested_flow_m3h": requested_flow,
                "allowed_max_m3h": FLOW_ALARM_M3H,
            }
        return None


def main() -> None:
    twin = MockWaterTwin()
    detector = FlowAnomalyDetector()
    rule_path = Path("demo_snort.rules")
    firewall = SnortRuleManager(str(rule_path), blocking=True)
    installed_command_signatures = set()

    def write_register(register: int, value: int, label: str) -> str:
        command = {"function": 6, "register": register, "value": value}
        signature_key = (register, value)
        if signature_key in installed_command_signatures:
            print(f"{label}: BLOCKED by mock firewall (matching command signature)")
            return "BLOCK"

        twin.apply(register, value)
        print(f"{label}: forwarded to mock SCADA; Twin state: {twin.snapshot()}")
        detection = detector.detect(command)
        if detection:
            print(
                "ANOMALY: requested flow "
                f"{detection['requested_flow_m3h']:.1f} m3/h exceeds "
                f"{detection['allowed_max_m3h']:.1f} m3/h"
            )
            signature = {
                "attack_type": detection["attack_type"],
                "modbus_commands": [command],
            }
            result = firewall.export_signature(signature)
            installed_command_signatures.add(signature_key)
            print(f"Signature extracted: FC06 register {register} value {value}")
            print(f"Mock firewall rule written to: {result['path']}")
            return "ANOMALY"
        return "ALLOW"

    print("Mock SCADA + Digital Twin + flow anomaly + firewall demo")
    print("Scope: local in-process simulation; no physical pump or pfSense changes.\n")

    write_register(PUMP_REGISTER, 1, "Normal command (P101 ON)")
    write_register(FLOW_SETPOINT_REGISTER, 25, "Normal flow setpoint (2.5 m3/h)")
    write_register(FLOW_SETPOINT_REGISTER, 100, "Unusual flow setpoint (10.0 m3/h)")
    repeated = write_register(FLOW_SETPOINT_REGISTER, 100, "Repeat unusual setpoint")
    if repeated != "BLOCK":
        raise SystemExit("Demo failed: repeated unusual command was not blocked")

    print("\nPASS: pump started, unusual flow detected, signature/rule created, repeat blocked.")
    print("The Snort rule is generated for review; this demo does not load it into Snort/pfSense.")


if __name__ == "__main__":
    main()
