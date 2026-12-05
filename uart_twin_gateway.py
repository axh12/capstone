#!/usr/bin/env python3
"""Command gateway: Kali -> Digital Twin -> (AD || SEM) -> Decision -> Arduino.

Kali sends line commands (``PUMP ON`` / ``PUMP OFF``) either

* over TCP through pfSense (``--listen 0.0.0.0:5021``, ADR-008), so pfSense
  Snort can enforce generated rules, or
* over a serial link (``--kali-port /dev/ttyS0``, ADR-007), which bypasses
  pfSense; only the gateway's local fallback can block there.

For every received command:

1. A local fallback signature (from an earlier anomaly) drops it before the
   Twin. On the TCP path pfSense should already have dropped it.
2. The command is applied to the Digital Twin (Physics Engine + State Manager);
   the client always interacts with the simulated plant first.
3. The command frame (with its real network tuple on TCP) becomes telemetry
   and runs through the orchestrator pipeline: Anomaly Detection and SEM in
   parallel, then the Decision Engine.
4. ALLOW: the command is forwarded to Main SCADA, which in this testbed is
   the physical pump's Arduino over USB serial (ADR-007). The Arduino's
   reply is returned to the client.
   BLOCK: the command is never forwarded. The client receives the Twin's
   simulated acknowledgement (deception). On TCP the Rule Generator emits a
   payload/port Snort drop rule, which ``--deploy-pfsense`` installs on the
   pfSense inline Snort (validated with ``snort -T``, then reloaded).

Accepted commands: ``PUMP ON``, ``PUMP ON <seconds>`` (timed run, 1..3600 s),
``PUMP OFF`` (emergency stop), ``PUMP OFF <seconds>`` (hold the pump off,
then return the firmware to auto level control) and ``STATUS`` (answered
from the Digital Twin, never forwarded).
Detection failures fail closed, except that ``PUMP OFF`` is still forwarded
because stopping the pump is the safe state. An anomalous ``PUMP OFF`` is
blocked like any other anomaly.

Process safety (ADR-009): the Twin's lab-tank model, synchronised read-only
from the real tank, predicts each pump command's peak level. The process-
safety check flags a predicted overfill (run above HH) or drain (hold below
LL); the final verdict is ML anomaly OR safety violation. A blocked overfill runs only in the Twin, which keeps its
simulated (overflowing) state for a hold period instead of resyncing.
"""
from __future__ import annotations

import argparse
import logging
import re
import time
import threading
from collections import deque
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from typing import Callable, Deque, Dict, List, Optional, Protocol, Tuple

from network_integration import PacketEvent

LOG = logging.getLogger("uart_twin_gateway")

# Allowlisted commands -> P101 actuator value.
COMMANDS: Dict[str, int] = {"PUMP ON": 1, "PUMP OFF": 0}
# Replies the physical Arduino (v2 firmware) gives; the Twin mimics them.
TWIN_ACKS: Dict[str, str] = {
    "PUMP ON": "ACK: PUMP ON",
    "PUMP OFF": "ACK: REMOTE ENABLED; PUMP OFF",
}
# Firmware replies to the gateway's own mode commands (never client-facing).
CONTROL_ACKS: Dict[str, str] = {
    "REMOTE ENABLE": "ACK: REMOTE ENABLED",
    "REMOTE DISABLE": "ACK: REMOTE DISABLED; AUTO MODE",
}
MAX_LINE_BYTES = 64
CLIENT_ID = "kali-uart"
TWIN_ID = "digital-twin-uart"


MAX_RUN_SECONDS = 3600
_TIMED_PUMP = re.compile(r"(PUMP ON|PUMP OFF) (\d{1,5})")


@dataclass(frozen=True)
class ParsedCommand:
    base: str                      # "PUMP ON", "PUMP OFF" or "STATUS"
    duration_s: Optional[int] = None  # ON: run time; OFF: hold time, then auto

    @property
    def text(self) -> str:
        return f"{self.base} {self.duration_s}" if self.duration_s else self.base


def parse_command(raw: bytes) -> Optional[ParsedCommand]:
    """Parse an allowlisted command line, or return None."""
    text = raw.decode("ascii", errors="replace").strip().upper()
    text = " ".join(text.split())
    if text in COMMANDS or text == "STATUS":
        return ParsedCommand(text)
    match = _TIMED_PUMP.fullmatch(text)
    if match and 1 <= int(match.group(2)) <= MAX_RUN_SECONDS:
        return ParsedCommand(match.group(1), int(match.group(2)))
    return None


def normalize_command(raw: bytes) -> Optional[str]:
    """Return the canonical text of an allowlisted command, or None."""
    parsed = parse_command(raw)
    return parsed.text if parsed else None


class Forwarder(Protocol):
    def send(self, command: str) -> str: ...
    def status(self) -> Optional[Dict]: ...
    def close(self) -> None: ...


class ArduinoForwarder:
    """Main SCADA adapter: the physical pump's Arduino over USB serial."""

    reads_physical = True  # status() reads the real tank

    def __init__(self, port: str, baudrate: int, startup_wait: float,
                 reset_on_open: bool = True):
        from arduino_anomaly_gateway import PersistentArduino
        self._arduino = PersistentArduino(port, baudrate, startup_wait,
                                          reset_on_open=reset_on_open)

    def send(self, command: str) -> str:
        return self._arduino.command(command)

    def status(self) -> Optional[Dict]:
        """Read-only physical reading (Physical Stage 1 -> Twin sync)."""
        return self._arduino.status()

    def close(self) -> None:
        self._arduino.close()  # sends PUMP OFF before closing


class DryRunForwarder:
    """Stand-in for Main SCADA when no Arduino should be driven."""

    reads_physical = False

    def __init__(self) -> None:
        self.sent: List[str] = []

    def send(self, command: str) -> str:
        self.sent.append(command)
        return "DRY-RUN: " + {**TWIN_ACKS, **CONTROL_ACKS}[command]

    def status(self) -> Optional[Dict]:
        return None  # no physical plant to read

    def close(self) -> None:
        return None


@dataclass(frozen=True)
class ClientInfo:
    """Where a command came from (real network tuple for TCP, placeholders for UART)."""
    src_ip: str = CLIENT_ID
    src_port: int = 0
    dst_ip: str = TWIN_ID
    dst_port: int = 0
    protocol: str = "uart"


UART_CLIENT = ClientInfo()


@dataclass
class GatewayResult:
    command: Optional[str]
    decision: str            # ALLOW, BLOCK, DROP (IPS), INVALID
    reply: Optional[str]     # line returned to the client; None = silent drop
    forwarded: bool
    score: Optional[float] = None
    threshold: Optional[float] = None
    main_scada_reply: Optional[str] = None
    twin_state: Optional[Dict] = None
    reason: str = ""
    client: ClientInfo = UART_CLIENT
    # True only when Anomaly Detection confirmed an anomaly. A fail-closed
    # BLOCK (detection error) must not activate a rule (ADR-005).
    anomaly_confirmed: bool = False
    safety: Optional[object] = None   # process_safety.SafetyVerdict
    ml_anomaly: Optional[bool] = None  # the ML detector's own verdict


class UartTwinGateway:
    """Run one command through the Twin, detection and enforcement."""

    def __init__(self, orchestrator, forwarder: Forwarder, window_seconds: float = 5.0,
                 on_block: Optional[Callable[[str, ClientInfo], None]] = None,
                 lab_tank=None, safety_monitor=None, twin_hold_s: float = 300.0,
                 clock: Callable[[], float] = time.monotonic,
                 timer_factory: Callable[..., threading.Timer] = threading.Timer,
                 ml_mode: str = "enforce", rule_rate_tolerance: float = 0.2,
                 safety_rate_margin: float = 0.0):
        if orchestrator.digital_twin is None:
            raise RuntimeError("Digital Twin (Physics Engine) is required")
        self.orchestrator = orchestrator
        self.forwarder = forwarder
        self.window = timedelta(seconds=window_seconds)
        self._frames: Deque[Tuple[datetime, int, ClientInfo]] = deque()
        # Called after a confirmed anomaly, e.g. to generate/deploy a Snort rule.
        self.on_block = on_block
        # Local IPS fallback signatures: (base command, minimum duration or None).
        self.blocked_signatures: set[Tuple[str, Optional[int]]] = set()
        self._lock = threading.Lock()
        # Process safety (ADR-009). Both optional: without them the gateway
        # behaves exactly as before (ML verdict only).
        self.lab_tank = lab_tank
        self.safety_monitor = safety_monitor
        self.twin_hold_s = twin_hold_s
        self.clock = clock
        self._diverged_until = 0.0  # Twin keeps simulated state until then
        self._timer_factory = timer_factory
        # "enforce": anomaly = ML OR process-safety violation (ADR-009).
        # "advisory": the ML score is computed and reported, but only the
        # process-safety check decides (ADR-010: the SWaT-trained model is
        # out of distribution for the lab tank).
        if ml_mode not in ("enforce", "advisory"):
            raise ValueError("ml_mode must be 'enforce' or 'advisory'")
        self.ml_mode = ml_mode
        # Calibration error the network rule thresholds tolerate (see
        # LabTankModel.always_unsafe_duration_s).
        self.rule_rate_tolerance = rule_rate_tolerance
        # The safety check predicts with rates this fraction faster than
        # calibrated, so a real tank that fills/drains faster than the Twin
        # believes is still caught (0 = calibrated rates, ADR-009 default).
        if not 0.0 <= safety_rate_margin < 1.0:
            raise ValueError("safety_rate_margin must be in [0, 1)")
        self.safety_rate_margin = safety_rate_margin
        self._auto_off = None
        self._auto_off_generation = 0
        # True once Main SCADA was handed back to firmware auto control
        # (end of a PUMP OFF hold); PUMP ON then needs REMOTE ENABLE first.
        self._physical_auto = False

    # -- telemetry window ---------------------------------------------------
    def _frame_window(self, now: datetime, size: int, client: ClientInfo) -> List[PacketEvent]:
        """Frames received in the last window, as telemetry packet events."""
        self._frames.append((now, size, client))
        while self._frames and now - self._frames[0][0] > self.window:
            self._frames.popleft()
        return [
            PacketEvent(src_ip=c.src_ip, dst_ip=c.dst_ip, src_port=c.src_port,
                        dst_port=c.dst_port, protocol=c.protocol, size=frame_size,
                        timestamp=stamp)
            for stamp, frame_size, c in self._frames
        ]

    # -- Digital Twin -------------------------------------------------------
    @property
    def twin_diverged(self) -> bool:
        return self.clock() < self._diverged_until

    def _read_physical(self) -> Optional[float]:
        """Read-only physical tank reading; syncs the Twin unless it diverged.

        Returns the measured distance (cm) or None when unavailable.
        """
        if self.lab_tank is None:
            return None
        reader = getattr(self.forwarder, "status", None)
        if reader is None:
            return None
        try:
            reading = reader()
        except Exception as exc:
            LOG.warning("Physical status read failed: %s", exc)
            return None
        if not reading or reading.get("LIT101") is None:
            return None
        distance = float(reading["LIT101"])
        if not self.twin_diverged:
            pump = reading.get("p101")
            self.lab_tank.sync_from_physical(distance, None if pump is None else bool(pump))
        return distance

    def _apply_to_twin(self, parsed: ParsedCommand) -> Dict:
        twin = self.orchestrator.digital_twin
        twin.apply_actions({"p101": COMMANDS[parsed.base]})
        state = twin.step()
        state["p101"] = twin.state.p101
        if self.lab_tank is not None:
            self.lab_tank.apply_pump(parsed.base == "PUMP ON", parsed.duration_s)
            state.update(self.lab_tank.snapshot())
        self.orchestrator.state_manager.transition(state)
        return state

    @staticmethod
    def _has_process_effect(parsed: ParsedCommand) -> bool:
        """Commands the safety check evaluates. A plain PUMP OFF is the
        emergency stop and is never vetoed by the process-safety check."""
        return parsed.base == "PUMP ON" or (parsed.base == "PUMP OFF" and bool(parsed.duration_s))

    def _safety_check(self, parsed: ParsedCommand, physical_distance: Optional[float]):
        if self.safety_monitor is None or self.lab_tank is None \
                or not self._has_process_effect(parsed):
            return None
        scale = 1.0 + self.safety_rate_margin
        if parsed.base == "PUMP ON":
            prediction = self.lab_tank.predict(parsed.duration_s,
                                               start_distance_cm=physical_distance,
                                               rate_scale=scale)
        else:
            prediction = self.lab_tank.predict_hold(parsed.duration_s,
                                                    start_distance_cm=physical_distance,
                                                    rate_scale=scale)
        return self.safety_monitor.evaluate(prediction)

    # -- Main SCADA ---------------------------------------------------------
    def _cancel_auto_off(self) -> None:
        self._auto_off_generation += 1
        if self._auto_off is not None:
            self._auto_off.cancel()
            self._auto_off = None

    def _forward(self, parsed: ParsedCommand) -> str:
        self._cancel_auto_off()
        if parsed.base == "PUMP ON" and self._physical_auto:
            # Take control back from the firmware's auto mode first.
            self.forwarder.send("REMOTE ENABLE")
        reply = self.forwarder.send(parsed.base)
        if parsed.base == "PUMP OFF":
            self._physical_auto = False  # firmware: PUMP OFF switches to remote
        if parsed.duration_s and "ACK" in reply:
            # End of a timed run: stop. End of a timed hold: auto control.
            action = "PUMP OFF" if parsed.base == "PUMP ON" else "REMOTE DISABLE"
            generation = self._auto_off_generation
            timer = self._timer_factory(parsed.duration_s, self._auto_stop,
                                        args=(generation, action))
            timer.daemon = True
            self._auto_off = timer
            timer.start()
        return reply

    def _auto_stop(self, generation: int, action: str = "PUMP OFF") -> None:
        """End of an approved timed run (stop) or hold (back to auto mode)."""
        with self._lock:
            if generation != self._auto_off_generation:
                return  # superseded by a newer command
            self._auto_off = None
            try:
                reply = self.forwarder.send(action)
                if action == "REMOTE DISABLE" and "ACK" in reply:
                    self._physical_auto = True
            except Exception as exc:
                reply = f"FAILED ({exc})"
        what = "timed run finished" if action == "PUMP OFF" else "hold finished"
        print(f"{datetime.now():%H:%M:%S} | {what} -> Main SCADA {action}: {reply}",
              flush=True)

    def close(self) -> None:
        with self._lock:
            self._cancel_auto_off()

    # -- pipeline -----------------------------------------------------------
    def handle(self, raw: bytes, client: ClientInfo = UART_CLIENT) -> GatewayResult:
        with self._lock:
            result = self._handle(raw, client)
        result.client = client
        if result.anomaly_confirmed and result.command and self.on_block:
            try:
                self.on_block(result.command, client)
            except Exception:
                LOG.exception("Block hook failed (rule generation/deployment)")
        return result

    def rule_min_duration(self, base: str, duration_s: Optional[int]) -> Optional[int]:
        """Minimum duration a network rule for this timed command should match.

        With the Twin's tank model this is the physics-derived duration that
        is unsafe from every level (no false positives at the network layer,
        whatever the tank level); otherwise the observed duration.
        """
        if not duration_s or self.lab_tank is None:
            return duration_s
        physics = self.lab_tank.always_unsafe_duration_s(base == "PUMP ON",
                                                         self.rule_rate_tolerance)
        return duration_s if physics is None else physics

    def _signature_key(self, parsed: ParsedCommand) -> Tuple[str, Optional[int]]:
        return parsed.base, self.rule_min_duration(parsed.base, parsed.duration_s)

    def _matches_blocked(self, parsed: ParsedCommand) -> bool:
        for base, minimum in self.blocked_signatures:
            if base != parsed.base:
                continue
            if minimum is None and parsed.duration_s is None:
                return True
            if minimum is not None and parsed.duration_s is not None \
                    and parsed.duration_s >= minimum:
                return True
        return False

    def _status(self) -> GatewayResult:
        if self.lab_tank is None:
            return GatewayResult("STATUS", "INVALID", "ERROR: UNKNOWN COMMAND", False,
                                 reason="no Twin tank model")
        self._read_physical()
        reply = "\r\n".join(self.lab_tank.status_lines())
        source = "Twin (diverged: simulated state)" if self.twin_diverged else "Twin (synced)"
        return GatewayResult("STATUS", "STATUS", reply, False,
                             twin_state=self.lab_tank.snapshot(), reason=source)

    def _handle(self, raw: bytes, client: ClientInfo) -> GatewayResult:
        parsed = parse_command(raw)
        if parsed is None:
            return GatewayResult(None, "INVALID", "ERROR: UNKNOWN COMMAND", False,
                                 reason="not an allowlisted command")
        if parsed.base == "STATUS":
            return self._status()
        command = parsed.text

        # Local IPS fallback: signatures from confirmed anomalies drop before
        # the Twin. On the TCP path pfSense/Snort should already have dropped
        # these, so reaching here means the pfSense rule is not active.
        if self._matches_blocked(parsed):
            where = ("pfSense rule not active yet; dropped by local fallback"
                     if client.protocol == "tcp" else
                     "matched IPS signature from earlier anomaly")
            return GatewayResult(command, "DROP", None, False, reason=where)

        # Physical -> Twin (read only), then predict the command's effect
        # before it is applied anywhere.
        physical_distance = self._read_physical()
        no_real_level = (physical_distance is None and self._has_process_effect(parsed)
                         and self.safety_monitor is not None
                         and getattr(self.forwarder, "reads_physical", False))
        # Without a real reading the prediction starts from the Twin's own
        # estimate (last real reading, or empty if never synced).
        safety = self._safety_check(parsed, physical_distance)
        if no_real_level:
            if safety is not None and safety.violation:
                # The command overfills/drains even from the Twin's estimate:
                # a confirmed process-safety anomaly (rule is generated).
                safety = replace(safety, reason=safety.reason + " [Twin estimate; no real level]")
            else:
                # Not provably harmful, but not provably safe for the real
                # tank either: fail closed in the Twin, no rule.
                twin_state = self._apply_to_twin(parsed)
                self._diverge(parsed)
                return GatewayResult(command, "BLOCK", TWIN_ACKS[parsed.base], False,
                                     twin_state=twin_state, safety=safety,
                                     reason="no real tank level (sensor NO ECHO / read failed) "
                                            "and no predicted violation: failed closed, no rule")

        twin_state = self._apply_to_twin(parsed)
        packets = self._frame_window(datetime.now(), len(raw), client)
        violation = bool(safety is not None and safety.violation)
        try:
            summary = self.orchestrator.process_packet_batch(packets)
            detection = self.orchestrator.detection_history[-1]
            ml_anomaly = summary["decision"] != "ALLOW"
            score = float(detection.ensemble_score)
            threshold = float(self.orchestrator.anomaly_detector.threshold)
        except Exception as exc:
            LOG.exception("Detection pipeline failed")
            if not violation:
                if parsed.base == "PUMP OFF":
                    reply = self._forward(parsed)
                    return GatewayResult(command, "SAFE_STOP", reply, True,
                                         main_scada_reply=reply, twin_state=twin_state,
                                         reason=f"detection error ({exc}); stop forwarded")
                self._diverge(parsed)
                return GatewayResult(command, "BLOCK", TWIN_ACKS[parsed.base], False,
                                     twin_state=twin_state, safety=safety,
                                     reason=f"detection error ({exc}); failed closed")
            # The deterministic safety check alone confirms this anomaly.
            ml_anomaly, score, threshold = False, None, None

        from decision_engine import Decision, DecisionEngine
        enforced_ml = ml_anomaly if self.ml_mode == "enforce" else False
        verdict = DecisionEngine.combine(enforced_ml, safety)
        if verdict.decision == Decision.ALLOW:
            reply = self._forward(parsed)
            return GatewayResult(command, "ALLOW", reply, True, score, threshold,
                                 main_scada_reply=reply, twin_state=twin_state, safety=safety,
                                 reason="normal; forwarded to Main SCADA",
                                 ml_anomaly=ml_anomaly)

        self.blocked_signatures.add(self._signature_key(parsed))
        self._diverge(parsed)
        return GatewayResult(command, "BLOCK", TWIN_ACKS[parsed.base], False, score, threshold,
                             twin_state=twin_state, safety=safety,
                             reason=f"{verdict.reason}; handled by Twin only, "
                                    f"signature added to IPS",
                             anomaly_confirmed=True, ml_anomaly=ml_anomaly)

    def _diverge(self, parsed: ParsedCommand) -> None:
        """The Twin now holds state the real plant does not: stop resyncing."""
        if self.lab_tank is None:
            return
        run = parsed.duration_s or self.lab_tank.params.default_horizon_s
        self._diverged_until = max(self._diverged_until, self.clock() + run + self.twin_hold_s)


def format_result(result: GatewayResult) -> str:
    stamp = datetime.now().strftime("%H:%M:%S")
    client = result.client
    origin = "UART" if client.protocol == "uart" else f"TCP {client.src_ip}:{client.src_port}"
    parts = [stamp, f"{origin} {result.command or 'INVALID'}"]
    if result.decision == "STATUS":
        state = result.twin_state or {}
        return " | ".join(parts + [
            f"Twin tank {state.get('tank_level_pct')}% ({state.get('tank_distance_cm')} cm) "
            f"pump={'ON' if state.get('tank_pump_on') else 'OFF'}",
            f"answered from {result.reason}"])
    state = result.twin_state or {}
    if "tank_level_pct" in state:
        overflow = (" OVERFLOW" if state.get("tank_overflow") else
                    " LOW/DRAINED" if state.get("tank_low") else "")
        parts.append(f"Twin tank {state['tank_level_pct']}% ({state['tank_distance_cm']} cm) "
                     f"pump={'ON' if state.get('tank_pump_on') else 'OFF'}{overflow}")
    elif state:
        parts.append(f"Twin p101={state.get('p101')} "
                     f"LIT101={state.get('LIT101')} "
                     f"FIT101={state.get('FIT101')}")
    if result.safety is not None and result.safety.predicted_level_pct is not None:
        flag = "VIOLATION" if result.safety.violation else "ok"
        kind = "peak" if result.safety.limit_name == "HH" else "min"
        parts.append(f"Safety {kind} {result.safety.predicted_level_pct:.0f}%/"
                     f"{result.safety.limit_name} {result.safety.limit_pct:.0f}% {flag}")
    if result.score is not None:
        ml_flag = result.ml_anomaly if result.ml_anomaly is not None \
            else result.decision == "BLOCK"
        verdict = "ANOMALY" if ml_flag else "NORMAL"
        parts.append(f"AD {verdict} score={result.score:.3f} thr={result.threshold:.3f}")
    parts.append(result.decision)
    if result.forwarded:
        parts.append(f"Arduino: {result.main_scada_reply}")
    else:
        parts.append(result.reason)
    return " | ".join(parts)


class SnortRuleEnforcer:
    """On BLOCK: Rule Generator -> local rules file -> pfSense Snort (background)."""

    def __init__(self, rules_path: str, deployer=None,
                 min_duration_fn: Optional[Callable[[str, Optional[int]], Optional[int]]] = None):
        from snort_integration import SnortRuleManager
        # Maps (command, observed duration) to the rule's minimum duration;
        # wired to UartTwinGateway.rule_min_duration (physics-derived).
        self.min_duration_fn = min_duration_fn
        # Long expiry: the demo rule should stay until explicitly cleared.
        self.rule_manager = SnortRuleManager(rules_path=rules_path, blocking=True,
                                             expiration_seconds=7 * 24 * 3600)
        self.deployer = deployer
        self.threads: List[threading.Thread] = []

    def __call__(self, command: str, client: ClientInfo) -> None:
        if client.protocol != "tcp":
            print(f"      (no Snort rule: {client.protocol.upper()} traffic never passes "
                  f"through pfSense)", flush=True)
            return
        parsed = parse_command(command.encode("ascii", errors="replace"))
        if parsed is None:
            return
        # SEM signature: the command, its run duration (if any) and the
        # destination port. Never the source IP.
        entry = {"command": parsed.base, "dst_port": client.dst_port}
        if parsed.duration_s:
            minimum = parsed.duration_s
            if self.min_duration_fn is not None:
                minimum = self.min_duration_fn(parsed.base, parsed.duration_s) or minimum
            entry["duration_s"] = minimum
        signature = {"line_commands": [entry]}
        result = self.rule_manager.export_signature(signature)
        for rule in result["rules"]:
            print(f"      Snort rule generated -> {result['path']}\n        {rule}", flush=True)
        if self.deployer and result["rules"]:
            thread = threading.Thread(target=self._deploy, args=(result["rules"],), daemon=True)
            thread.start()
            self.threads.append(thread)

    def _deploy(self, rules: List[str]) -> None:
        try:
            block = self.deployer.deploy(rules)
            print(f"      pfSense: rule deployed to {self.deployer.host}:"
                  f"{self.deployer.rules_path}, Snort validated + reloaded "
                  f"({len(block)} Capstone rule(s) active)", flush=True)
            persist_error = getattr(self.deployer, "last_persist_error", None)
            print("      pfSense: saved to config (visible in web UI)" if not persist_error
                  else f"      pfSense: active, but NOT saved to config: {persist_error}",
                  flush=True)
        except Exception as exc:
            print(f"      pfSense deploy FAILED: {exc}", flush=True)


def _process_line(line: bytes, gateway: "UartTwinGateway", client: ClientInfo) -> Optional[bytes]:
    result = gateway.handle(line, client)
    print(format_result(result), flush=True)
    if result.reply is None:
        return None
    return result.reply.encode("ascii", errors="replace") + b"\r\n"


def serve(link, gateway: UartTwinGateway, stop: threading.Event) -> None:
    """Read newline-terminated commands from a serial link and reply."""
    buffer = bytearray()
    overflow = False
    while not stop.is_set():
        chunk = link.read(1)
        if not chunk:
            continue
        if chunk == b"\r":
            continue
        if chunk != b"\n":
            if len(buffer) < MAX_LINE_BYTES:
                buffer += chunk
            else:
                overflow = True
            continue
        line, buffer = bytes(buffer), bytearray()
        if overflow:
            overflow = False
            link.write(b"ERROR: COMMAND TOO LONG\r\n")
            continue
        if not line.strip():
            continue
        reply = _process_line(line, gateway, UART_CLIENT)
        if reply is not None:
            link.write(reply)
            link.flush()


def make_tcp_server(host: str, port: int, gateway: UartTwinGateway):
    """Threaded TCP server: one line command per line, one reply line each."""
    import socketserver

    class Handler(socketserver.StreamRequestHandler):
        timeout = 300  # idle clients are disconnected

        def handle(self) -> None:
            local_ip, local_port = self.connection.getsockname()[:2]
            client = ClientInfo(src_ip=self.client_address[0], src_port=self.client_address[1],
                                dst_ip=local_ip, dst_port=local_port, protocol="tcp")
            print(f"{datetime.now():%H:%M:%S} | TCP connect {client.src_ip}:{client.src_port}",
                  flush=True)
            while True:
                try:
                    raw = self.rfile.readline(MAX_LINE_BYTES + 1)
                except OSError:
                    return
                if not raw:
                    return
                if len(raw) > MAX_LINE_BYTES and not raw.endswith(b"\n"):
                    self.wfile.write(b"ERROR: COMMAND TOO LONG\r\n")
                    return
                line = raw.strip(b"\r\n")
                if not line.strip():
                    continue
                reply = _process_line(line, gateway, client)
                if reply is not None:
                    self.wfile.write(reply)

    class Server(socketserver.ThreadingTCPServer):
        daemon_threads = True
        allow_reuse_address = True

    return Server((host, port), Handler)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    link_group = parser.add_mutually_exclusive_group()
    link_group.add_argument("--listen", metavar="HOST:PORT",
                            help="Accept Kali commands over TCP (through pfSense), "
                                 "e.g. 0.0.0.0:5021")
    link_group.add_argument("--kali-port", default=None,
                            help="Accept Kali commands over a serial port (default /dev/ttyS0)")
    parser.add_argument("--kali-baudrate", type=int, default=9600)
    parser.add_argument("--arduino-port", default="/dev/ttyUSB0")
    parser.add_argument("--arduino-baudrate", type=int, default=9600)
    parser.add_argument("--arduino-startup-wait", type=float, default=2.5,
                        help="Seconds to wait after opening (covers the Nano's reset/boot)")
    parser.add_argument("--no-arduino-reset", action="store_true",
                        help="Keep DTR low so opening the port does not reset the Nano "
                             "(default resets once; the sketch boots with the pump OFF)")
    parser.add_argument("--dry-run-arduino", action="store_true",
                        help="Do not open the Arduino; log what would be forwarded")
    parser.add_argument("--model", default="anomaly_detection_ensemble.pkl")
    parser.add_argument("--threshold", type=float, default=None,
                        help="Override anomaly threshold (0 forces BLOCK for a lab test)")
    parser.add_argument("--rules", default="snort_dt_commands.rules",
                        help="Local file for generated Snort rules")
    parser.add_argument("--deploy-pfsense", action="store_true",
                        help="Deploy generated rules to pfSense Snort (TCP mode only)")
    parser.add_argument("--pfsense-config", default="pfsense-deployment.json")
    parser.add_argument("--pfsense-instance", default="snort_23719_em0")
    parser.add_argument("--window-seconds", type=float, default=5.0)
    parser.add_argument("--ml-mode", choices=("advisory", "enforce"), default="advisory",
                        help="advisory (default, ADR-010): ML score is reported, process "
                             "safety decides; enforce: anomaly = ML OR safety (ADR-009)")
    parser.add_argument("--rule-rate-tolerance", type=float, default=0.2,
                        help="Fraction the real fill/drain rate may be slower than "
                             "calibrated; sets the physics-derived Snort rule threshold")
    parser.add_argument("--safety-rate-margin", type=float, default=0.0,
                        help="Predict overfill/drain with rates this fraction faster than "
                             "calibrated (conservative safety check)")
    tank = parser.add_argument_group("lab tank model + process safety (ADR-009)")
    tank.add_argument("--tank-full-cm", type=float, default=2.0,
                      help="Sensor distance at the 'full' line (firmware FULL_DISTANCE)")
    tank.add_argument("--tank-empty-cm", type=float, default=8.0,
                      help="Sensor distance at the 'empty' line (firmware EMPTY_DISTANCE)")
    tank.add_argument("--tank-rim-cm", type=float, default=1.0,
                      help="Sensor distance where water spills over the rim")
    tank.add_argument("--tank-fill-rate", type=float, default=0.1,
                      help="Level rise in cm/s while the pump runs (calibrate on the real tank)")
    tank.add_argument("--tank-drain-rate", type=float, default=0.0,
                      help="Level fall in cm/s through the outlet while the pump is off "
                           "(calibrate; 0 = no outlet, drain check never triggers)")
    tank.add_argument("--tank-bottom-cm", type=float, default=22.0,
                      help="Sensor distance to the tank bottom (runs dry)")
    tank.add_argument("--tank-flow", type=float, default=7.0,
                      help="Flow (L/min) the Twin reports while the pump runs")
    tank.add_argument("--tank-horizon", type=float, default=10.0,
                      help="Seconds assumed for an open-ended PUMP ON in the safety check")
    tank.add_argument("--hh-level", type=float, default=100.0,
                      help="High-high level limit in %% for the process-safety check")
    tank.add_argument("--ll-level", type=float, default=0.0,
                      help="Low-low level limit in %% (0 = the empty line) for "
                           "PUMP OFF <seconds> holds")
    tank.add_argument("--twin-hold", type=float, default=300.0,
                      help="Seconds the Twin keeps a blocked (simulated) state before "
                           "resyncing from the real tank")
    tank.add_argument("--no-process-safety", action="store_true",
                      help="Disable the process-safety check (ML verdict only)")
    args = parser.parse_args()
    if args.deploy_pfsense and not args.listen:
        parser.error("--deploy-pfsense needs --listen: serial traffic never crosses pfSense")
    tcp_bind = None
    if args.listen:
        host, _, port_text = args.listen.rpartition(":")
        try:
            tcp_bind = (host or "0.0.0.0", int(port_text))
        except ValueError:
            parser.error("--listen must be HOST:PORT, e.g. 0.0.0.0:5021")
    kali_port = args.kali_port or "/dev/ttyS0"

    logging.basicConfig(level=logging.WARNING, format="%(asctime)s %(levelname)s %(message)s")
    LOG.setLevel(logging.INFO)

    from orchestrator import IntegrationOrchestrator

    # Load detection before touching hardware: if the model cannot load,
    # nothing is ever forwarded to the physical pump.
    orchestrator = IntegrationOrchestrator(
        detector_model_path=args.model,
        use_real_network=False,
        firewall_enabled=False,
        dry_run=True,
        enable_digital_twin=True,
    )
    if args.threshold is not None:
        orchestrator.anomaly_detector.set_threshold(args.threshold)

    deployer = None
    if args.deploy_pfsense:
        from pfsense_deployer import PfSenseDeployer, managed_rules
        deployer = PfSenseDeployer.from_config(args.pfsense_config, args.pfsense_instance)
        print(f"[0/2] Checking pfSense Snort at {deployer.host} ...", flush=True)
        count = len(managed_rules(deployer.read_rules_file()))
        print(f"      reachable; {deployer.rules_path} has {count} Capstone rule(s)", flush=True)
    enforcer = SnortRuleEnforcer(args.rules, deployer)

    if args.dry_run_arduino:
        forwarder: Forwarder = DryRunForwarder()
    else:
        print(f"[1/2] Connecting to Arduino on {args.arduino_port} (sending REMOTE ENABLE)...",
              flush=True)
        forwarder = ArduinoForwarder(args.arduino_port, args.arduino_baudrate,
                                     args.arduino_startup_wait,
                                     reset_on_open=not args.no_arduino_reset)
        print("      Arduino replied; remote mode enabled", flush=True)
    from lab_tank import LabTankModel, LabTankParams  # Digital Twin/ (path set by orchestrator)
    from process_safety import ProcessSafetyMonitor
    tank_params = LabTankParams(
        full_distance_cm=args.tank_full_cm, empty_distance_cm=args.tank_empty_cm,
        rim_distance_cm=args.tank_rim_cm, bottom_distance_cm=args.tank_bottom_cm,
        fill_rate_cm_per_s=args.tank_fill_rate,
        drain_rate_cm_per_s=args.tank_drain_rate, flow_l_min=args.tank_flow,
        default_horizon_s=args.tank_horizon)
    lab_tank = LabTankModel(tank_params)
    safety = None if args.no_process_safety else ProcessSafetyMonitor(args.hh_level,
                                                                       args.ll_level)
    gateway = UartTwinGateway(orchestrator, forwarder, args.window_seconds, on_block=enforcer,
                              lab_tank=lab_tank, safety_monitor=safety,
                              twin_hold_s=args.twin_hold, ml_mode=args.ml_mode,
                              rule_rate_tolerance=args.rule_rate_tolerance,
                              safety_rate_margin=args.safety_rate_margin)
    enforcer.min_duration_fn = gateway.rule_min_duration
    initial = gateway._read_physical()
    full_run = (tank_params.empty_distance_cm - tank_params.full_distance_cm) \
        / tank_params.fill_rate_cm_per_s
    print(f"      Twin tank: {lab_tank.snapshot()['tank_level_pct']}% "
          f"({'synced from real tank' if initial is not None else 'no physical reading; '
             'starts empty'}); empty->full {full_run:.0f}s at {tank_params.fill_rate_cm_per_s} cm/s; "
          f"drain {tank_params.drain_rate_cm_per_s} cm/s; process safety "
          f"{'OFF' if safety is None else f'HH {args.hh_level:.0f}% / LL {args.ll_level:.0f}%'}",
          flush=True)
    if initial is None and getattr(forwarder, "reads_physical", False):
        print("      WARNING: Arduino reports no tank level (Distance: NO ECHO). PUMP ON is "
              "refused (fail closed) until the ultrasonic sensor gives readings.", flush=True)
    target = "DRY-RUN (no Arduino)" if args.dry_run_arduino else args.arduino_port

    if tcp_bind:
        print(f"[2/2] Listening for Kali on TCP {tcp_bind[0]}:{tcp_bind[1]}...", flush=True)
        try:
            server = make_tcp_server(tcp_bind[0], tcp_bind[1], gateway)
        except Exception:
            forwarder.close()
            raise
        ips = "pfSense Snort (auto-deploy)" if deployer else f"rules file {args.rules}"
        print(f"Gateway ready: Kali TCP :{tcp_bind[1]} (via pfSense) -> Digital Twin -> "
              f"AD/SEM -> Main SCADA {target}; IPS: {ips}", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("Stopping gateway", flush=True)
        finally:
            server.server_close()
            for thread in enforcer.threads:
                thread.join(timeout=30)
            gateway.close()
            forwarder.close()
        return 0

    import serial
    print(f"[2/2] Opening Kali serial link {kali_port}...", flush=True)
    try:
        link = serial.serial_for_url(kali_port, baudrate=args.kali_baudrate, timeout=0.5)
    except Exception:
        gateway.close()
        forwarder.close()
        raise
    print(f"UART gateway ready: Kali on {kali_port} -> Digital Twin -> AD/SEM -> "
          f"Main SCADA {target}", flush=True)
    stop = threading.Event()
    try:
        serve(link, gateway, stop)
    except KeyboardInterrupt:
        print("Stopping gateway", flush=True)
    finally:
        stop.set()
        link.close()
        gateway.close()
        forwarder.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
