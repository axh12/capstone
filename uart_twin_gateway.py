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

Only ``PUMP ON`` / ``PUMP OFF`` (P101) are accepted. Detection failures fail
closed, except that ``PUMP OFF`` is still forwarded because stopping the pump
is the safe state. An anomalous ``PUMP OFF`` is blocked like any other anomaly.
"""
from __future__ import annotations

import argparse
import logging
import threading
from collections import deque
from dataclasses import dataclass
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
MAX_LINE_BYTES = 64
CLIENT_ID = "kali-uart"
TWIN_ID = "digital-twin-uart"


def normalize_command(raw: bytes) -> Optional[str]:
    """Return the allowlisted command for a raw line, or None."""
    text = raw.decode("ascii", errors="replace").strip().upper()
    text = " ".join(text.split())
    return text if text in COMMANDS else None


class Forwarder(Protocol):
    def send(self, command: str) -> str: ...
    def close(self) -> None: ...


class ArduinoForwarder:
    """Main SCADA adapter: the physical pump's Arduino over USB serial."""

    def __init__(self, port: str, baudrate: int, startup_wait: float,
                 reset_on_open: bool = True):
        from arduino_anomaly_gateway import PersistentArduino
        self._arduino = PersistentArduino(port, baudrate, startup_wait,
                                          reset_on_open=reset_on_open)

    def send(self, command: str) -> str:
        return self._arduino.command(command)

    def close(self) -> None:
        self._arduino.close()  # sends PUMP OFF before closing


class DryRunForwarder:
    """Stand-in for Main SCADA when no Arduino should be driven."""

    def __init__(self) -> None:
        self.sent: List[str] = []

    def send(self, command: str) -> str:
        self.sent.append(command)
        return "DRY-RUN: " + TWIN_ACKS[command]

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


class UartTwinGateway:
    """Run one serial command through the Twin, detection and enforcement."""

    def __init__(self, orchestrator, forwarder: Forwarder, window_seconds: float = 5.0,
                 on_block: Optional[Callable[[str, ClientInfo], None]] = None):
        if orchestrator.digital_twin is None:
            raise RuntimeError("Digital Twin (Physics Engine) is required")
        self.orchestrator = orchestrator
        self.forwarder = forwarder
        self.window = timedelta(seconds=window_seconds)
        self._frames: Deque[Tuple[datetime, int, ClientInfo]] = deque()
        # Called after a BLOCK decision, e.g. to generate/deploy a Snort rule.
        self.on_block = on_block
        self.blocked_signatures: set[str] = set()
        self._lock = threading.Lock()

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

    def _apply_to_twin(self, command: str) -> Dict:
        twin = self.orchestrator.digital_twin
        twin.apply_actions({"p101": COMMANDS[command]})
        state = twin.step()
        state["p101"] = twin.state.p101
        self.orchestrator.state_manager.transition(state)
        return state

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

    def _handle(self, raw: bytes, client: ClientInfo) -> GatewayResult:
        command = normalize_command(raw)
        if command is None:
            return GatewayResult(None, "INVALID", "ERROR: UNKNOWN COMMAND", False,
                                 reason="not an allowlisted command")

        # Local IPS fallback: signatures from confirmed anomalies drop before
        # the Twin. On the TCP path pfSense/Snort should already have dropped
        # these, so reaching here means the pfSense rule is not active.
        if command in self.blocked_signatures:
            where = ("pfSense rule not active yet; dropped by local fallback"
                     if client.protocol == "tcp" else
                     "matched IPS signature from earlier anomaly")
            return GatewayResult(command, "DROP", None, False, reason=where)

        twin_state = self._apply_to_twin(command)
        packets = self._frame_window(datetime.now(), len(raw), client)
        try:
            summary = self.orchestrator.process_packet_batch(packets)
            detection = self.orchestrator.detection_history[-1]
            decision = summary["decision"]
            score = float(detection.ensemble_score)
            threshold = float(self.orchestrator.anomaly_detector.threshold)
        except Exception as exc:
            LOG.exception("Detection pipeline failed")
            if command == "PUMP OFF":
                reply = self.forwarder.send(command)
                return GatewayResult(command, "SAFE_STOP", reply, True,
                                     main_scada_reply=reply, twin_state=twin_state,
                                     reason=f"detection error ({exc}); stop forwarded")
            return GatewayResult(command, "BLOCK", TWIN_ACKS[command], False,
                                 twin_state=twin_state,
                                 reason=f"detection error ({exc}); failed closed")

        if decision == "ALLOW":
            reply = self.forwarder.send(command)
            return GatewayResult(command, "ALLOW", reply, True, score, threshold,
                                 main_scada_reply=reply, twin_state=twin_state,
                                 reason="normal; forwarded to Main SCADA")

        self.blocked_signatures.add(command)
        return GatewayResult(command, "BLOCK", TWIN_ACKS[command], False, score, threshold,
                             twin_state=twin_state,
                             reason="anomaly; handled by Twin only, signature added to IPS",
                             anomaly_confirmed=True)


def format_result(result: GatewayResult) -> str:
    stamp = datetime.now().strftime("%H:%M:%S")
    client = result.client
    origin = "UART" if client.protocol == "uart" else f"TCP {client.src_ip}:{client.src_port}"
    parts = [stamp, f"{origin} {result.command or 'INVALID'}"]
    if result.twin_state:
        parts.append(f"Twin p101={result.twin_state.get('p101')} "
                     f"LIT101={result.twin_state.get('LIT101')} "
                     f"FIT101={result.twin_state.get('FIT101')}")
    if result.score is not None:
        verdict = "ANOMALY" if result.decision == "BLOCK" else "NORMAL"
        parts.append(f"AD {verdict} score={result.score:.3f} thr={result.threshold:.3f}")
    parts.append(result.decision)
    if result.forwarded:
        parts.append(f"Arduino: {result.main_scada_reply}")
    else:
        parts.append(result.reason)
    return " | ".join(parts)


class SnortRuleEnforcer:
    """On BLOCK: Rule Generator -> local rules file -> pfSense Snort (background)."""

    def __init__(self, rules_path: str, deployer=None):
        from snort_integration import SnortRuleManager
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
        signature = {"line_commands": [{"command": command, "dst_port": client.dst_port}]}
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
    gateway = UartTwinGateway(orchestrator, forwarder, args.window_seconds, on_block=enforcer)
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
            forwarder.close()
        return 0

    import serial
    print(f"[2/2] Opening Kali serial link {kali_port}...", flush=True)
    try:
        link = serial.serial_for_url(kali_port, baudrate=args.kali_baudrate, timeout=0.5)
    except Exception:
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
        forwarder.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
