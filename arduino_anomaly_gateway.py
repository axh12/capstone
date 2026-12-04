#!/usr/bin/env python3
"""Anomaly-gated HTTP command gateway for the physical Arduino pump.

Kali sends PUMP ON/OFF requests here. Each ON request is represented as a
network event and scored by the project's trained real-time anomaly detector.
Only an ALLOW decision is sent to the Arduino. PUMP OFF is always honored as
a safe stop. The Arduino firmware retains its own level/no-echo interlocks.
"""
from __future__ import annotations

import argparse
import hmac
import json
import logging
import os
import threading
import time
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from decision_engine import Decision, DecisionEngine
from feature_extractor import FeatureExtractor
from network_integration import PacketEvent
from orchestrator import IntegrationOrchestrator


LOG = logging.getLogger("arduino_anomaly_gateway")


class PersistentArduino:
    """Keep one USB serial session open so each command does not reset the Nano."""

    def __init__(self, port: str, baudrate: int, startup_wait: float,
                 reset_on_open: bool = False):
        try:
            import serial
        except ImportError as exc:
            raise RuntimeError("pyserial is required; install it in the active venv") from exc

        self._lock = threading.Lock()
        self._serial = serial.Serial(
            port=None, baudrate=baudrate, timeout=0.2, write_timeout=2.0,
            dsrdtr=False, rtscts=False,
        )
        # reset_on_open lets DTR reset the Nano once when the port opens; the
        # sketch boots with the pump OFF. Some VirtualBox USB passthrough setups
        # only deliver live data after this reset.
        if not reset_on_open:
            self._serial.dtr = False
        self._serial.rts = False
        self._serial.port = port
        self._serial.open()
        time.sleep(max(0.0, startup_wait))
        reply = self._command_with_resync("REMOTE ENABLE")
        if not reply.startswith("ACK:"):
            self.close()
            raise RuntimeError(f"Arduino did not enable remote mode: {reply}")
        LOG.info("Arduino connected on %s; remote mode enabled", port)

    # Replies meaning the firmware's line buffer held stray bytes (e.g. serial
    # noise around a reset) that were glued onto our command.
    _GARBLED_REPLIES = ("ERROR: COMMAND TOO LONG", "ERROR: UNKNOWN COMMAND")

    def _write(self, data: bytes) -> None:
        """Write with a bounded wait; a broken USB link must not hang forever."""
        import serial
        try:
            self._serial.write(data)
            # flush() = tcdrain(), which has no timeout of its own.
            deadline = time.monotonic() + 2.0
            while self._serial.out_waiting and time.monotonic() < deadline:
                time.sleep(0.01)
            if self._serial.out_waiting:
                raise serial.SerialTimeoutException("output not draining")
        except serial.SerialTimeoutException as exc:
            raise RuntimeError(
                "Serial write timed out: the Arduino/USB link is not accepting data "
                "(replug the Arduino; check USB passthrough and power)") from exc

    def _resync(self) -> None:
        """Terminate any partial line in the firmware's buffer and drop replies."""
        self._write(b"\n")
        time.sleep(0.3)
        self._serial.reset_input_buffer()

    def _command_with_resync(self, command: str) -> str:
        self._resync()
        reply = self._send_and_wait(command)
        if reply in self._GARBLED_REPLIES:
            LOG.warning("Arduino replied %r to %s; resyncing and retrying once", reply, command)
            self._resync()
            reply = self._send_and_wait(command)
        return reply

    def _send_and_wait(self, command: str, timeout: float = 3.0) -> str:
        self._write((command + "\n").encode("ascii"))
        deadline = time.monotonic() + timeout
        received = 0
        nul_bytes = 0
        text_bytes = 0
        while time.monotonic() < deadline:
            # read_until honours the port timeout and the size cap; pyserial's
            # inherited readline() does not, so a stream without newlines
            # (e.g. a flood of NUL bytes from a broken USB link) never returns.
            raw = self._serial.read_until(b"\n", 256)
            received += len(raw)
            nul_bytes += raw.count(0)
            line = raw.decode("utf-8", errors="replace").strip("\x00 \t\r\n")
            text_bytes += len(line)
            if line.startswith(("ACK:", "ERROR:")):
                return line
        if received and nul_bytes * 2 > received:
            raise RuntimeError(
                f"Serial link returns garbage ({nul_bytes} of {received} bytes are NUL) "
                f"instead of Arduino text: check the USB passthrough, cable, baud rate "
                f"and Arduino power"
            )
        if received > 64 and text_bytes == 0:
            raise RuntimeError(
                f"Serial link returns only blank/control bytes ({received} bytes, no text): "
                f"USB passthrough fault or the Arduino is rebooting (check 5V/GND wiring "
                f"for shorts), then replug the Arduino")
        raise TimeoutError(f"No Arduino acknowledgement for {command}")

    def command(self, command: str) -> str:
        with self._lock:
            return self._command_with_resync(command)

    def status(self, timeout: float = 3.0) -> dict:
        """Read-only STATUS query. Returns parsed fields, e.g.
        ``{"LIT101": 6.0, "FIT101": 0.0, "p101": 0}`` (``LIT101`` = distance cm;
        absent when there is no fresh echo or the value is cached)."""
        from physical_stage1 import ArduinoSerialStage1Connector
        state: dict = {}
        with self._lock:
            self._resync()
            self._write(b"STATUS\n")
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                raw = self._serial.read_until(b"\n", 256)
                line = raw.decode("utf-8", errors="replace").strip("\x00 \t\r\n")
                if not line:
                    continue
                ArduinoSerialStage1Connector._parse_line(line, state)
                if line.lower().startswith("pump command:"):
                    return state
        raise TimeoutError("No STATUS reply from Arduino")

    def close(self) -> None:
        serial_conn = getattr(self, "_serial", None)
        if serial_conn is None:
            return
        try:
            if serial_conn.is_open:
                with self._lock:
                    try:
                        self._send_and_wait("PUMP OFF", timeout=1.5)
                    except Exception:
                        pass
                    serial_conn.close()
        finally:
            self._serial = None


class CommandScorer:
    """Score one received command with the repository's detector and policy."""

    def __init__(self, model_path: str, threshold: float | None):
        # Reuse the project's established process-feature compatibility inputs.
        self.pipeline = IntegrationOrchestrator(
            detector_model_path=model_path,
            use_real_network=False,
            firewall_enabled=False,
            dry_run=True,
            enable_digital_twin=False,
        )
        if threshold is not None:
            self.pipeline.anomaly_detector.set_threshold(threshold)
        self._lock = threading.Lock()

    def score(self, command: str, client_ip: str, body_size: int) -> dict[str, Any]:
        event = PacketEvent(
            src_ip=client_ip,
            dst_ip="ubuntu-arduino-gateway",
            src_port=0,
            dst_port=8080,
            protocol="TCP",
            size=max(1, body_size),
            timestamp=datetime.now(),
        )
        with self._lock:
            extractor: FeatureExtractor = self.pipeline.feature_extractor
            extractor.reset_window()
            extractor.add_packet({
                "src_ip": event.src_ip,
                "dst_ip": event.dst_ip,
                "size": event.size,
                "timestamp": event.timestamp,
            })
            sensors = self.pipeline._get_sensor_data([event])
            # P1_STATE is one of the model's trained features. Include the
            # requested actuator state so the detector scores the command,
            # rather than just seeing a generic HTTP packet.
            sensors["P1_STATE"] = 1 if command == "PUMP ON" else 0
            vector = extractor.build_feature_vector(sensors)
            result = self.pipeline.anomaly_detector.predict(vector)
            decision = self.pipeline.decision_engine.decide(result, None)
            extractor.reset_window()
        return {
            "decision": decision.decision.value,
            "reason": decision.reason,
            "is_anomaly": bool(result.is_anomaly),
            "score": float(result.ensemble_score),
            "threshold": float(self.pipeline.anomaly_detector.threshold),
            "attack_type": result.attack_type,
        }


class GatewayServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def make_handler(token: str, scorer: CommandScorer, arduino: PersistentArduino):
    class Handler(BaseHTTPRequestHandler):
        server_version = "ArduinoAnomalyGateway/1.0"

        def _reply(self, status: int, payload: dict[str, Any]) -> None:
            body = json.dumps(payload, sort_keys=True).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            if self.path != "/health":
                self._reply(404, {"error": "not found"})
                return
            self._reply(200, {"status": "ready", "detector": "loaded", "arduino": "connected"})

        def do_POST(self) -> None:
            if self.path != "/pump":
                self._reply(404, {"error": "not found"})
                return
            supplied = self.headers.get("Authorization", "")
            expected = "Bearer " + token
            if not hmac.compare_digest(supplied, expected):
                self._reply(401, {"error": "unauthorized"})
                return
            try:
                size = int(self.headers.get("Content-Length", "0"))
                if not 0 < size <= 1024:
                    raise ValueError("request body must be 1..1024 bytes")
                payload = json.loads(self.rfile.read(size))
                command = str(payload.get("command", "")).strip().upper()
                if command not in {"PUMP ON", "PUMP OFF"}:
                    self._reply(400, {"error": "command must be PUMP ON or PUMP OFF"})
                    return
            except (ValueError, json.JSONDecodeError, AttributeError) as exc:
                self._reply(400, {"error": str(exc)})
                return

            client_ip = self.client_address[0]
            if command == "PUMP OFF":
                # A stop command is always permitted, including during detector
                # or model failures, so detection cannot prevent a safe stop.
                try:
                    ack = arduino.command(command)
                    status = 200 if ack.startswith("ACK:") else 409
                    self._reply(status, {"command": command, "decision": "SAFE_STOP", "arduino": ack})
                except Exception as exc:
                    LOG.exception("Arduino stop command failed")
                    self._reply(503, {"command": command, "error": str(exc)})
                return

            try:
                result = scorer.score(command, client_ip, size)
            except Exception as exc:
                LOG.exception("Anomaly scoring failed; failing closed")
                self._reply(503, {"command": command, "decision": "BLOCK", "error": str(exc)})
                return
            if result["decision"] != Decision.ALLOW.value:
                LOG.warning("BLOCK %s from %s: %s", command, client_ip, result)
                self._reply(403, {"command": command, **result, "arduino": "not sent"})
                return
            try:
                ack = arduino.command(command)
                status = 200 if ack.startswith("ACK:") else 409
                LOG.info("%s %s from %s; Arduino: %s", result["decision"], command, client_ip, ack)
                self._reply(status, {"command": command, **result, "arduino": ack})
            except Exception as exc:
                LOG.exception("Approved command could not reach Arduino")
                self._reply(503, {"command": command, **result, "error": str(exc)})

        def log_message(self, fmt: str, *args: Any) -> None:
            LOG.info("%s - %s", self.client_address[0], fmt % args)

    return Handler


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--listen", default="0.0.0.0", help="Ubuntu interface/IP; default listens on all interfaces")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--serial", default="/dev/ttyUSB0")
    parser.add_argument("--baudrate", type=int, default=9600)
    parser.add_argument("--model", default="anomaly_detection_ensemble.pkl")
    parser.add_argument("--threshold", type=float, default=None)
    parser.add_argument("--token", default=os.environ.get("ARDUINO_GATEWAY_TOKEN"),
                        help="API bearer token; preferably set ARDUINO_GATEWAY_TOKEN")
    parser.add_argument("--startup-wait", type=float, default=2.5)
    args = parser.parse_args()
    if not args.token or len(args.token) < 16:
        parser.error("set ARDUINO_GATEWAY_TOKEN to a random secret of at least 16 characters")
    if not os.path.isfile(args.model):
        parser.error(f"anomaly model not found: {args.model}")

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    # Initialize the detector first. If loading/inference setup fails, the
    # physical serial port is not opened and no pump command can be issued.
    scorer = CommandScorer(args.model, args.threshold)
    arduino = PersistentArduino(args.serial, args.baudrate, args.startup_wait)
    server = GatewayServer((args.listen, args.port), make_handler(args.token, scorer, arduino))
    LOG.info("Listening on %s:%s; only anomaly-approved PUMP ON reaches the Arduino", args.listen, args.port)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        LOG.info("Stopping gateway")
    finally:
        server.server_close()
        arduino.close()


if __name__ == "__main__":
    main()
