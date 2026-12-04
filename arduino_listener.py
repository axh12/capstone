#!/usr/bin/env python3
"""Persistent, read-only listener for the Arduino USB telemetry stream."""
from __future__ import annotations

import argparse
import json
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from physical_stage1 import ArduinoSerialStage1Connector


class PrettyFormatter:
    """Render firmware output as one human-readable line per reading.

    Handles both the compact ``TEL,millis,flow,distance,level,pump`` lines and
    the multi-line STATUS reply (``Distance: ...`` / ``Flow:...`` /
    ``Pump command: ...``). A trailing ``*`` marks a cached (stale) value.
    """

    def __init__(self) -> None:
        self._pending: dict = {}
        self._last_level = None  # last level % reported by TEL lines

    @staticmethod
    def _row(flow, distance, cached, level, pump) -> str:
        mark = "*" if cached else ""
        stamp = datetime.now().strftime("%H:%M:%S")
        if distance is None:
            dist_txt, level_txt = "NO ECHO", "N/A"
        else:
            dist_txt = f"{distance:g} cm{mark}"
            level_txt = "N/A" if level is None else f"{level:.1f}%{mark}"
        flow_txt = "N/A" if flow is None else f"{flow:.2f} L/min"
        return f"{stamp} | Flow: {flow_txt} | Distance: {dist_txt} | Level: {level_txt} | Pump: {pump or 'N/A'}"

    def feed(self, line: str):
        """Return a formatted row when ``line`` completes a reading, else None."""
        fields = [f.strip() for f in line.split(",")]
        if len(fields) >= 6 and fields[0].upper() == "TEL":
            try:
                flow, distance, level = float(fields[2]), float(fields[3]), float(fields[4])
            except ValueError:
                return None
            level = level if level >= 0 else None
            self._last_level = level
            return self._row(flow, distance if distance >= 0 else None, False,
                             level, fields[5].upper())

        if re.match(r"Distance:\s*NO ECHO", line, re.I):
            self._pending.update(distance=None, cached=False)
        elif m := re.match(r"Distance:\s*(-?\d+(?:\.\d+)?)\s*cm(\*)?", line, re.I):
            value = float(m.group(1))
            self._pending.update(distance=value if value >= 0 else None,
                                 cached=bool(m.group(2)))
        elif m := re.match(r"Flow:\s*(-?\d+(?:\.\d+)?)", line, re.I):
            self._pending["flow"] = float(m.group(1))
        elif m := re.match(r"Level:\s*(?:N/A|(-?\d+(?:\.\d+)?)\s*%)", line, re.I):
            # v2 firmware reports level directly; older sketches do not.
            self._pending["level"] = float(m.group(1)) if m.group(1) else None
        elif m := re.match(r"Pump command:\s*(ON|OFF)", line, re.I):
            p = self._pending
            self._pending = {}
            if "distance" not in p and "flow" not in p:
                return None
            level = p["level"] if "level" in p else self._last_level
            return self._row(p.get("flow"), p.get("distance"), p.get("cached", False),
                             level, m.group(1).upper())
        elif line.startswith(("ACK", "ERROR")):
            return f"{datetime.now().strftime('%H:%M:%S')} | {line}"
        return None


def open_connection(port: str, baudrate: int, timeout: float, reset_on_open: bool = False):
    try:
        import serial
    except ImportError as exc:
        raise RuntimeError("Install pyserial in the active virtual environment") from exc

    connection = serial.Serial(
        port=None,
        baudrate=baudrate,
        timeout=timeout,
        dsrdtr=False,
        rtscts=False,
    )
    # Keep DTR deasserted by default so opening the port does not reset the
    # Nano (a reset re-runs setup() and can glitch the pump relay output).
    if not reset_on_open:
        connection.dtr = False
    connection.rts = False
    connection.port = port
    connection.open()
    return connection


def listen(args: argparse.Namespace) -> None:
    output = open(args.jsonl, "a", encoding="utf-8") if args.jsonl else None
    try:
        while True:
            try:
                print(f"Listening on {args.port} at {args.baudrate} baud", flush=True)
                with open_connection(args.port, args.baudrate, args.timeout,
                                     reset_on_open=args.reset_on_open) as connection:
                    time.sleep(args.startup_wait)
                    if hasattr(connection, "reset_input_buffer"):
                        connection.reset_input_buffer()
                    state = {}
                    formatter = PrettyFormatter()
                    next_status = 0.0
                    while True:
                        now = time.monotonic()
                        if now >= next_status:
                            connection.write(b"STATUS\n")
                            connection.flush()
                            next_status = now + args.poll_interval
                        raw = connection.read_until(b"\n", 512)  # bounded; readline() ignores timeout
                        if not raw:
                            continue
                        line = raw.decode("utf-8", errors="replace").strip()
                        if not line:
                            continue
                        ArduinoSerialStage1Connector._parse_line(line, state)
                        record = {
                            "timestamp": datetime.now(timezone.utc).isoformat(),
                            "raw": line,
                            "state": dict(state),
                        }
                        serialized = json.dumps(record, sort_keys=True)
                        if args.json:
                            print(serialized, flush=True)
                        elif (row := formatter.feed(line)) is not None:
                            print(row, flush=True)
                        if output:
                            output.write(serialized + "\n")
                            output.flush()
            except (OSError, RuntimeError) as exc:
                print(f"Serial connection unavailable: {exc}", file=sys.stderr, flush=True)
                time.sleep(args.reconnect_delay)
    finally:
        if output:
            output.close()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", default="/dev/ttyUSB0")
    parser.add_argument("--baudrate", type=int, default=9600)
    parser.add_argument("--timeout", type=float, default=1.0)
    parser.add_argument("--startup-wait", type=float, default=3.0)
    parser.add_argument("--poll-interval", type=float, default=2.0,
                        help="Seconds between STATUS requests; the port stays open")
    parser.add_argument("--reconnect-delay", type=float, default=2.0)
    parser.add_argument("--reset-on-open", action="store_true",
                        help="Allow USB DTR to reset the Nano when opening the port (may affect pump output)")
    parser.add_argument("--json", action="store_true",
                        help="Print raw JSON records instead of the readable table")
    parser.add_argument("--jsonl", type=Path, help="Optional telemetry JSONL output file")
    args = parser.parse_args()
    if args.poll_interval < 1.0:
        parser.error("--poll-interval must be at least 1 second")
    try:
        listen(args)
    except KeyboardInterrupt:
        print("Listener stopped", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
