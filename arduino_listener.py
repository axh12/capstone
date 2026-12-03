#!/usr/bin/env python3
"""Persistent, read-only listener for the Arduino USB telemetry stream."""
from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from physical_stage1 import ArduinoSerialStage1Connector


def open_connection(port: str, baudrate: int, timeout: float):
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
                with open_connection(args.port, args.baudrate, args.timeout) as connection:
                    time.sleep(args.startup_wait)
                    if hasattr(connection, "reset_input_buffer"):
                        connection.reset_input_buffer()
                    state = {}
                    next_status = 0.0
                    while True:
                        now = time.monotonic()
                        if now >= next_status:
                            connection.write(b"STATUS\n")
                            connection.flush()
                            next_status = now + args.poll_interval
                        raw = connection.readline()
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
                        print(serialized, flush=True)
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
