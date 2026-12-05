"""Stage-1 synchronization and mediated command/state exchange.

The default connector is read-only. Bidirectional Modbus communication is
available through ``ModbusBidirectionalStage1Connector``, but it requires
explicit state/command register maps and ``enable_writeback=True``.
"""
from __future__ import annotations

import json
import math
import re
import struct
import threading
import time
from typing import Any, Dict, Mapping, Protocol


class Stage1Connector(Protocol):
    def read_state(self) -> Dict[str, Any]: ...
    def read_commands(self) -> Dict[str, int]: ...
    def publish_state(self, state: Mapping[str, Any]) -> None: ...


class NullStage1Connector:
    """Safe default when no physical Stage 1 is configured."""

    def read_state(self) -> Dict[str, Any]:
        return {}

    def read_commands(self) -> Dict[str, int]:
        return {}

    def publish_state(self, state: Mapping[str, Any]) -> None:
        return None


class ArduinoSerialStage1Connector:
    """Read Arduino telemetry over USB serial.

    The connector is deliberately read-only unless ``enable_actuation`` is
    explicitly set.  The Arduino firmware must implement the line protocol
    used here (``STATUS`` and ``PUMP ON/OFF``). ``p101`` represents the
    commanded relay state because this hardware has no physical feedback
    sensor. No command is sent during construction or a normal state read.
    """

    _DISTANCE = re.compile(r"Distance:\s*(-?\d+(?:\.\d+)?)\s*cm(\*)?", re.I)
    _FLOW = re.compile(r"Flow:\s*(-?\d+(?:\.\d+)?)\s*L/(?:min|m)", re.I)
    _PUMP = re.compile(r"Pump(?: command)?:\s*(ON|OFF)", re.I)

    def __init__(self, port: str, baudrate: int = 9600, timeout: float = 0.5,
                 *, enable_actuation: bool = False, startup_wait: float = 3.0,
                 reset_on_open: bool = False):
        self.port = port
        self.baudrate = int(baudrate)
        self.timeout = float(timeout)
        self.enable_actuation = bool(enable_actuation)
        self.startup_wait = max(0.0, float(startup_wait))
        self.reset_on_open = bool(reset_on_open)
        self._connection = None

    def _serial(self):
        try:
            import serial
        except ImportError as exc:
            raise RuntimeError("pyserial is required for Arduino serial communication") from exc
        # Open with DTR already deasserted.  On Uno-compatible boards a DTR
        # transition from a USB-UART adapter commonly resets the MCU, which
        # would also make the LCD show its startup screen on every STATUS call.
        connection = serial.Serial(port=None, baudrate=self.baudrate,
                                   timeout=self.timeout, dsrdtr=False,
                                   rtscts=False)
        if not self.reset_on_open:
            connection.dtr = False
        connection.rts = False
        connection.port = self.port
        connection.open()
        return connection

    @classmethod
    def _parse_line(cls, line: str, state: Dict[str, Any]) -> None:
        # Compact telemetry emitted by the currently uploaded Nano firmware:
        # TEL,millis,flow_L_min,distance_cm,level_percent,pump_state
        fields = [field.strip() for field in line.strip().split(",")]
        if len(fields) >= 6 and fields[0].upper() == "TEL":
            try:
                flow = float(fields[2])
                distance = float(fields[3])
                level_percent = float(fields[4])
            except ValueError:
                return
            pump = fields[5].upper()
            state["FIT101"] = flow
            if distance >= 0:
                # Preserve the connector's existing LIT101=distance mapping.
                state["LIT101"] = distance
                state["distance_cm"] = distance
            else:
                state.pop("LIT101", None)
                state.pop("distance_cm", None)
            if level_percent >= 0:
                state["level_pct"] = level_percent
            else:
                state.pop("level_pct", None)
            if pump in {"ON", "OFF"}:
                state["p101"] = 1 if pump == "ON" else 0
            return

        if re.search(r"Distance:\s*NO ECHO", line, re.I):
            state.pop("LIT101", None)
        elif match := cls._DISTANCE.search(line):
            distance = float(match.group(1))
            if distance >= 0 and not match.group(2):
                state["LIT101"] = distance
            else:
                # -1 is no echo; a trailing '*' marks a cached display value.
                # Neither should be presented as a fresh level measurement.
                state.pop("LIT101", None)
        if match := cls._FLOW.search(line):
            state["FIT101"] = float(match.group(1))
        if match := cls._PUMP.search(line):
            state["p101"] = 1 if match.group(1).upper() == "ON" else 0

    def read_state(self) -> Dict[str, Any]:
        state: Dict[str, Any] = {}
        with self._serial() as connection:
            # Opening an Uno-compatible serial port can reset the board. Wait
            # for startup, then consume its periodic telemetry stream. The
            # supported firmware broadcasts state once per second, so a STATUS
            # request is unnecessary and may not be implemented by older
            # sketches.
            if self.startup_wait:
                time.sleep(self.startup_wait)
            deadline = time.monotonic() + max(self.timeout, 3.0)
            while time.monotonic() < deadline:
                raw = connection.read_until(b"\n", 512)  # bounded; readline() ignores timeout
                if not raw:
                    continue
                self._parse_line(raw.decode("utf-8", errors="replace"), state)
                # Distance is optional when the ultrasonic sensor reports
                # its -1/no-echo sentinel. Flow and pump status are still
                # useful and can be returned without fabricating a level.
                if {"FIT101", "p101"}.issubset(state):
                    break
        if not {"FIT101", "p101"}.issubset(state):
            raise TimeoutError(f"Incomplete Arduino status from {self.port}: {state}")
        return state

    def read_commands(self) -> Dict[str, int]:
        return {}

    def publish_state(self, state: Mapping[str, Any]) -> None:
        return None

    def set_pump(self, enabled: bool) -> None:
        """Send an explicit pump command only when actuation is enabled."""
        if not self.enable_actuation:
            raise PermissionError(
                "Physical actuation is disabled; pass enable_actuation=True only after safety checks"
            )
        command = b"PUMP ON\n" if enabled else b"PUMP OFF\n"
        self._send(command)

    def set_remote_control(self, enabled: bool) -> None:
        """Enable/disable firmware remote mode; disabled mode also turns pump off."""
        if not self.enable_actuation:
            raise PermissionError(
                "Physical actuation is disabled; pass enable_actuation=True only after safety checks"
            )
        self._send(b"REMOTE ENABLE\n" if enabled else b"REMOTE DISABLE\n")

    def _send(self, command: bytes) -> None:
        with self._serial() as connection:
            connection.write(command)
            connection.flush()


class ModbusReadOnlyStage1Connector:
    """Read holding registers from a reference plant; never writes."""

    def __init__(self, host: str, port: int = 502, unit: int = 1,
                 register_map: Dict[str, int] | None = None):
        self.host, self.port, self.unit = host, port, unit
        self.register_map = register_map or {}

    def _client(self):
        try:
            from pymodbus.client import ModbusTcpClient
        except ImportError:
            from pymodbus.client.sync import ModbusTcpClient
        return ModbusTcpClient(self.host, port=self.port)

    def _read_one(self, client: Any, address: int) -> int:
        try:
            response = client.read_holding_registers(address, count=1, unit=self.unit)
        except TypeError:
            response = client.read_holding_registers(address, count=1, slave=self.unit)
        if response.isError():
            raise RuntimeError(f"Stage 1 read failed at register {address}: {response}")
        return int(response.registers[0])

    def read_state(self) -> Dict[str, Any]:
        client = self._client()
        try:
            if not client.connect():
                raise ConnectionError(f"Unable to connect to Stage 1 at {self.host}:{self.port}")
            return {name: self._read_one(client, address)
                    for name, address in self.register_map.items()}
        finally:
            client.close()

    def read_commands(self) -> Dict[str, int]:
        return {}

    def publish_state(self, state: Mapping[str, Any]) -> None:
        return None


class ModbusBidirectionalStage1Connector(ModbusReadOnlyStage1Connector):
    """Mediated bidirectional Modbus interface for a real Stage 1.

    State registers are dedicated status/telemetry registers written by the
    Twin. Command registers are polled and applied to the Twin only when their
    names are allowlisted. The two register maps must not overlap.
    """

    def __init__(
        self,
        host: str,
        port: int = 502,
        unit: int = 1,
        register_map: Dict[str, int] | None = None,
        *,
        state_register_map: Dict[str, int] | None = None,
        command_register_map: Dict[str, int] | None = None,
        command_allowlist: set[str] | None = None,
        enable_writeback: bool = False,
    ):
        super().__init__(host, port, unit, register_map)
        self.state_register_map = dict(state_register_map or {})
        self.command_register_map = dict(command_register_map or {})
        self.command_allowlist = set(command_allowlist or self.command_register_map)
        self.enable_writeback = bool(enable_writeback)
        overlap = set(self.state_register_map.values()) & set(self.command_register_map.values())
        if overlap:
            raise ValueError(f"State and command register maps overlap: {sorted(overlap)}")
        unknown = self.command_allowlist - set(self.command_register_map)
        if unknown:
            raise ValueError(f"Allowlisted commands have no register: {sorted(unknown)}")
        if self.enable_writeback and not self.state_register_map:
            raise ValueError("State register map is required when writeback is enabled")

    def read_commands(self) -> Dict[str, int]:
        if not self.command_register_map:
            return {}
        client = self._client()
        try:
            if not client.connect():
                raise ConnectionError(f"Unable to connect to Stage 1 at {self.host}:{self.port}")
            return {
                name: self._read_one(client, address)
                for name, address in self.command_register_map.items()
                if name in self.command_allowlist
            }
        finally:
            client.close()

    def publish_state(self, state: Mapping[str, Any]) -> None:
        if not self.enable_writeback or not self.state_register_map:
            return
        client = self._client()
        try:
            if not client.connect():
                raise ConnectionError(f"Unable to connect to Stage 1 at {self.host}:{self.port}")
            for name, address in self.state_register_map.items():
                if name not in state:
                    continue
                value = int(round(float(state[name])))
                if not 0 <= value <= 65535:
                    raise ValueError(f"State value for {name} is outside Modbus range: {value}")
                try:
                    response = client.write_register(address, value, unit=self.unit)
                except TypeError:
                    response = client.write_register(address, value, slave=self.unit)
                if response.isError():
                    raise RuntimeError(f"Stage 1 state publish failed for {name}: {response}")
        finally:
            client.close()


# --- From version4: Arduino Nano Modbus Stage 1 adapters (mock lab / L1 suite) ---

class ArduinoNanoSerialStage1Connector:
    """Read newline-delimited JSON telemetry from a Nano over USB serial.

    JSON mode expects ``water_level_mm`` (or ``distance_mm``) and
    ``outlet_flow_lpm`` (or ``outlet_flow_m3h``). The original Nano sketch's
    two-line ``Distance: N cm`` / ``Flow: N L/min`` output is supported by
    ``serial_format='arduino-text'``. Optional JSON
    binary ``inlet_pump_on`` / ``outlet_pump_on`` report physical relay state.
    Telemetry reads do not send commands. ``command_pump1`` is used only by
    the explicit physical-forwarding mode.
    """

    def __init__(self, device: str, empty_distance_mm: float | None = None, baudrate: int = 115200,
                 timeout_seconds: float = 5.0, serial_format: str = 'json'):
        if not device:
            raise ValueError("Serial device is required")
        if empty_distance_mm is not None and (
                not math.isfinite(empty_distance_mm) or empty_distance_mm <= 0):
            raise ValueError("Empty-tank distance must be positive and finite")
        if baudrate <= 0 or timeout_seconds <= 0:
            raise ValueError("Serial baud rate and timeout must be positive")
        if serial_format not in ('json', 'arduino-text'):
            raise ValueError('Unknown Nano serial format')
        self.device = device
        self.empty_distance_mm = float(empty_distance_mm) if empty_distance_mm is not None else None
        self.baudrate = baudrate
        self.timeout_seconds = timeout_seconds
        self.serial_format = serial_format
        self._serial = None
        self._lock = threading.RLock()
        self._command_sequence = 0

    def _open_serial(self) -> None:
        if self._serial is None:
            import serial
            self._serial = serial.Serial(self.device, baudrate=self.baudrate,
                                         timeout=self.timeout_seconds)

    def command_pump1(self, value: int) -> None:
        """Request a timed pump-1 override; return only after the Nano acknowledges it."""
        if type(value) is not int or value not in (0, 1):
            raise ValueError('Pump 1 command must be 0 or 1')
        with self._lock:
            self._open_serial()
            self._command_sequence = (self._command_sequence + 1) % 65536
            sequence = self._command_sequence
            self._serial.write(f'P1 {sequence} {value}\n'.encode('ascii'))
            self._serial.flush()
            expected = f'ACK P1 {sequence} {value}'
            deadline = time.monotonic() + self.timeout_seconds
            while time.monotonic() < deadline:
                line = self._serial.readline()
                if not line:
                    continue
                response = line.decode('ascii', errors='replace').strip()
                if response == expected:
                    return
                if response.startswith(f'ERR P1 {sequence} '):
                    raise RuntimeError(f'Nano rejected pump 1 command: {response}')
            raise TimeoutError('Nano did not acknowledge pump 1 command')

    def _decode(self, line: bytes) -> Dict[str, float | int]:
        try:
            record = json.loads(line.decode('utf-8'))
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise ValueError('Malformed Nano JSON telemetry') from error
        if not isinstance(record, dict):
            raise ValueError('Nano telemetry must be a JSON object')
        if ('water_level_mm' in record) == ('distance_mm' in record):
            raise ValueError('Nano must send exactly one water-level field')
        if ('outlet_flow_lpm' in record) == ('outlet_flow_m3h' in record):
            raise ValueError('Nano must send exactly one outlet-flow field')
        readings = {}
        for field in ('water_level_mm', 'distance_mm', 'outlet_flow_lpm', 'outlet_flow_m3h'):
            if field not in record:
                continue
            value = record[field]
            if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
                raise ValueError(f'Invalid Nano {field}')
            readings[field] = float(value)
        if 'water_level_mm' in readings:
            level_mm = readings['water_level_mm']
        else:
            if self.empty_distance_mm is None:
                raise ValueError('Distance telemetry requires empty_distance_mm calibration')
            if not 0 <= readings['distance_mm'] <= self.empty_distance_mm:
                raise ValueError('Nano distance is outside calibrated tank range')
            level_mm = self.empty_distance_mm - readings['distance_mm']
        flow_m3h = (readings['outlet_flow_lpm'] * 0.06 if 'outlet_flow_lpm' in readings
                    else readings['outlet_flow_m3h'])
        if level_mm < 0:
            raise ValueError('Nano water level must be nonnegative')
        if flow_m3h < 0:
            raise ValueError('Nano outlet flow must be nonnegative')
        state: Dict[str, float | int] = {
            'LIT101': level_mm,
            'FIT201': flow_m3h,
        }
        for source, target in (('inlet_pump_on', 'mv101'), ('outlet_pump_on', 'p101')):
            if source in record:
                if type(record[source]) is not int or record[source] not in (0, 1):
                    raise ValueError(f'Invalid Nano {source}')
                state[target] = record[source]
        return state

    def _decode_arduino_pair(self, distance_line: bytes, flow_line: bytes) -> Dict[str, float | int]:
        try:
            distance_text = distance_line.decode('ascii').strip()
            flow_text = flow_line.decode('ascii').strip()
        except UnicodeDecodeError as error:
            raise ValueError('Malformed Nano text telemetry') from error
        distance_match = re.fullmatch(r'(?:(?:Distance|istance|stance):\s*)?(-?\d+)\s*cm', distance_text)
        flow_match = re.fullmatch(r'Flow:\s*(\d+(?:\.\d+)?)\s*L/min', flow_text)
        if distance_match is None or flow_match is None:
            raise ValueError('Expected consecutive Nano distance and flow lines')
        distance_cm = int(distance_match.group(1))
        if distance_cm in (-1, 99):
            raise ValueError('Nano ultrasonic sensor returned a no-echo reading')
        if distance_cm < 0:
            raise ValueError('Nano distance must be nonnegative')
        flow_lpm = float(flow_match.group(1))
        if self.empty_distance_mm is None:
            return {'distance_cm': float(distance_cm), 'FIT201': flow_lpm * 0.06}
        state = self._decode(json.dumps({
            'distance_mm': distance_cm * 10,
            'outlet_flow_lpm': flow_lpm,
        }).encode('ascii'))
        state['distance_cm'] = float(distance_cm)
        return state

    def read_state(self) -> Dict[str, float | int]:
        with self._lock:
            self._open_serial()
            deadline = time.monotonic() + self.timeout_seconds
            latest = None
            distance_line = None
            saw_no_echo = False
            malformed_line = None
            while time.monotonic() < deadline:
                line = self._serial.readline()
                if not line:
                    break
                if self.serial_format == 'arduino-text' and not line.strip():
                    continue
                if self.serial_format == 'arduino-text' and line.startswith((b'ACK P1 ', b'ERR P1 ')):
                    continue
                if self.serial_format == 'json':
                    latest = self._decode(line)
                    if not getattr(self._serial, 'in_waiting', 0):
                        return latest
                elif (line.startswith((b'Distance:', b'istance:', b'stance:'))
                      or re.fullmatch(rb'-?\d+\s*cm\s*', line)):
                    distance_line = line
                elif line.startswith(b'Flow:') and distance_line is not None:
                    try:
                        latest = self._decode_arduino_pair(distance_line, line)
                    except ValueError as error:
                        if 'no-echo' not in str(error):
                            raise
                        saw_no_echo = True
                        distance_line = None
                        continue
                    if not getattr(self._serial, 'in_waiting', 0):
                        return latest
                    distance_line = None
                elif line.startswith(b'Flow:') and distance_line is None:
                    # A serial connection can start between the two lines of
                    # a sample. Wait for the next complete distance/flow pair.
                    continue
                else:
                    # A USB reconnection or a read timeout can leave a partial
                    # text line in the stream. Discard it and wait for a fresh
                    # Distance/Flow pair; never turn a fragment into state.
                    malformed_line = line[:80]
                    distance_line = None
                    continue
            if latest is not None:
                return latest
            if saw_no_echo:
                raise ValueError('Nano ultrasonic sensor returned only no-echo readings')
            if malformed_line is not None:
                raise ValueError(f'Unexpected Nano text telemetry line: {malformed_line!r}')
            raise TimeoutError('No Nano telemetry received over serial')

    def close(self) -> None:
        with self._lock:
            if self._serial is not None:
                self._serial.close()
                self._serial = None


class ArduinoNanoModbusForwarder:
    """Forward only the rig's supported pump-1 write over the shared serial link.

    The Nano has no Modbus server. An acknowledged serial command is converted
    to a Modbus FC06 success echo; every other function/register is rejected.
    """

    def __init__(self, connector: ArduinoNanoSerialStage1Connector):
        self.connector = connector

    def __call__(self, request: bytes) -> bytes:
        if len(request) != 12 or request[7] != 6:
            function = request[7] if len(request) > 7 else 0
            return self._exception(request, function, 1)
        register, value = struct.unpack('>HH', request[8:12])
        if register != 30:
            return self._exception(request, 6, 2)
        if value not in (0, 1):
            return self._exception(request, 6, 3)
        self.connector.command_pump1(value)
        return request

    @staticmethod
    def _exception(request: bytes, function: int, code: int) -> bytes:
        if len(request) < 7:
            raise ValueError('Truncated Modbus request')
        return request[:4] + struct.pack('>H', 3) + request[6:7] + bytes([function | 0x80, code])
