# Physical Arduino bridge

`physical_pump_controller/physical_pump_controller.ino` adds a line protocol
for the FTDI/USB serial connection at 9600 baud. It continuously prints
distance, flow, and pump telemetry once per second, and also accepts these
commands:

```text
STATUS
REMOTE ENABLE
PUMP ON
PUMP OFF
REMOTE DISABLE
```

Remote control is disabled at boot and `PUMP ON` is rejected until
`REMOTE ENABLE` is received. A missing level reading forces the relay off.

From the project root, activate the Python environment and listen to the
continuous telemetry stream without sending commands:

```bash
source dt-venv/bin/activate
python3 arduino_listener.py --port /dev/ttyUSB0 --baudrate 9600 \
  --jsonl arduino_telemetry.jsonl
```

The listener prints one JSON record per received line and reconnects if the
USB serial device disconnects. Stop it with `Ctrl+C`. The Python connector
remains read-only by default. Upload firmware only after confirming the relay
type, pump voltage, isolation, and an accessible emergency stop.
