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

The v2 sketch samples the ultrasonic sensor at 65 ms intervals. Remote control
is disabled at boot. `PUMP ON` requires `REMOTE ENABLE`; `PUMP OFF` is always
accepted and enters remote mode so automatic control cannot immediately turn
the pump back on. Send `REMOTE DISABLE` to return to automatic mode, where the
distance thresholds control the pump. Any failed current distance sample still
forces the relay command off as a fail-safe.

`Pump command` reports the relay output requested by the sketch, not physical
relay contact or pump feedback. The current hardware has no feedback input, so
physical pump state cannot be confirmed from serial telemetry.

From the project root, activate the Python environment and listen to the
continuous telemetry stream without sending commands:

```bash
source dt-venv/bin/activate
python3 arduino_listener.py --port /dev/ttyUSB0 --baudrate 9600 \
  --jsonl arduino_telemetry.jsonl
```

The listener sends read-only `STATUS` queries, prints one JSON record per received line, and reconnects if the
USB serial device disconnects. The firmware's `Distance: -1 cm` no-echo
sentinel is kept in the raw text for diagnosis but omitted from `state`; the
most recent distance is also cleared so stale level data is not presented as
current. A one-shot status read can still return flow and pump state without a
valid distance. Stop the listener with `Ctrl+C`. The Python connector remains
read-only by default. Upload firmware only after confirming the relay type,
pump voltage, isolation, and an accessible emergency stop.
The v2 diagnostic sketch prints the same distance and flow text as the two LCD
rows, followed by diagnostics. A trailing `*` marks a cached last-valid
distance while the current echo is missing; the listener displays that raw
line but does not publish it as fresh `LIT101` data. `NO ECHO` means there is no
cached value to display. `Distance valid: NO` and `Echo duration: 0 us` indicate
the current sample failed even when the LCD/serial display is holding a
previous distance.
