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

The v2 sketch samples the ultrasonic sensor at 65 ms intervals. It rejects
echoes outside 2–30 cm (sensor blind zone and stray long reflections), reports
the median of the last five pings, and only switches the pump after three
consecutive filtered readings agree. Automatic on/off switching is limited to
once every 2 s to stop relay chatter; full-tank and sensor-loss stops are not
rate limited. Remote control is disabled at boot. `PUMP ON` requires `REMOTE ENABLE`; `PUMP OFF` is always
accepted and enters remote mode so automatic control cannot immediately turn
the pump back on. Send `REMOTE DISABLE` to return to automatic mode, where the
distance thresholds control the pump. About one second of sustained sensor
loss (15 consecutive pings without a valid filtered distance) forces the relay
command off as a fail-safe; a single missed ping no longer does.

`Pump command` reports the relay output requested by the sketch, not physical
relay contact or pump feedback. The current hardware has no feedback input, so
physical pump state cannot be confirmed from serial telemetry.

From the project root, close other serial programs, activate the Python
environment, and listen to the continuous telemetry stream:

```bash
source dt-venv/bin/activate
python3 arduino_listener.py --port /dev/ttyUSB0 --baudrate 9600 --reset-on-open
```

For outlier rejection on the Nano, open and upload
`physical_pump_controller_v3/physical_pump_controller_v3.ino` in Arduino IDE.
It rejects echoes outside 2–30 cm, takes the median of a five-ping window, and
requires repeated filtered readings before changing automatic pump state. The
30 cm ceiling is based on the previously observed 22 cm distance; adjust
`MAX_VALID_DISTANCE_CM` in the sketch and `--max-distance-cm` below if the
measured sensor-to-tank-bottom distance requires a different limit.

The listener opens the port once and prints a readable line only when flow,
distance, level, or pump state changes. It ignores incomplete/non-`TEL` lines
and repeated identical samples. After a missed echo, it displays the last good
distance and level with `*` for up to three seconds, matching the LCD behavior;
the `*` means the value is cached, not a fresh measurement. Add
`--jsonl arduino_telemetry.jsonl` if you also want every valid sample saved as
JSONL. It also rejects out-of-range distances above 30 cm. It reconnects if
the USB serial device disconnects. The
`--reset-on-open` option is needed for this Nano's current telemetry firmware,
which starts streaming after the serial connection resets it. That reset can
briefly affect pump output as the board re-enters its startup/automatic logic.
No-echo `-1` distance and level sentinels remain visible in each record's
`raw` field but are omitted from `state`, so stale measurements are not
presented as current. A one-shot status read can still return flow and pump
state without a valid distance. Stop the listener with `Ctrl+C`. The Python
connector remains read-only by default. Upload firmware only after confirming the relay type,
pump voltage, isolation, and an accessible emergency stop.
The v2 diagnostic sketch prints the same distance and flow text as the two LCD
rows, followed by diagnostics. A trailing `*` marks a cached last-valid
distance while the current echo is missing; the listener displays that raw
line but does not publish it as fresh `LIT101` data. `NO ECHO` means there is no
cached value to display. `Distance valid: NO` and `Echo duration: 0 us` indicate
the current sample failed even when the LCD/serial display is holding a
previous distance.

## Anomaly-gated pump commands from Kali

`arduino_anomaly_gateway.py` receives pump commands on Ubuntu, scores each
`PUMP ON` request with the trained real-time anomaly detector, and sends it to
the Arduino only when the decision is `ALLOW`. Detection/model errors fail
closed. `PUMP OFF` is always forwarded as a safe stop. The Nano's firmware
still enforces its full-tank/no-echo checks. The gateway holds the serial port
open so repeated requests do not repeatedly reset the Nano.

On Ubuntu, close `picocom` and `arduino_listener.py` first; only one process
can own `/dev/ttyUSB0`. Then start the gateway from the project root:

```bash
source dt-venv/bin/activate
export ARDUINO_GATEWAY_TOKEN="$(openssl rand -hex 24)"
python3 arduino_anomaly_gateway.py --serial /dev/ttyUSB0 \
  --model anomaly_detection_ensemble.pkl --port 8080
```

Keep that terminal open. Copy the token value for use in Kali. From Kali, send
commands to Ubuntu's gateway address (for this VM, `192.168.58.105`):

```bash
curl -sS -X POST http://192.168.58.105:8080/pump \
  -H "Authorization: Bearer YOUR_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"command":"PUMP ON"}'
```

The response reports `ALLOW`/`BLOCK`, the anomaly score, and the Arduino ACK or
error. A blocked request is never written to serial. To stop the pump:

```bash
curl -sS -X POST http://192.168.58.105:8080/pump \
  -H "Authorization: Bearer YOUR_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"command":"PUMP OFF"}'
```

The endpoint is separate from the Digital Twin Modbus port `5020`; Kali must
send physical pump commands to port `8080`, not write register 20 on `5020`.

## End-to-end UART test: Kali → Digital Twin → anomaly detector → pump

`uart_twin_gateway.py` implements ADR-007 (see `docs/decision-log.md`). Kali
sends `PUMP ON` / `PUMP OFF` over a serial link. The gateway applies each
command to the Digital Twin, runs Anomaly Detection and SEM, and forwards only
ALLOW decisions to the Arduino on `/dev/ttyUSB0`.

### 1. Connect the two VMs with a virtual serial cable (VirtualBox)

Power both VMs off, then in VirtualBox → Settings → Serial Ports → Port 1:

| Setting | Ubuntu VM (start first) | Kali VM |
|---|---|---|
| Enable Serial Port | ✔ | ✔ |
| Port Number | COM1 | COM1 |
| Port Mode | TCP | TCP |
| Connect to existing pipe/socket | ☐ (server) | ✔ (client) |
| Path/Address | `2323` | `127.0.0.1:2323` |

Boot Ubuntu, then Kali. In both, the port appears as `/dev/ttyS0`; your user
must be in the `dialout` group (or use `sudo`).

### 2. Ubuntu: start the gateway

Close `arduino_listener.py`, `picocom` and `arduino_anomaly_gateway.py` first;
only one process can own `/dev/ttyUSB0`.

```bash
source dt-venv/bin/activate
# Optional dry run first: nothing is sent to the Arduino
python3 uart_twin_gateway.py --kali-port /dev/ttyS0 --dry-run-arduino
# Real run: ALLOW decisions drive the physical pump
python3 uart_twin_gateway.py --kali-port /dev/ttyS0 --arduino-port /dev/ttyUSB0
```

On start it resets the Nano once (DTR; the sketch boots with the pump OFF; this
VirtualBox USB passthrough only delivers live data after that reset), then puts
the Arduino in remote mode. On `Ctrl+C` it sends `PUMP OFF`. Use
`--no-arduino-reset` to skip the reset.

### 3. Kali: send commands

```bash
picocom -b 9600 --omap crlf --echo /dev/ttyS0
# type: PUMP ON   (Enter)   -> ACK: PUMP ON        (from the real Arduino)
# type: PUMP OFF  (Enter)   -> ACK: REMOTE ENABLED; PUMP OFF
# exit picocom: Ctrl+A then Ctrl+X
```

Without picocom:

```bash
stty -F /dev/ttyS0 9600 raw -echo
cat /dev/ttyS0 &  printf 'PUMP ON\n' > /dev/ttyS0;  sleep 3;  kill $!
```

Each command prints one line on the Ubuntu gateway, e.g.:

```text
12:57:29 | UART PUMP ON | Twin p101=1 LIT101=500.35 FIT101=2.534 | AD NORMAL score=0.376 thr=0.992 | ALLOW | Arduino: ACK: PUMP ON
```

The pump turns on only if the firmware also agrees: with a missing echo it
replies `ERROR: NO LEVEL SENSOR; PUMP OFF`, and with a full tank
`ERROR: TANK FULL; PUMP OFF`. That reply is returned to Kali.

### 4. Anomaly path (lab check)

Restart the gateway with `--threshold 0` so every command is classified as an
anomaly. `PUMP ON` then changes only the Twin; Kali still receives
`ACK: PUMP ON` (deception), the pump does not move, and a repeated `PUMP ON`
is dropped with no reply. Remove `--threshold 0` afterwards.

## End-to-end test through pfSense Snort (ADR-008)

Kali sends commands over TCP port 5021, through pfSense, to the gateway. An
anomaly makes the gateway generate a Snort drop rule and deploy it to the
pfSense inline Snort, so the repeated command is dropped at pfSense.

### One-time: allow TCP 5021 on pfSense

pfSense web UI → Firewall → Rules → **WAN** → Add (↑ top):
Action **Pass**, Protocol **TCP**, Source **192.168.56.10** (Kali),
Destination **192.168.58.105** (Ubuntu), Destination port **5021** → Save →
Apply Changes. (Existing rule only allows 5020.)

### Ubuntu

```bash
source dt-venv/bin/activate
python3 pfsense_deployer.py --show        # Capstone rules on pfSense now
# Normal run: ALLOW → real pump
python3 uart_twin_gateway.py --listen 0.0.0.0:5021 --arduino-port /dev/ttyUSB0 --deploy-pfsense
```

### Kali

```bash
nc 192.168.58.105 5021
PUMP ON          # -> ACK: PUMP ON (pump starts)
PUMP OFF         # -> ACK: REMOTE ENABLED; PUMP OFF
```

### Anomaly → pfSense rule → drop at pfSense

Restart the gateway with `--threshold 0` (forces ANOMALY; lab only), then on
Kali `nc 192.168.58.105 5021` and type `PUMP ON`:

1. Kali gets `ACK: PUMP ON` but the pump does not move (Twin only).
2. Ubuntu prints the generated rule and
   `pfSense: rule deployed ... Snort validated + reloaded`.
3. Wait ~5 s, open a **new** `nc` session and type `PUMP ON` again: no reply,
   and nothing appears on the Ubuntu gateway — Snort dropped it at pfSense.

Check it on pfSense:

* Web UI: Services → Snort → Interfaces → WAN → **WAN Rules**, category
  `custom.rules` (shows `Capstone DT command PUMP ON`); Services → Snort →
  **Alerts** (drop entries for that rule, source 192.168.56.10).
* From Ubuntu: `python3 pfsense_deployer.py --show` and
  `python3 pfsense_deployer.py --alerts`.

Reset for the next run: `python3 pfsense_deployer.py --remove <sid>` (sid is
shown in `--show`), then restart the gateway without `--threshold 0`.

### Modbus sniffer pipeline with automatic pfSense deployment

```bash
sudo ./dt-venv/bin/python run_automated_response.py --deploy-pfsense
```

Packet capture needs root. Each confirmed anomaly with a Modbus FC06 command
generates a `drop` rule (port 5020) and deploys it to pfSense the same way;
`--deploy-pfsense` implies `--block`.

## Overfill attack: Twin-only simulation + automatic pfSense rule (ADR-009)

Commands: `PUMP ON <seconds>` (timed run, 1–3600 s) and `STATUS` (answered
by the Digital Twin) in addition to `PUMP ON` / `PUMP OFF`.

The gateway reads the real tank level (Arduino `STATUS`, read-only), lets the
Twin predict the command's peak level, and blocks a predicted overfill even
when the ML model scores the command as normal. A blocked run is simulated
only in the Twin (which keeps overflowing for `--twin-hold` seconds); the
real pump never receives it, and the generated `PUMP ON >= Ns` rule is
deployed to pfSense.

Calibrate once: with the listener, time how long the pump takes to raise the
level from the empty line (8 cm) to the full line (2 cm), then
`--tank-fill-rate = 6 / seconds` (cm/s).

```bash
python3 uart_twin_gateway.py --listen 0.0.0.0:5021 --arduino-port /dev/ttyUSB0 \
    --deploy-pfsense --tank-fill-rate 0.1
```

Kali (one command per connection):

```bash
printf 'STATUS\n'      | nc -w 3 192.168.58.105 5021   # Twin = real level
printf 'PUMP ON 5\n'   | nc -w 3 192.168.58.105 5021   # normal: real pump runs 5 s
printf 'PUMP ON 300\n' | nc -w 3 192.168.58.105 5021   # overfill: ACK, Twin only, rule deployed
printf 'STATUS\n'      | nc -w 3 192.168.58.105 5021   # Twin shows level rising / at the rim
printf 'PUMP ON 600\n' | nc -w 3 192.168.58.105 5021   # longer run: dropped at pfSense
printf 'PUMP ON 5\n'   | nc -w 3 192.168.58.105 5021   # short run still allowed
```

## Drain attack: hold the pump off until the tank runs dry (ADR-009 addendum)

`PUMP OFF <seconds>` holds the pump off, then returns the firmware to auto
level control. With the outlet open the level falls; the Twin predicts the
lowest level and blocks a hold that would go below the LL limit (default the
8 cm empty line). Plain `PUMP OFF` (emergency stop) is never blocked by this.

Calibrate the outlet once: `STATUS`, then `PUMP OFF 60`, wait 60 s, `STATUS`
again; `--tank-drain-rate = (second distance - first distance) / 60` (cm/s).

```bash
python3 uart_twin_gateway.py --listen 0.0.0.0:5021 --arduino-port /dev/ttyUSB0 \
    --deploy-pfsense --tank-fill-rate 0.1 --tank-drain-rate 0.05
```

Kali:

```bash
printf 'PUMP OFF 10\n'   | nc -w 3 192.168.58.105 5021   # normal short hold (tank well filled)
printf 'PUMP OFF 900\n'  | nc -w 3 192.168.58.105 5021   # drain: ACK, Twin only, rule deployed
printf 'STATUS\n'        | nc -w 3 192.168.58.105 5021   # Twin distance growing (draining)
printf 'PUMP OFF 1800\n' | nc -w 3 192.168.58.105 5021   # longer hold: dropped at pfSense
printf 'PUMP OFF\n'      | nc -w 3 192.168.58.105 5021   # emergency stop still works
```
