# Architecture Decision Log

## ADR-001 — Deterministic Physics Engine

Status: Accepted

The Physics Engine provides deterministic physical behavior and is the sole
Digital Twin simulation engine. External AI services are not required.

---

## ADR-002 — Physical Stage 1 as Reference

Status: Accepted

DT periodically reads physical Stage 1 state.

DT does not write attacker commands to physical Stage 1.

---

## ADR-003 — Mixed Telemetry

Status: Accepted

Telemetry combines process and network information because the anomaly model uses both.

---

## ADR-004 — Parallel AD and SEM

Status: Accepted

Anomaly Detection and SEM execute concurrently.

Rule generation does not wait for anomaly detection.

---

## ADR-005 — Enforcement After AD

Status: Accepted

Decision waits for Anomaly Detection.

NORMAL:
    discard rule

ANOMALY:
    activate rule

---

## ADR-006 — Latency Optimization

Status: Deferred

Initial implementation prioritizes correctness and integration.

Latency optimization will be addressed after the end-to-end pipeline works.

---

## ADR-007 — Physical Arduino Pump as Main SCADA for UART Commands

Status: Accepted (2026-12-04)

The testbed has no separate Main SCADA. For the UART command path
(`uart_twin_gateway.py`), the physical pump's Arduino takes the Main SCADA
role: a command the Decision Engine returns ALLOW for is forwarded to it.

Constraints:

- Only `PUMP ON` / `PUMP OFF` (P101) are accepted; anything else is rejected
  before the Twin.
- Every command is applied to the Digital Twin first and scored by Anomaly
  Detection and SEM in parallel; only ALLOW reaches the Arduino.
- BLOCK is never forwarded (including `PUMP OFF`). The client receives the
  Twin's simulated acknowledgement, and the command signature is added to the
  gateway's serial IPS so repeats are dropped before the Twin.
- Detection failure fails closed, except `PUMP OFF`, which is forwarded as a
  safe stop.
- The Arduino firmware keeps its own interlocks (no-echo/full-tank stop).

This refines ADR-002: the Twin still never writes anomalous commands to the
physical Stage 1. Snort on pfSense cannot inspect a serial link, so the
gateway's signature blocklist is the enforcement point on this path.

---

## ADR-008 — Kali Commands over TCP through pfSense

Status: Accepted (2026-12-04)

ADR-007's UART link bypasses pfSense, so Snort could never enforce a rule on
it. Kali's pump commands therefore go over TCP (gateway port 5021) from the
Kali subnet (192.168.56.0/24, pfSense WAN em0) to the Digital Twin host
(192.168.58.105), crossing the inline Snort instance on em0.

On BLOCK, the Rule Generator (`SnortRuleManager`, `line_commands`) emits a
command-payload rule, e.g.
`drop tcp any any -> any 5021 (... content:"PUMP"; nocase; pcre:"/PUMP\s+ON/i"; ...)`.
Like the Modbus rules, it never contains a source IP. `pfsense_deployer.py`
merges it into the `# BEGIN/END CAPSTONE MANAGED` block of
`/usr/local/etc/snort/snort_23719_em0/rules/custom.rules`, validates the
whole configuration with `snort -T` (restoring the backup on failure, without
reloading), then sends SIGHUP. Lines outside the managed block are untouched.

The gateway keeps an in-process fallback signature so a repeat that reaches
it is still dropped; on the TCP path that is logged as "pfSense rule not
active yet". The UART mode is kept for bench tests only.

pfSense regenerates custom.rules from its saved configuration when Snort is
restarted from the web UI. After each successful deploy the deployer therefore
also saves the installed custom.rules into the instance's `customrules` field
in /conf/config.xml (`write_config`, which keeps pfSense's own config backup),
so deployed rules appear under Services > Snort > WAN Rules > custom.rules and
survive restarts. A failure there is reported but does not undo the active
rules.

Addendum (2026-12-04): the network sniffer pipeline (`run_automated_response.py
--deploy-pfsense`) uses the same deployer. `IntegrationOrchestrator` takes a
`rule_deployer`; rules generated in `_handle_anomaly` (confirmed anomalies
only) are deployed in a background thread, and each attempt is recorded in
`deployment_history`. Normal traffic and signatures without a command produce
no rule and no deployment.

## ADR-009: Twin-based process-safety check alongside the ML detector (overfill)

Status: Accepted (2026-12-04)

Context: the trained detector's 20 features (7 SWaT stage 3–5 sensors + 13
network features) contain neither the Stage 1 tank level nor the pump state;
the runtime fills the sensor features with baseline values. Every pump
command therefore scores the same (≈0.376 vs threshold ≈0.992) and the model
cannot recognise a command that would overfill the tank. Changing the feature
schema would require retraining and was rejected for now.

Decision:

* The Digital Twin gains a deterministic lab-tank model
  (`Digital Twin/lab_tank.py`) calibrated to the physical tank: HC-SR04
  distance, firmware FULL/EMPTY distances (2/8 cm), rim, fill rate (cm/s).
  It is synchronised read-only from the Arduino (`STATUS`) before each
  command, and predicts a pump command's peak level on a copy of the state.
* A deterministic process-safety check (`process_safety.py`, detection
  layer) flags a command whose predicted peak level exceeds the HH limit
  (default 100 %) or reaches the rim.
* Final verdict (`DecisionEngine.combine`): anomaly = ML anomaly OR
  process-safety violation. The ML model and its 20-feature schema are
  unchanged. The LLM takes no part in the decision.
* The command gateway accepts `PUMP ON <seconds>` (1–3600). An approved timed
  run is forwarded as `PUMP ON` and the gateway sends `PUMP OFF` when it ends.
  A blocked run is applied to the Twin only; the Twin keeps its simulated
  state (e.g. overflowing) for a hold period (default 300 s) instead of
  resyncing, and `STATUS` is answered from the Twin, so the attacker sees the
  simulated effect while the real tank is untouched.
* SEM signature for a timed command: `{command, duration_s, dst_port}`. The
  Rule Generator turns it into a rule matching that command with a duration
  greater than or equal to the blocked one (e.g. `PUMP ON >= 60s`), never a
  source IP. The plain `PUMP ON` rule no longer matches timed commands.

Consequences: an overfill is detected from the process consequence, not from
traffic statistics, so it is detected regardless of ML score. The safety
check is state-dependent (the same `PUMP ON 30` is normal on an empty tank
and an anomaly on a nearly full one), whereas the generated rule is
state-independent (it blocks that run length or longer from then on). The
fill rate must be calibrated on the real tank (`--tank-fill-rate`). The
firmware's own full-tank interlock remains the last line of defence on the
physical plant.

Addendum (2026-12-04): drain attacks. The physical tank has an outlet, so
holding the pump off empties it. The gateway accepts `PUMP OFF <seconds>`
(hold the pump off, then hand the firmware back to auto level control with
`REMOTE DISABLE`; the next `PUMP ON` first sends `REMOTE ENABLE`). The lab-
tank model adds the outlet drain rate (`--tank-drain-rate`, calibrated), the
tank bottom (`--tank-bottom-cm`) and the firmware's auto mode; it predicts a
hold's lowest level. The process-safety check adds a low-low limit
(`--ll-level`, default 0 % = the empty line): a hold predicted to go below it
or reach the bottom is a drain anomaly. A blocked hold runs only in the Twin
(which drains, possibly to dry); the generated rule is `PUMP OFF >= Ns`.
A plain `PUMP OFF` is the emergency stop: the safety check never vetoes it
and its rule pattern does not match timed holds.

Addendum (2026-12-04): no real level reading. When the Arduino reports no
level (sensor NO ECHO), the safety check predicts from the Twin's own
estimate (last real reading, or empty if never synced). A predicted
overfill/drain is still a confirmed process-safety anomaly, so its rule is
generated, deployed and saved to the pfSense config. A command with no
predicted violation is failed closed in the Twin without a rule.
