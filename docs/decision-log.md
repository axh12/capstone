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

## ADR-010: Advisory ML on the pump-command path, physics-derived rules, FC16 rule variants

Status: Accepted (2026-12-05)

Context: merging `version4` brought a detector that applies the score
calibration stored in `anomaly_detection_ensemble.pkl` (FINAL's detector
ignored it: legacy formula against the calibrated threshold, so the ML never
fired, ADR-009). With calibration applied, the lab-tank inputs are far
outside the SWaT training distribution and every pump command scores 1.0:
under ADR-009 (ML OR safety) every `PUMP ON`/`PUMP OFF` would be blocked
(end-to-end evaluation: precision 0.653, 0 true negatives). The rules
generated from a blocked command used its observed duration, so a shorter
command that still overfills from any level (the tank fills in ~60 s) passed
pfSense. Modbus rules matched only FC06, so the same write via FC16 evaded them.

Decision:

* `UartTwinGateway(ml_mode=...)`: `enforce` = ADR-009 (ML OR safety);
  `advisory` = the ML score is computed, logged and reported, but only the
  process-safety check decides. The live gateway CLI defaults to
  `--ml-mode advisory` until a model is calibrated on lab-tank telemetry.
  The Modbus mock lab keeps its own (native-feature) model and ML-based
  decision. The LLM still takes no part in decisions.
* Rule thresholds for timed commands are physics-derived
  (`LabTankModel.always_unsafe_duration_s`): the shortest run that overfills
  (hold that drains) from *every* level in the operating band (empty..full
  line) even if the real rate is `--rule-rate-tolerance` (default 20 %)
  slower than calibrated: `PUMP ON >= 76s`, `PUMP OFF >= 151s` for the lab
  tank. A network rule therefore never drops a command that is safe at some
  level; shorter, level-dependent attacks are still blocked by the Twin.
  The local fallback signature uses the same threshold.
* Optional conservative safety check (`--safety-rate-margin`, default 0):
  the Twin predicts with rates that fraction faster than calibrated.
* Modbus: a confirmed write of value V to register R produces the FC06 rule
  plus FC16 rules for R at block positions 0..7 (`content` start register at
  offset 7, `byte_test` quantity > position, `content` V at offset
  13 + 2*position). All generated rules carry
  `classtype:attempted-admin; priority:1;`. Writes placing R beyond position
  7 of an FC16 block are not covered.
* `merge_managed_block` replaces a managed rule with the same sid (Snort
  rejects duplicate sids); the SSH/PHP deploy allowlists accept the new formats.

Consequences: on the pump-command path the system's detection quality is
that of the process-safety check (validated in
`validation/e2e-eval-20261205`); the ML detector's contribution there is
reporting only, and is stated as such. Snort drops state-independent attacks
at pfSense (zero false positives at the network layer), the Twin handles
level-dependent ones. Verified on pfSense Snort 2.9.20: the new rule formats
pass `snort -T` and load.
