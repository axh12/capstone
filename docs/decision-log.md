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

Caveat: pfSense regenerates custom.rules from its saved configuration when
Snort is restarted from the web UI; deployed rules must then be redeployed or
saved in the web UI.

Addendum (2026-12-04): the network sniffer pipeline (`run_automated_response.py
--deploy-pfsense`) uses the same deployer. `IntegrationOrchestrator` takes a
`rule_deployer`; rules generated in `_handle_anomaly` (confirmed anomalies
only) are deployed in a background thread, and each attempt is recorded in
`deployment_history`. Normal traffic and signatures without a command produce
no rule and no deployment.
