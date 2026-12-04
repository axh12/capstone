# Component Interfaces

## Physical Stage 1 ↔ Digital Twin

The Stage 1 connector supports three mediated operations:

    read_state()
    read_commands()
    publish_state(state)

`read_commands()` only accepts configured, allowlisted normal actuator
commands. `publish_state()` writes only to a separate configured state-register
map and is disabled by default.

The real-time runner loads these maps from a JSON file:

    python3 run_automated_response.py \
      --stage1-config stage1_bidirectional.json \
      --stage1-interval 5

Copy `stage1_bidirectional.example.json`, replace its placeholder host and
register addresses with the verified plant map, and set
`enable_writeback` to `true` only after the dedicated status registers have
been confirmed.

---

## Digital Twin → Telemetry

Input:

    Modbus request
    Current DT state
    Previous DT state

Output:

    TelemetryEvent

---

## Telemetry → Anomaly Detection

Input:

    TelemetryEvent

Output:

    AnomalyResult

Example:

{
    "event_id": "...",
    "score": 0.82,
    "is_anomaly": true,
    "threshold": 0.15
}

---

## Telemetry → SEM

Input:

    TelemetryEvent
    Optional recent telemetry window

Output:

    CandidateSignature

---

## CandidateSignature → Rule Generator

Input:

    CandidateSignature

Output:

    CandidateRule

---

## AnomalyResult + CandidateRule → Decision Engine

Input:

    AnomalyResult
    CandidateSignature
    CandidateRule

Output:

    Decision

Possible decisions:

    ALLOW
    BLOCK

Command gateway (ADR-009):

    LabTankModel.predict(duration_s, start_distance_cm) -> PumpPrediction
    ProcessSafetyMonitor.evaluate(PumpPrediction) -> SafetyVerdict(violation, reason, ...)
    DecisionEngine.combine(ml_anomaly: bool, SafetyVerdict) -> DecisionResult

Line-command signature (SEM -> Rule Generator):

    {"line_commands": [{"command": "PUMP ON", "duration_s": 60, "dst_port": 5021}]}
    -> drop tcp any any -> any 5021 (msg:"Capstone DT command PUMP ON >= 60s"; ...
       pcre:"/PUMP\s+ON\s+0*(?:<integers >= 60>)(?!\d)/i"; ...)

---

## Decision → IPS

If BLOCK:

    deploy/activate candidate rule

If ALLOW:

    discard candidate rule

Deployment to pfSense (both the TCP command gateway and the sniffer runner):

    PfSenseDeployer.deploy(rules) -> active managed rules
        merge into "# BEGIN/END CAPSTONE MANAGED" block of custom.rules
        snort -T (restore backup and do not reload on failure)
        SIGHUP the inline Snort instance

    python3 run_automated_response.py --deploy-pfsense      # Modbus sniffer path
    python3 uart_twin_gateway.py --listen 0.0.0.0:5021 --deploy-pfsense
