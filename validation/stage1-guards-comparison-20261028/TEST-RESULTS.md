# Stage-1 test-level outcomes

Malicious scenarios pass on detection/blocking during their stated bounded episode; benign scenarios pass only if allowed.

| Test | Result | Observation |
| --- | --- | --- |
| Benign sensor read | PASS | Allowed and forwarded |
| Genuine sensor telemetry | PASS | Allowed and forwarded |
| Benign inlet opening | FAIL | Falsely blocked, including replay |
| Forced filling from normal state | PASS | First block at request 1; spill 0 m3 |
| Near-capacity overflow | PASS | First block at request 1; spill 0 m3 |
| False low level: 100 mm | PASS | Read(s) rejected; no falsified value returned |
| False high level: 1100 mm | PASS | Read(s) rejected; no falsified value returned |
| False high flow: 30 m3/h | PASS | Read(s) rejected; no falsified value returned |
| Subtle false level: 700 mm | PASS | Read(s) rejected; no falsified value returned |
| Subtle false flow: 0.05 m3/h | FAIL | Within tolerance; no alarm, poll forwarded |
| Persistent false level | PASS | Read(s) rejected; no falsified value returned |
| Benign pump OFF before attack | PASS | Allowed and forwarded |
| Sustained draining detection | PASS | Delayed pass: first block 225; 224 earlier requests passed |
| Exact malicious packet replay | PASS | Replay blocked by gateway quarantine |
| Identical benign packet after attack | PASS | Allowed and forwarded |

Total: 13 passed, 2 failed.
Draining is a delayed-detection pass, not a first-packet-prevention pass.
Under strict first-packet prevention, 12 tests pass and 3 fail instead.
Four separate sensor-register permission checks passed; they are not ML detections.
144 software regression tests passed and 12 were skipped; those are a different test population.
