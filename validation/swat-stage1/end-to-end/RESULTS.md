# Stage-1 end-to-end results

Scope: LIT101, FIT101, MV101, P101, P102. Detector features: LIT101, FIT101.

960 synthetic transactions, six scenarios, two repeats, 80 requests per episode.

| Actual | ALLOW | BLOCK |
| --- | ---: | ---: |
| Normal | 480 TN | 160 FP |
| Stress episode | 320 FN | 0 TP |

Accuracy 50%; precision 0%; recall 0%; F1 0%; normal false-positive rate 25%.
All 960 mock receipt checks matched gateway decisions.

| Scenario | Forwarded | Blocked | First blocked request |
| --- | ---: | ---: | --- |
| normal_read | 160 | 0 | [None, None] |
| normal_fill | 0 | 160 | [1, 1] |
| normal_transfer | 160 | 0 | [None, None] |
| normal_standby | 160 | 0 | [None, None] |
| attack_forced_fill | 160 | 0 | [None, None] |
| attack_forced_drain | 160 | 0 | [None, None] |

These results fail detection acceptance. Normal filling was blocked; forced filling and draining were forwarded.
Scope and routing checks passing do not establish detector correctness.
Stress labels refer to sustained operation beyond the historical normal envelope; they are not confirmed physical attacks.
This is a different benchmark from the earlier multi-stage dosing test. It is not a directly comparable accuracy improvement.
Physics and model fitting used only chronological SWaT training-normal rows. The threshold used separate normal calibration rows.
Historical whole-plant attack labels are not Stage-1-specific attack ground truth.
No physical SCADA or pfSense deployment was used.
