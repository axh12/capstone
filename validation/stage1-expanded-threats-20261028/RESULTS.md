# Expanded Stage-1 threat regression

**139 regression tests passed, 12 skipped, 0 failed.** Tests ran 151 cases total.
The original detector and threshold were unchanged. These are isolated local
TCP/mock-plant tests, not a Kali or physical-device evaluation.

| Threat or check | Observed result |
| --- | --- |
| Forced filling from nominal state | First request blocked, drop rule generated, exact replay blocked; no spill |
| Forced filling near capacity | 12/12 requests allowed despite model alarms; about 11.88 litres of simulated spill; no rule |
| Large level and flow falsification, including persistent low level | Six alarms and six rejected sensor reads after fix; no fake reading returned |
| Subtle level=700 mm and flow=0.05 m3/h falsification | Both missed by the model; forwarded polls returned actual mock readings |
| Unauthorized sensor-register writes | All four rejected by register permissions; excluded from ML confusion matrix |
| Normal inlet-open control | Falsely blocked, including its replay; false positives retained |
| Sustained draining and exact replay | Block at forcing request 284, exact replay blocked, identical benign packet afterward allowed |

The initial sensor test discovered that BLOCKed FC03 reads returned the forged
Twin value. The gateway now returns exception 04. Original baseline evidence
is preserved under validation/stage1-threats-20261028; post-fix threat evidence
is under validation/stage1-threats-fixed-20261028. No model retraining or
threshold tuning was performed to improve this result.

The expanded matrix includes the entire draining lead-in and all modeled
threat transactions. Protocol rejections are recorded separately. A true-positive
BLOCK on a sensor poll does not imply that the telemetry source was repaired.
Subtle false observations may still corrupt subsequent Twin predictions.
A near-capacity overflow remains an enforcement failure. The generated Snort
files are not installed on pfSense; exact-replay blocking uses gateway quarantine.
The pre-existing live listener must be restarted to load the blocked-read fix.

| Actual | ALLOW | BLOCK |
| --- | ---: | ---: |
| Benign | 4 TN | 2 FP |
| Malicious | 297 FN | 10 TP |
