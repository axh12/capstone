# Stage-1 guarded pipeline development comparison

Identical 313 request bytes, order, labels, scenario initialization, ML model and
ML threshold. No early stopping: all later baseline attacks are still replayed.

| Metric | Before | After |
| --- | ---: | ---: |
| TN | 4 | 4 |
| FP | 2 | 2 |
| FN | 297 | 225 |
| TP | 10 | 82 |
| Recall | 3.26% | 26.71% |
| Precision | 83.33% | 97.62% |
| F1 | 6.27% | 41.94% |

False negatives fell 24.24%. First draining block moved from request 284 to
225. Near-capacity overflow was blocked at the first request, with no simulated
spill (baseline: 11.88 litres). The 700 mm false level was rejected by a sensor
residual guard. The 0.05 m3/h flow spoof remains within the configured tolerance
and is missed. Normal inlet-open false positives remain; identical observations
with different scenario intent cannot be separated by the model alone.

Regression suite: 144 passed, 12 skipped, 0 failed (156 cases total).

The change is an optional hybrid guard: 60-second model forecast, physical
capacity/spill prevention, and sensor residual limits of 5 mm / 0.1 m3/h. No
baseline model or threshold was changed. Rejected sensor observations roll back
the authoritative Twin; sensor-only alarms do not generate command rules.

This policy was developed after inspecting these failures. These are development
regression results, not untouched validation or ML-only accuracy. Tolerances and
physics require independent calibration. Small/slow sensor drift remains a risk.
Snort files are generated; pfSense deployment is not tested.
