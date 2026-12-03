# Stage-1 end-to-end regression results

Regression suite: **134 passed, 12 skipped, 0 failed** (146 tests total).
Actual trained model, three fresh episodes, real local Modbus TCP sockets.
All **861** transaction forwarding checks matched mock-SCADA receipt.

| All requests: actual | ALLOW | BLOCK |
| --- | ---: | ---: |
| Benign | 6 TN | 0 FP |
| Malicious | 849 FN | 6 TP |

The six TPs are three first attributed blocks and three byte-identical malicious
replays. Each episode first blocked malicious request 284. The preceding 283
malicious requests per episode passed and remain FNs. Main transaction recall:
0.70%; precision: 100%; accuracy/F1: 1.39%. These imbalanced request counts are
scenario-specific and are not general detector accuracy.

| Post-attribution checks: actual | ALLOW | BLOCK |
| --- | ---: | ---: |
| Benign afterward | 3 TN | 0 FP |
| Exact malicious replay | 0 FN | 3 TP |

Each rule file existed before replay, contained the P101-ON drop signature,
and remained unchanged across replay. The final benign packet was byte-identical
to the initial benign packet and still passed. Rule files are in episode-1,
episode-2 and episode-3. Their signatures match `06 00 14 00 01`.

The conditional enforcement checks passed 6/6. This is conditional on a learned
command and does not replace the all-request matrix. Episodes are correlated.
Replay prevention is performed by the gateway command quarantine. A Snort rule
is generated and verified, but this run does not execute a Snort engine, deploy
pfSense rules, or test the Kali-to-Ubuntu path. Earlier benchmark results remain
unchanged; the longer normal-start scenario is a separate experiment.
