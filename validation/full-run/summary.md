# VM integration run — 2026-10-13

Verified: Kali normal FC06 register 30 value 1 reached mock SCADA. Kali FC06 register 23 value 1 reached gateway, triggered learned normal-actuator-support novelty (ensemble-only score below threshold), was withheld from mock SCADA, generated SID 1212700 and deployed to pfSense. Repeated Kali request generated pfSense inline drop alert at 14:55:19.605211.

A final normal request initially failed because emergency actions omitted p203. Fixed pump reset, added regression test, verified local integrated normal-after-anomaly forwarding, and restarted VM gateway. New Kali normal request at 15:00:16 was ALLOW with score 0.9475138121546962 and a mock SCADA receipt. Post-fix Kali anomaly/recovery sequence in the same session remains to be verified; existing rule blocks register 23 before gateway.

87 automated tests: 79 passed, 8 skipped. Artifacts: local-results.json, kali-telemetry.jsonl, live-gateway.log, live-gateway-restarted.log, cleanup-result.json, generated.rules and live.rules. Snort alert was read remotely; no general ML or real physical SCADA acceptance claim. Latest evaluated model still has 12/30 normal false positives. Rule 1212700 remains deployed and test gateway remains running.
