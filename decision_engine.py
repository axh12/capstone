"""Anomaly-gated enforcement decision contract."""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any, Dict, Optional


class Decision(str, Enum):
    ALLOW = "ALLOW"
    BLOCK = "BLOCK"


@dataclass(frozen=True)
class DecisionResult:
    decision: Decision
    reason: str
    signature: Optional[Dict[str, Any]] = None
    rule: Optional[str] = None


class DecisionEngine:
    """Only anomalous behavior can activate a candidate rule."""

    def decide(self, anomaly_result: Any, signature: Optional[Dict[str, Any]],
               candidate_rule: Optional[str] = None,
               actionable: Optional[bool] = None) -> DecisionResult:
        if actionable is False:
            reason = ("process alarm without an attributable command; continue monitoring"
                      if bool(getattr(anomaly_result, "is_anomaly", False)) else
                      "normal observation; no attributable command")
            return DecisionResult(Decision.ALLOW, reason)
        if actionable is True:
            return DecisionResult(Decision.BLOCK,
                "command caused a model threshold crossing or is already quarantined",
                signature, candidate_rule)
        if bool(getattr(anomaly_result, "is_anomaly", False)):
            return DecisionResult(Decision.BLOCK, "anomaly detected", signature, candidate_rule)
        return DecisionResult(Decision.ALLOW, "normal traffic; candidate discarded", None, None)

    @staticmethod
    def combine(ml_anomaly: bool, safety_verdict: Any = None) -> DecisionResult:
        """Final verdict for a command: anomaly = ML anomaly OR process-safety
        violation (ADR-009). Both inputs are deterministic detector outputs;
        the LLM never takes part in this decision."""
        violation = bool(getattr(safety_verdict, "violation", False))
        if ml_anomaly and violation:
            return DecisionResult(Decision.BLOCK, f"ML anomaly + {safety_verdict.reason}")
        if ml_anomaly:
            return DecisionResult(Decision.BLOCK, "ML anomaly")
        if violation:
            return DecisionResult(Decision.BLOCK, f"process-safety: {safety_verdict.reason}")
        return DecisionResult(Decision.ALLOW, "normal; candidate discarded")
