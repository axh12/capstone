"""Deterministic process-safety check (detection layer, ADR-009).

The trained ML model's 20 features do not include the Stage 1 tank level, so
it cannot recognise a command that would overfill the tank. This check
complements it: given the Digital Twin's *prediction* of what a command would
do, it flags the command when the predicted peak level exceeds the high-high
(HH) limit.

It is pure and deterministic: no I/O, no LLM, no Snort and no Twin internals.
The Decision Engine combines it with the ML result (anomaly = ML OR safety).
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, Optional


@dataclass(frozen=True)
class SafetyVerdict:
    violation: bool
    reason: str
    predicted_peak_level_pct: Optional[float] = None
    hh_limit_pct: Optional[float] = None
    prediction: Optional[Dict[str, Any]] = None


class ProcessSafetyMonitor:
    """Flag commands whose predicted effect exceeds the tank's HH limit."""

    def __init__(self, hh_level_pct: float = 100.0):
        if not 0 < hh_level_pct <= 200:
            raise ValueError("hh_level_pct must be in (0, 200]")
        self.hh_level_pct = float(hh_level_pct)

    def evaluate(self, prediction) -> SafetyVerdict:
        """``prediction`` is a ``lab_tank.PumpPrediction`` (or None = nothing to check)."""
        if prediction is None:
            return SafetyVerdict(False, "no process effect predicted")
        peak = float(prediction.peak_level_pct)
        details = prediction.as_dict()
        if peak > self.hh_level_pct or prediction.spills:
            when = ("" if prediction.seconds_to_full is None
                    else f"; full after {prediction.seconds_to_full:.0f}s")
            return SafetyVerdict(
                True,
                f"predicted tank level {peak:.0f}% > HH {self.hh_level_pct:.0f}% "
                f"(overfill{', spill' if prediction.spills else ''}{when})",
                peak, self.hh_level_pct, details)
        return SafetyVerdict(False, f"predicted peak level {peak:.0f}% within HH "
                                    f"{self.hh_level_pct:.0f}%", peak, self.hh_level_pct, details)
