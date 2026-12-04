"""Deterministic process-safety check (detection layer, ADR-009).

The trained ML model's 20 features do not include the Stage 1 tank level, so
it cannot recognise a command that would overfill or drain the tank. This
check complements it: given the Digital Twin's *prediction* of what a command
would do, it flags the command when

* a pump run's predicted peak level exceeds the high-high (HH) limit or
  reaches the rim (overfill), or
* a pump-off hold's predicted lowest level falls below the low-low (LL)
  limit or reaches the tank bottom (drain / runs dry).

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
    predicted_level_pct: Optional[float] = None  # peak (run) or minimum (hold)
    limit_pct: Optional[float] = None
    limit_name: Optional[str] = None             # "HH" or "LL"
    prediction: Optional[Dict[str, Any]] = None


class ProcessSafetyMonitor:
    """Flag commands whose predicted effect leaves the tank's HH/LL band."""

    def __init__(self, hh_level_pct: float = 100.0, ll_level_pct: float = 0.0):
        if not 0 < hh_level_pct <= 200:
            raise ValueError("hh_level_pct must be in (0, 200]")
        if not -500 <= ll_level_pct < hh_level_pct:
            raise ValueError("ll_level_pct must be below hh_level_pct")
        self.hh_level_pct = float(hh_level_pct)
        self.ll_level_pct = float(ll_level_pct)

    def evaluate(self, prediction) -> SafetyVerdict:
        """``prediction``: ``lab_tank.PumpPrediction`` / ``HoldPrediction`` / None."""
        if prediction is None:
            return SafetyVerdict(False, "no process effect predicted")
        if hasattr(prediction, "peak_level_pct"):
            return self._overfill(prediction)
        return self._drain(prediction)

    def _overfill(self, prediction) -> SafetyVerdict:
        peak = float(prediction.peak_level_pct)
        details = prediction.as_dict()
        if peak > self.hh_level_pct or prediction.spills:
            when = ("" if prediction.seconds_to_full is None
                    else f"; full after {prediction.seconds_to_full:.0f}s")
            return SafetyVerdict(
                True,
                f"predicted tank level {peak:.0f}% > HH {self.hh_level_pct:.0f}% "
                f"(overfill{', spill' if prediction.spills else ''}{when})",
                peak, self.hh_level_pct, "HH", details)
        return SafetyVerdict(False, f"predicted peak level {peak:.0f}% within HH "
                                    f"{self.hh_level_pct:.0f}%",
                             peak, self.hh_level_pct, "HH", details)

    def _drain(self, prediction) -> SafetyVerdict:
        low = float(prediction.min_level_pct)
        details = prediction.as_dict()
        if low < self.ll_level_pct or prediction.runs_dry:
            when = ("" if prediction.seconds_to_empty is None
                    else f"; empty after {prediction.seconds_to_empty:.0f}s")
            return SafetyVerdict(
                True,
                f"predicted tank level {low:.0f}% < LL {self.ll_level_pct:.0f}% "
                f"(drain{', runs dry' if prediction.runs_dry else ''}{when})",
                low, self.ll_level_pct, "LL", details)
        return SafetyVerdict(False, f"predicted lowest level {low:.0f}% within LL "
                                    f"{self.ll_level_pct:.0f}%",
                             low, self.ll_level_pct, "LL", details)
