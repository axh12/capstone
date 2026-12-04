"""Deterministic model of the lab Stage 1 tank (physical pump + HC-SR04).

The physical tank is measured by an ultrasonic sensor mounted above the
water: a *smaller* distance means a *higher* level. The Arduino firmware
treats ``full_distance_cm`` as full and ``empty_distance_cm`` as empty, so::

    level_pct = (empty_distance_cm - distance_cm)
                / (empty_distance_cm - full_distance_cm) * 100

Level above 100 % means the water is above the "full" line (overfill). The
model integrates the pump's fill rate (cm of level per second while the pump
runs, calibrated on the real tank) and an optional drain rate.

The model is deterministic and has no I/O. It is part of the Digital Twin
(Physics Engine): it can

* hold the Twin's tank state, advanced with wall-clock time;
* be synchronised read-only from a physical reading;
* predict, without changing its state, what a pump command would do.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Callable, Dict, Optional


@dataclass(frozen=True)
class LabTankParams:
    full_distance_cm: float = 2.0     # firmware FULL_DISTANCE
    empty_distance_cm: float = 8.0    # firmware EMPTY_DISTANCE
    rim_distance_cm: float = 1.0      # water spills over at this distance
    fill_rate_cm_per_s: float = 0.1   # level rise while the pump runs (calibrate!)
    drain_rate_cm_per_s: float = 0.0  # level fall while the pump is off
    flow_l_min: float = 7.0           # flow reported while the pump runs
    default_horizon_s: float = 10.0   # run time assumed for an open-ended PUMP ON

    def __post_init__(self) -> None:
        if not self.rim_distance_cm < self.full_distance_cm < self.empty_distance_cm:
            raise ValueError("need rim_distance_cm < full_distance_cm < empty_distance_cm")
        if self.fill_rate_cm_per_s <= 0 or self.drain_rate_cm_per_s < 0:
            raise ValueError("fill rate must be > 0 and drain rate >= 0")
        if self.default_horizon_s <= 0:
            raise ValueError("default_horizon_s must be > 0")

    def level_pct(self, distance_cm: float) -> float:
        span = self.empty_distance_cm - self.full_distance_cm
        return (self.empty_distance_cm - distance_cm) / span * 100.0


@dataclass(frozen=True)
class PumpPrediction:
    """What running the pump for ``duration_s`` would do from ``start_distance_cm``."""
    start_distance_cm: float
    duration_s: float
    end_distance_cm: float       # clamped at the rim
    start_level_pct: float
    peak_level_pct: float        # unclamped: >100 % is above the full line
    seconds_to_full: Optional[float]  # None if it never reaches the full line
    spills: bool                 # water would reach the rim

    def as_dict(self) -> Dict[str, float]:
        return {
            "start_distance_cm": round(self.start_distance_cm, 2),
            "duration_s": self.duration_s,
            "end_distance_cm": round(self.end_distance_cm, 2),
            "start_level_pct": round(self.start_level_pct, 1),
            "peak_level_pct": round(self.peak_level_pct, 1),
            "seconds_to_full": None if self.seconds_to_full is None
            else round(self.seconds_to_full, 1),
            "spills": self.spills,
        }


@dataclass
class LabTankState:
    distance_cm: float
    pump_on: bool = False
    pump_off_at: Optional[float] = None   # clock time a timed run ends
    overflowed: bool = False              # water reached the rim at some point
    updated_at: float = 0.0


class LabTankModel:
    """Twin state of the lab tank, advanced lazily with ``clock()`` time."""

    def __init__(self, params: LabTankParams = LabTankParams(),
                 start_distance_cm: Optional[float] = None,
                 clock: Callable[[], float] = time.monotonic):
        self.params = params
        self.clock = clock
        start = params.empty_distance_cm if start_distance_cm is None else start_distance_cm
        self.state = LabTankState(distance_cm=self._clamp(start), updated_at=clock())

    # -- physics -----------------------------------------------------------
    def _clamp(self, distance_cm: float) -> float:
        # The level cannot rise above the rim (water spills). Readings below
        # the firmware's "empty" line (distance > empty) are real and kept;
        # they simply give a negative level_pct.
        return max(distance_cm, self.params.rim_distance_cm)

    def predict(self, duration_s: Optional[float],
                start_distance_cm: Optional[float] = None) -> PumpPrediction:
        """Predict a pump run without changing the Twin's state."""
        p = self.params
        if start_distance_cm is None:
            self.advance()
            start_distance_cm = self.state.distance_cm
        duration = p.default_horizon_s if duration_s is None else float(duration_s)
        raw_end = start_distance_cm - p.fill_rate_cm_per_s * duration
        end = max(raw_end, p.rim_distance_cm)
        to_full = (start_distance_cm - p.full_distance_cm) / p.fill_rate_cm_per_s
        return PumpPrediction(
            start_distance_cm=start_distance_cm,
            duration_s=duration,
            end_distance_cm=end,
            start_level_pct=p.level_pct(start_distance_cm),
            peak_level_pct=max(p.level_pct(start_distance_cm), p.level_pct(raw_end)),
            seconds_to_full=max(0.0, to_full) if to_full <= duration else None,
            spills=raw_end <= p.rim_distance_cm,
        )

    def advance(self, now: Optional[float] = None) -> None:
        """Integrate the tank from the last update to ``now``."""
        s, p = self.state, self.params
        now = self.clock() if now is None else now
        t = s.updated_at
        if now <= t:
            return
        if s.pump_on:
            run_until = now if s.pump_off_at is None else min(now, s.pump_off_at)
            if run_until > t:
                s.distance_cm -= p.fill_rate_cm_per_s * (run_until - t)
                t = run_until
            if s.pump_off_at is not None and s.pump_off_at <= now:
                s.pump_on, s.pump_off_at = False, None
        if not s.pump_on and now > t and p.drain_rate_cm_per_s > 0:
            s.distance_cm = max(s.distance_cm, min(
                p.empty_distance_cm, s.distance_cm + p.drain_rate_cm_per_s * (now - t)))
        if s.distance_cm <= p.rim_distance_cm:
            s.distance_cm = p.rim_distance_cm
            s.overflowed = True
        s.updated_at = now

    # -- Twin operations ---------------------------------------------------
    def apply_pump(self, on: bool, duration_s: Optional[float] = None) -> None:
        """Apply a pump command to the Twin (optionally a timed run)."""
        now = self.clock()
        self.advance(now)
        self.state.pump_on = bool(on)
        self.state.pump_off_at = now + duration_s if (on and duration_s) else None

    def sync_from_physical(self, distance_cm: float, pump_on: Optional[bool] = None) -> None:
        """Read-only synchronisation from a fresh physical reading."""
        now = self.clock()
        self.state.distance_cm = self._clamp(distance_cm)
        if pump_on is not None and pump_on != self.state.pump_on:
            self.state.pump_on = pump_on
            self.state.pump_off_at = None
        self.state.overflowed = False
        self.state.updated_at = now

    def snapshot(self) -> Dict:
        self.advance()
        s, p = self.state, self.params
        return {
            "tank_distance_cm": round(s.distance_cm, 2),
            "tank_level_pct": round(p.level_pct(s.distance_cm), 1),
            "tank_flow_l_min": p.flow_l_min if s.pump_on else 0.0,
            "tank_pump_on": int(s.pump_on),
            "tank_overflow": int(s.overflowed or s.distance_cm < p.full_distance_cm),
        }

    def status_lines(self) -> list:
        """Firmware-style STATUS reply rendered from the Twin's state."""
        snap = self.snapshot()
        distance = int(round(snap["tank_distance_cm"]))
        return [
            f"Distance: {distance} cm",
            f"Flow:{snap['tank_flow_l_min']:.2f}L/m",
            f"Pump command: {'ON' if snap['tank_pump_on'] else 'OFF'}",
        ]
