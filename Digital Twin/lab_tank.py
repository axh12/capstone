"""Deterministic model of the lab Stage 1 tank (physical pump + HC-SR04).

The physical tank is measured by an ultrasonic sensor mounted above the
water: a *smaller* distance means a *higher* level. The Arduino firmware
treats ``full_distance_cm`` as full and ``empty_distance_cm`` as empty, so::

    level_pct = (empty_distance_cm - distance_cm)
                / (empty_distance_cm - full_distance_cm) * 100

Level above 100 % means the water is above the "full" line (overfill); below
0 % the water is under the "empty" line, down to the tank bottom (runs dry).
The model integrates two rates calibrated on the real tank: the net fill rate
while the pump runs and the outlet's drain rate while it is off.

Control modes mirror the firmware: *remote* (the pump only changes on
command) and *auto* (refill when the level reaches the empty line, stop at
the full line). A timed ``PUMP OFF <seconds>`` hold returns to auto mode
when it ends.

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
    bottom_distance_cm: float = 22.0  # sensor distance to the tank bottom (dry)
    fill_rate_cm_per_s: float = 0.1   # net level rise while the pump runs (calibrate!)
    drain_rate_cm_per_s: float = 0.0  # level fall through the outlet, pump off (calibrate!)
    flow_l_min: float = 7.0           # flow reported while the pump runs
    default_horizon_s: float = 10.0   # run time assumed for an open-ended PUMP ON

    def __post_init__(self) -> None:
        if not (self.rim_distance_cm < self.full_distance_cm < self.empty_distance_cm
                <= self.bottom_distance_cm):
            raise ValueError("need rim < full < empty <= bottom distance (cm)")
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


@dataclass(frozen=True)
class HoldPrediction:
    """What holding the pump off for ``duration_s`` would do (outlet draining)."""
    start_distance_cm: float
    duration_s: float
    end_distance_cm: float       # clamped at the bottom
    start_level_pct: float
    min_level_pct: float         # lowest level during the hold
    seconds_to_empty: Optional[float]  # None if it never reaches the empty line
    runs_dry: bool               # water would reach the tank bottom

    def as_dict(self) -> Dict[str, float]:
        return {
            "start_distance_cm": round(self.start_distance_cm, 2),
            "duration_s": self.duration_s,
            "end_distance_cm": round(self.end_distance_cm, 2),
            "start_level_pct": round(self.start_level_pct, 1),
            "min_level_pct": round(self.min_level_pct, 1),
            "seconds_to_empty": None if self.seconds_to_empty is None
            else round(self.seconds_to_empty, 1),
            "runs_dry": self.runs_dry,
        }


@dataclass
class LabTankState:
    distance_cm: float
    pump_on: bool = False
    pump_off_at: Optional[float] = None   # clock time a timed run ends
    hold_until: Optional[float] = None    # clock time a timed OFF hold ends
    auto: bool = False                    # firmware auto level control
    overflowed: bool = False              # water reached the rim at some point
    ran_dry: bool = False                 # water reached the bottom at some point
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
    def always_unsafe_duration_s(self, pump_on: bool,
                                 rate_tolerance: float = 0.2) -> Optional[int]:
        """Shortest timed run (``pump_on``) or hold that is unsafe from *any* level.

        The operating envelope is the band between the empty and full lines
        (the firmware's auto mode keeps the tank there). A run of this length
        takes even an empty tank past the full line; a hold of this length
        drains even a full tank below the empty line. ``rate_tolerance``
        allows the real rate to be that fraction *slower* than calibrated,
        so the result stays unsafe under calibration error. Being
        state-independent, it is suitable for a network (Snort) rule; shorter
        commands depend on the current level and are left to the Twin.
        Returns None when the model has no drain (a hold can never drain).
        """
        if not 0.0 <= rate_tolerance < 1.0:
            raise ValueError("rate_tolerance must be in [0, 1)")
        p = self.params
        rate = p.fill_rate_cm_per_s if pump_on else p.drain_rate_cm_per_s
        if rate <= 0:
            return None
        span = p.empty_distance_cm - p.full_distance_cm
        # Strictly past the line: one second more than the exact crossing time.
        return int(span / (rate * (1.0 - rate_tolerance)) + 1e-9) + 1

    def _clamp(self, distance_cm: float) -> float:
        # The level cannot rise above the rim (water spills) or fall below
        # the bottom. Readings under the "empty" line are real (negative %).
        return min(max(distance_cm, self.params.rim_distance_cm),
                   self.params.bottom_distance_cm)

    def predict(self, duration_s: Optional[float],
                start_distance_cm: Optional[float] = None,
                rate_scale: float = 1.0) -> PumpPrediction:
        """Predict a pump run without changing the Twin's state.

        ``rate_scale`` > 1 predicts with a faster fill than calibrated (a
        conservative prediction under calibration uncertainty).
        """
        p = self.params
        fill = p.fill_rate_cm_per_s * rate_scale
        if start_distance_cm is None:
            self.advance()
            start_distance_cm = self.state.distance_cm
        duration = p.default_horizon_s if duration_s is None else float(duration_s)
        raw_end = start_distance_cm - fill * duration
        end = max(raw_end, p.rim_distance_cm)
        to_full = (start_distance_cm - p.full_distance_cm) / fill
        return PumpPrediction(
            start_distance_cm=start_distance_cm,
            duration_s=duration,
            end_distance_cm=end,
            start_level_pct=p.level_pct(start_distance_cm),
            peak_level_pct=max(p.level_pct(start_distance_cm), p.level_pct(raw_end)),
            seconds_to_full=max(0.0, to_full) if to_full <= duration else None,
            spills=raw_end <= p.rim_distance_cm,
        )

    def predict_hold(self, duration_s: float,
                     start_distance_cm: Optional[float] = None,
                     rate_scale: float = 1.0) -> HoldPrediction:
        """Predict holding the pump off (outlet draining) without changing state.

        ``rate_scale`` > 1 predicts a faster drain than calibrated.
        """
        p = self.params
        drain = p.drain_rate_cm_per_s * rate_scale
        if start_distance_cm is None:
            self.advance()
            start_distance_cm = self.state.distance_cm
        duration = float(duration_s)
        raw_end = start_distance_cm + drain * duration
        to_empty = None
        if drain > 0:
            needed = (p.empty_distance_cm - start_distance_cm) / drain
            to_empty = max(0.0, needed) if needed <= duration else None
        elif start_distance_cm >= p.empty_distance_cm:
            to_empty = 0.0
        return HoldPrediction(
            start_distance_cm=start_distance_cm,
            duration_s=duration,
            end_distance_cm=min(raw_end, p.bottom_distance_cm),
            start_level_pct=p.level_pct(start_distance_cm),
            min_level_pct=min(p.level_pct(start_distance_cm),
                              p.level_pct(min(raw_end, p.bottom_distance_cm))),
            seconds_to_empty=to_empty,
            runs_dry=raw_end >= p.bottom_distance_cm,
        )

    def advance(self, now: Optional[float] = None) -> None:
        """Integrate the tank from the last update to ``now`` (event by event)."""
        s, p = self.state, self.params
        now = self.clock() if now is None else now
        t = s.updated_at
        for _ in range(100000):  # bounded: each pass ends at an event or ``now``
            if t >= now:
                break
            if s.pump_on:
                end = now if s.pump_off_at is None else min(now, s.pump_off_at)
                if s.auto:  # firmware stops the pump at the full line
                    end = min(end, t + max(0.0, s.distance_cm - p.full_distance_cm)
                              / p.fill_rate_cm_per_s)
                s.distance_cm -= p.fill_rate_cm_per_s * (end - t)
                t = end
                if s.distance_cm <= p.rim_distance_cm:
                    s.distance_cm, s.overflowed = p.rim_distance_cm, True
                if s.pump_off_at is not None and t >= s.pump_off_at:
                    s.pump_on, s.pump_off_at = False, None
                elif s.auto and s.distance_cm <= p.full_distance_cm:
                    s.pump_on = False
            else:
                end = now if s.hold_until is None else min(now, s.hold_until)
                if s.auto and s.hold_until is None:
                    if s.distance_cm >= p.empty_distance_cm:
                        s.pump_on = True  # firmware refills at the empty line
                        continue
                    if p.drain_rate_cm_per_s > 0:
                        end = min(end, t + (p.empty_distance_cm - s.distance_cm)
                                  / p.drain_rate_cm_per_s)
                s.distance_cm += p.drain_rate_cm_per_s * (end - t)
                t = end
                if s.distance_cm >= p.bottom_distance_cm:
                    s.distance_cm, s.ran_dry = p.bottom_distance_cm, True
                if s.hold_until is not None and t >= s.hold_until:
                    s.hold_until, s.auto = None, True  # hold over: back to auto
        s.updated_at = max(s.updated_at, now)

    # -- Twin operations ---------------------------------------------------
    def apply_pump(self, on: bool, duration_s: Optional[float] = None) -> None:
        """Apply a pump command to the Twin (remote mode).

        ``PUMP ON <s>``: run, then stop. ``PUMP OFF <s>``: hold off, then
        return to auto level control. Without a duration the state holds.
        """
        now = self.clock()
        self.advance(now)
        s = self.state
        s.auto = False
        s.pump_on = bool(on)
        s.pump_off_at = now + duration_s if (on and duration_s) else None
        s.hold_until = now + duration_s if (not on and duration_s) else None

    def sync_from_physical(self, distance_cm: float, pump_on: Optional[bool] = None) -> None:
        """Read-only synchronisation from a fresh physical reading."""
        now = self.clock()
        self.state.distance_cm = self._clamp(distance_cm)
        if pump_on is not None and pump_on != self.state.pump_on:
            self.state.pump_on = pump_on
            self.state.pump_off_at = None
        self.state.overflowed = self.state.ran_dry = False
        self.state.updated_at = now

    def snapshot(self) -> Dict:
        self.advance()
        s, p = self.state, self.params
        return {
            "tank_distance_cm": round(s.distance_cm, 2),
            "tank_level_pct": round(p.level_pct(s.distance_cm), 1) + 0.0,  # no "-0.0"
            "tank_flow_l_min": p.flow_l_min if s.pump_on else 0.0,
            "tank_pump_on": int(s.pump_on),
            "tank_overflow": int(s.overflowed or s.distance_cm < p.full_distance_cm),
            "tank_low": int(s.ran_dry or s.distance_cm > p.empty_distance_cm),
            "tank_auto": int(s.auto),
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
