"""Cooldown and quota guards (layer L1)."""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Dict, Optional

N_REQ_MIN = 32
N_REQ_MAX = 1024  # ANU cap; also below the mock server's 4096 cap


def validate_n_req(n: int) -> int:
    """n_req (external bytes fetched and budgeted) must be an int in [32, 1024]."""
    if isinstance(n, bool) or not isinstance(n, int) or not (N_REQ_MIN <= n <= N_REQ_MAX):
        raise ValueError(f"n_req must be an int in [{N_REQ_MIN}, {N_REQ_MAX}], got {n!r}")
    return n


class RequestKind(str, Enum):
    """L1 only distinguishes CLONE (cooldown bypass); it interprets nothing else."""
    BOOT = "boot"
    CLONE = "clone"
    TICK = "tick"
    TRAFFIC = "traffic"


@dataclass(frozen=True)
class Admission:
    admitted: bool
    bypassed: bool = False  # admitted ONLY because of the clone bypass


class CooldownGuard:
    """Per-container cooldown T_cool (virtual seconds).

    The stored timestamp is the container's last ADMITTED attempt, including
    attempts that ended in fallback, so a failing upstream is not hammered.
    A blocked request is suppressed (not a fallback).

    DELIBERATE DEVIATION: with clone_bypasses_cooldown=True (default) a clone
    request is admitted even inside the cooldown window. This departs from the
    letter of "cooldown applies to event-driven policies" in order to close the
    clone exposure window (T_vuln). Consequence: with unbounded quota (S1-S5) a
    clone storm is limited by nothing. The bypass never bypasses the quota.
    """

    def __init__(self, t_cool_s: float = 0.0, clone_bypasses_cooldown: bool = True):
        if t_cool_s < 0:
            raise ValueError("t_cool_s must be >= 0")
        self.t_cool_s = float(t_cool_s)
        self.clone_bypasses_cooldown = clone_bypasses_cooldown
        self._last: Dict[str, float] = {}

    def last_admitted(self, container_id: str) -> Optional[float]:
        return self._last.get(container_id)

    def admit(self, container_id: str, kind: RequestKind, now: float) -> Admission:
        kind = RequestKind(kind)
        last = self._last.get(container_id)
        if last is None or now - last >= self.t_cool_s:
            self._last[container_id] = now
            return Admission(True, False)
        if kind is RequestKind.CLONE and self.clone_bypasses_cooldown:
            self._last[container_id] = now
            return Admission(True, True)
        return Admission(False, False)


class QuotaGuard:
    """Global upstream byte budget B_quota. None = unbounded."""

    def __init__(self, b_quota: Optional[int] = None):
        if b_quota is not None and b_quota < 0:
            raise ValueError("b_quota must be >= 0 or None")
        self._remaining = b_quota
        self.debited_total = 0

    @property
    def remaining(self) -> Optional[int]:
        return self._remaining

    def can_afford(self, n: int) -> bool:
        return self._remaining is None or self._remaining >= n

    def debit(self, n: int) -> None:
        if not self.can_afford(n):
            raise ValueError("debit exceeds remaining quota")
        if self._remaining is not None:
            self._remaining -= n
        self.debited_total += n
