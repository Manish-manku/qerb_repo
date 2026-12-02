"""Priority quota guard and policy P4 (stretch, Stage D).

P4 = P3 requests + a reserved clone budget. The policy P4 below emits exactly
the same requests as P3. All priority behaviour lives in PriorityQuotaGuard,
which the runner installs as the router's quota when the policy is P4.

Priority semantics: a clone request may spend the whole remaining budget; boot,
tick and traffic requests (and an unset kind) may only spend while the remaining
budget stays >= reserve_bytes. A refused request falls back to the local source
immediately (the router's "quota" fallback); nothing is queued or retried.

The router never passes the request kind to the quota, so the runner calls
set_kind(kind) right before every router.request and set_kind(None) after it.
"""
from __future__ import annotations

from typing import Optional

from qerb.guards import QuotaGuard, RequestKind
from qerb.policies import P3


class PriorityQuotaGuard(QuotaGuard):
    """Finite budget with a reserve that only "clone" requests may consume.

    reserve_bytes = b_quota * reserve_pct // 100 (integer arithmetic only).
    debit() is inherited: the base class refuses exactly when can_afford(n) is
    False for the current kind, so the two can never disagree and `remaining`
    can never go negative.
    """

    def __init__(self, b_quota: int, reserve_pct: int = 20):
        if b_quota is None:
            raise ValueError("P4 requires a finite budget")
        if isinstance(b_quota, bool) or not isinstance(b_quota, int) or b_quota < 0:
            raise ValueError(f"b_quota must be an int >= 0, got {b_quota!r}")
        if (isinstance(reserve_pct, bool) or not isinstance(reserve_pct, int)
                or not 0 <= reserve_pct <= 100):
            raise ValueError(f"reserve_pct must be an int in [0, 100], got {reserve_pct!r}")
        super().__init__(b_quota)
        self._reserve_pct = reserve_pct
        self._reserve_bytes = b_quota * reserve_pct // 100
        self._kind: Optional[RequestKind] = None

    @property
    def reserve_pct(self) -> int:
        return self._reserve_pct

    @property
    def reserve_bytes(self) -> int:
        return self._reserve_bytes

    def set_kind(self, kind) -> None:
        """Set the current request kind (or None). Unknown kinds raise ValueError.
        An unset kind is treated as a general (non-clone) request."""
        self._kind = None if kind is None else RequestKind(kind)

    def can_afford(self, n: int) -> bool:
        if self._kind is RequestKind.CLONE:
            return self._remaining >= n
        return self._remaining - n >= self._reserve_bytes


class P4(P3):
    """P3 requests + reserved clone budget. Decisions are IDENTICAL to P3 (the
    reserve is enforced by PriorityQuotaGuard, not here). It never touches the
    registry, the router or the clock."""
    name = "P4"
