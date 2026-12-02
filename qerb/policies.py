"""Deterministic reseeding policies P0-P3 (layer L2).

Policies only DECIDE. They read the registry and return ReseedRequest lists;
they never call a source or the router, never mutate the registry, never touch
the clock and do no I/O. The caller (L4) must update the registry first
(add_container / clone / record_connections) and then call the matching hook.
Containers are always visited in sorted id order, so output is deterministic.

Configuration notes (router side, not enforced here):
  * P0 and P1: use CooldownGuard(0.0) so cooldown never suppresses anything.
  * P2 and P3: T_cool > 0 applies to "traffic" (P3). "clone" bypasses cooldown
    unless clone_bypasses_cooldown=False; the bypass never skips the quota.
No P4 here (priority-quota policy is stretch work for a later stage).
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, List

from qerb.guards import RequestKind, validate_n_req

if TYPE_CHECKING:  # type hints only; policies never import L3 at runtime
    from qerb.containers import ContainerRegistry

INTERVAL_MIN_S = 1.0
INTERVAL_MAX_S = 60.0


@dataclass(frozen=True)
class ReseedRequest:
    container_id: str
    kind: RequestKind
    n_req: int
    # Routing hint: True means "serve from the local source" (P0 baseline).
    use_local: bool = False

    def __post_init__(self):
        if not isinstance(self.container_id, str):
            raise ValueError("container_id must be a plain string")
        object.__setattr__(self, "kind", RequestKind(self.kind))
        validate_n_req(self.n_req)


class Policy:
    """Uniform interface. Every hook returns a (possibly empty) request list."""
    name = "policy"

    def __init__(self, n_req: int = 64):
        self.n_req = validate_n_req(n_req)

    def _req(self, container_id: str, kind: str, use_local: bool = False) -> ReseedRequest:
        return ReseedRequest(container_id, RequestKind(kind), self.n_req, use_local)

    def on_tick(self, registry: "ContainerRegistry", now: float) -> List[ReseedRequest]:
        return []

    def on_boot(self, registry: "ContainerRegistry", container_id: str,
                now: float) -> List[ReseedRequest]:
        return []

    def on_clone(self, registry: "ContainerRegistry", parent_id: str, child_id: str,
                 now: float) -> List[ReseedRequest]:
        return []

    def on_connections(self, registry: "ContainerRegistry", container_id: str, total: int,
                       now: float) -> List[ReseedRequest]:
        return []


class P0(Policy):
    """Local-only baseline: reseed on boot and clone, from the local source
    (use_local=True), never on ticks or traffic. The router returns tag "local"."""
    name = "P0"

    def on_boot(self, registry, container_id, now):
        return [self._req(container_id, "boot", use_local=True)]

    def on_clone(self, registry, parent_id, child_id, now):
        return [self._req(child_id, "clone", use_local=True)]


class P1(Policy):
    """Fixed interval. Ignores boot, clone and traffic; it only learns about
    them through the registry (never-seeded, inherited last_reseed_ts)."""
    name = "P1"

    def __init__(self, interval_s: float, n_req: int = 64):
        super().__init__(n_req)
        if (isinstance(interval_s, bool) or not isinstance(interval_s, (int, float))
                or not INTERVAL_MIN_S <= interval_s <= INTERVAL_MAX_S):
            raise ValueError(f"interval_s must be in [{INTERVAL_MIN_S}, {INTERVAL_MAX_S}]")
        self.interval_s = float(interval_s)

    def on_tick(self, registry, now):
        out = []
        for st in registry.states():
            if st.last_reseed_ts is None or now - st.last_reseed_ts >= self.interval_s:
                out.append(self._req(st.container_id, "tick"))
        return out


class P2(Policy):
    """Lifecycle: "boot" on boot, "clone" on clone (for the child).

    Pending-clone retry: on_tick re-requests a clone ONLY for containers still
    pending_clone (a clone request suppressed by cooldown when the bypass is
    off). It is not a periodic reseed."""
    name = "P2"

    def on_boot(self, registry, container_id, now):
        return [self._req(container_id, "boot")]

    def on_clone(self, registry, parent_id, child_id, now):
        return [self._req(child_id, "clone")]

    def on_tick(self, registry, now):
        return [self._req(st.container_id, "clone")
                for st in registry.states() if st.pending_clone]


class P3(P2):
    """P2 plus a traffic rule: request "traffic" when
    total - ew_at_last_reseed >= theta_conn. L1 enforces T_cool on it."""
    name = "P3"

    def __init__(self, theta_conn: int, n_req: int = 64):
        super().__init__(n_req)
        if isinstance(theta_conn, bool) or not isinstance(theta_conn, int) or theta_conn < 1:
            raise ValueError("theta_conn must be an int >= 1")
        self.theta_conn = theta_conn

    def on_connections(self, registry, container_id, total, now):
        st = registry.get(container_id)
        if total - st.ew_at_last_reseed >= self.theta_conn:
            return [self._req(container_id, "traffic")]
        return []
