"""Container model, exposure and T_vuln tracking (layer L3).

L3 is bookkeeping only. It stores metadata (timestamps, counters, lineage); it
never stores seed bytes or raw entropy, never calls a source and never advances
the clock. The caller (L4 later) is responsible for the order of events:

    registry.add_container / registry.clone / registry.record_connections
        -> policy.on_*(...)  -> dispatch(...)  -> (apply_result happens inside)

T_vuln definition: for a clone child, T_vuln = result.t_complete - t_clone of
the FIRST "reseeded" result after the clone (a fallback:local seed also closes
the window but is flagged degraded). Under L1, t_complete = t_request + charged
latency, so T_vuln includes the modeled fetch latency.
"""
from __future__ import annotations

import bisect
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple

from qerb.policies import ReseedRequest
from qerb.router import STATUS_RESEEDED, STATUS_SUPPRESSED, FallbackRouter, ReseedResult
from qerb.guards import RequestKind
from qerb.sources import EntropySource


@dataclass(frozen=True)
class TVulnRecord:
    container_id: str
    t_clone: float
    t_reseed: float          # result.t_complete of the closing reseed
    t_vuln_s: float
    degraded: bool           # True when the closing seed was fallback:local
    tag: str
    cooldown_bypassed: bool


@dataclass
class ContainerState:
    container_id: str
    parent_id: Optional[str]
    created_ts: float
    last_reseed_ts: Optional[float] = None
    last_admitted_ts: Optional[float] = None
    last_clone_ts: Optional[float] = None
    pending_clone: bool = False
    ew_total: int = 0
    ew_at_last_reseed: int = 0
    reseed_count: int = 0
    suppressed_count: int = 0
    degraded_reseed_count: int = 0
    reseed_counts_by_tag: Dict[str, int] = field(default_factory=dict)


class ContainerRegistry:
    """Owns all ContainerState objects. Containers are plain string ids."""

    def __init__(self):
        self._states: Dict[str, ContainerState] = {}
        # (timestamps, totals) history of C_EW per container, so the total "as
        # of t_request" can be recovered when a result is applied later.
        self._hist: Dict[str, Tuple[List[float], List[int]]] = {}
        self._tvuln: List[TVulnRecord] = []

    # -- lookup --------------------------------------------------------------
    def __contains__(self, container_id: str) -> bool:
        return container_id in self._states

    def __len__(self) -> int:
        return len(self._states)

    def ids(self) -> List[str]:
        return sorted(self._states)

    def states(self) -> List[ContainerState]:
        """All states in sorted id order (deterministic)."""
        return [self._states[c] for c in self.ids()]

    def get(self, container_id: str) -> ContainerState:
        try:
            return self._states[container_id]
        except KeyError:
            raise KeyError(f"unknown container {container_id!r}") from None

    @property
    def tvuln_records(self) -> List[TVulnRecord]:
        return list(self._tvuln)

    # -- lifecycle -----------------------------------------------------------
    def _new(self, container_id: str, parent_id: Optional[str], now: float) -> ContainerState:
        if not isinstance(container_id, str):
            raise ValueError("container_id must be a plain string")
        if container_id in self._states:
            raise ValueError(f"container {container_id!r} already exists")
        st = ContainerState(container_id, parent_id, float(now))
        self._states[container_id] = st
        self._hist[container_id] = ([float(now)], [0])
        return st

    def add_container(self, container_id: str, now: float) -> ContainerState:
        """Boot: a fresh, never-seeded container."""
        return self._new(container_id, None, now)

    def clone(self, parent_id: str, child_id: str, now: float) -> ContainerState:
        """Metadata-only clone. Never copies seed bytes. The child inherits the
        parent's last_reseed_ts (snapshot semantics) and starts with
        pending_clone=True, ew_total=0, ew_at_last_reseed=0."""
        parent = self.get(parent_id)
        child = self._new(child_id, parent_id, now)
        child.last_reseed_ts = parent.last_reseed_ts
        child.last_clone_ts = float(now)
        child.pending_clone = True
        return child

    def record_connections(self, container_id: str, total: int, now: float) -> int:
        """Record the cumulative east-west connection total C_EW at time `now`.
        The total must be a non-negative int and never decreases."""
        st = self.get(container_id)
        if isinstance(total, bool) or not isinstance(total, int) or total < 0:
            raise ValueError(f"total must be a non-negative int, got {total!r}")
        if total < st.ew_total:
            raise ValueError("connection total must not decrease")
        ts, vals = self._hist[container_id]
        if now < ts[-1]:
            raise ValueError("connection time must not go backwards")
        if total != st.ew_total:
            ts.append(float(now))
            vals.append(total)
            st.ew_total = total
        return st.ew_total

    def _ew_as_of(self, container_id: str, t: float) -> int:
        ts, vals = self._hist[container_id]
        i = bisect.bisect_right(ts, t) - 1
        return vals[i] if i >= 0 else 0

    # -- results -------------------------------------------------------------
    def apply_result(self, state: ContainerState, request: ReseedRequest,
                     result: ReseedResult) -> Optional[TVulnRecord]:
        """Fold one router result into the container. Returns the TVulnRecord
        if this result closed a pending clone window, else None."""
        if self._states.get(state.container_id) is not state:
            raise ValueError("state is not registered in this registry")
        if not (request.container_id == state.container_id == result.container_id):
            raise ValueError("container id mismatch between state, request and result")
        if RequestKind(result.kind) is not request.kind:
            raise ValueError("request kind does not match result kind")

        if result.status == STATUS_SUPPRESSED:
            state.suppressed_count += 1       # nothing else changes; exposure keeps running
            return None
        if result.status != STATUS_RESEEDED:
            raise ValueError(f"unknown result status {result.status!r}")

        state.last_admitted_ts = result.t_request
        state.last_reseed_ts = result.t_complete
        # Connections that arrive during the latency window stay unreseeded.
        state.ew_at_last_reseed = self._ew_as_of(state.container_id, result.t_request)
        state.reseed_count += 1
        state.reseed_counts_by_tag[result.tag] = state.reseed_counts_by_tag.get(result.tag, 0) + 1
        if result.degraded:
            state.degraded_reseed_count += 1

        if not state.pending_clone:
            return None
        rec = TVulnRecord(
            container_id=state.container_id, t_clone=state.last_clone_ts,
            t_reseed=result.t_complete, t_vuln_s=result.t_complete - state.last_clone_ts,
            degraded=result.degraded, tag=result.tag,
            cooldown_bypassed=result.cooldown_bypassed)
        self._tvuln.append(rec)
        state.pending_clone = False
        return rec

    # -- point-in-time exposure getters -------------------------------------
    def unreseeded_ew(self, container_id: str) -> int:
        st = self.get(container_id)
        return st.ew_total - st.ew_at_last_reseed

    def fleet_unreseeded_ew(self) -> int:
        return sum(s.ew_total - s.ew_at_last_reseed for s in self._states.values())

    def max_unreseeded_ew(self) -> int:
        return max((s.ew_total - s.ew_at_last_reseed for s in self._states.values()), default=0)


async def dispatch(registry: ContainerRegistry, router: FallbackRouter,
                   requests: Sequence[ReseedRequest], source: Optional[EntropySource],
                   local_source: Optional[EntropySource]) -> List[ReseedResult]:
    """Minimal driver, NOT a runner: for each request, in order, call the L1
    router once, then apply_result. Requests with use_local=True go to
    `local_source`, all others to `source`. It never advances the clock."""
    results: List[ReseedResult] = []
    for req in requests:
        src = local_source if req.use_local else source
        if src is None:
            raise ValueError("no source supplied for this request")
        state = registry.get(req.container_id)
        result = await router.request(req.container_id, req.kind, req.n_req, src)
        registry.apply_result(state, req, result)
        results.append(result)
    return results
