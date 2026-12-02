"""Benchmark runner: one deterministic event loop per run (layer L4).

The runner is the ONLY place that advances the VirtualClock. It does not use
L3's dispatch(): dispatch hides TVulnRecords, so the runner has its own minimal
loop per request, copying dispatch's routing and validation:
  (1) pick the source (local source if request.use_local, else the persistent
      ModeledSource); (2) look up the container state (unknown id fails BEFORE
      any router call); (3) router.request; (4) registry.apply_result for EVERY
      result, including "suppressed_cooldown" ones; (5) record trace row and any
      TVulnRecord.

Event order at equal times: boot, clone, conn, tick, then insertion order.
Per event the caller order of L3 holds: update the registry first, then the
policy hook, then the requests. The same connection total goes to
record_connections and to P3.on_connections.

Clone exposure is tracked here, not in L3: apply_result clears pending_clone at
request time, before t_complete, so a connection log of (t, container, delta) is
kept and summed over [t_clone, t_reseed) per clone child.

Exposure integral approximation: the fleet unreseeded-EW total is sampled after
each event (after its requests) and held constant until the next event. A
reseed's effect on exposure is applied at t_request, not t_complete.
"""
from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from qerb.clock import ModeledSource, VirtualClock
from qerb.containers import ContainerRegistry
from qerb.guards import CooldownGuard, QuotaGuard, validate_n_req
from qerb.metrics import (CAVEATS, DEFINITIONS, FRAMING, SCHEMA_VERSION, RunData, TraceRow,
                          check_invariants, compute_metrics)
from qerb.policies import P0, P1, P2, P3, Policy
from qerb.priority import P4, PriorityQuotaGuard
from qerb.router import FallbackRouter
from qerb.scenarios import (RANK_TICK, Boot, Clone, Conn, ScenarioSpec, event_rank)
from qerb.sources import (ANUSource, EntropySource, LocalSource, MockQRNGSource,
                          SimulatedSource)

CORE_POLICY_IDS = ("P0", "P1", "P2", "P3")
POLICY_IDS = CORE_POLICY_IDS + ("P4",)
SOURCE_KINDS = ("simulated", "mock", "real")


@dataclass(frozen=True)
class RunConfig:
    policy: str
    n_req: int = 64
    interval_s: float = 30.0
    theta_conn: int = 50
    t_cool_s: float = 10.0
    t_timeout_ms: float = 2000.0
    clone_bypasses_cooldown: bool = True
    source_kind: str = "simulated"
    # None = use the scenario default (unbounded for S1-S5, 16384 for S6).
    b_quota: Optional[int] = None
    reserve_pct: int = 20

    def __post_init__(self):
        if self.policy not in POLICY_IDS:
            raise ValueError(f"unknown policy {self.policy!r}; valid: {', '.join(POLICY_IDS)}")
        if self.source_kind not in SOURCE_KINDS:
            raise ValueError(f"unknown source {self.source_kind!r}; valid: {', '.join(SOURCE_KINDS)}")
        # validate every parameter with the existing validators, whatever the policy
        validate_n_req(self.n_req)
        P1(self.interval_s, self.n_req)
        P3(self.theta_conn, self.n_req)
        CooldownGuard(self.t_cool_s)
        if self.t_timeout_ms <= 0:
            raise ValueError("t_timeout_ms must be > 0")
        if self.b_quota is not None and (isinstance(self.b_quota, bool)
                                         or not isinstance(self.b_quota, int) or self.b_quota < 0):
            raise ValueError(f"b_quota must be None or an int >= 0, got {self.b_quota!r}")
        if (isinstance(self.reserve_pct, bool) or not isinstance(self.reserve_pct, int)
                or not 0 <= self.reserve_pct <= 100):
            raise ValueError(f"reserve_pct must be an int in [0, 100], got {self.reserve_pct!r}")


def make_policy(cfg: RunConfig) -> Policy:
    if cfg.policy == "P0":
        return P0(cfg.n_req)
    if cfg.policy == "P1":
        return P1(cfg.interval_s, cfg.n_req)
    if cfg.policy == "P2":
        return P2(cfg.n_req)
    if cfg.policy == "P4":
        return P4(cfg.theta_conn, cfg.n_req)
    return P3(cfg.theta_conn, cfg.n_req)


def make_cooldown(cfg: RunConfig) -> CooldownGuard:
    if cfg.policy in ("P0", "P1"):
        return CooldownGuard(0.0)  # T_cool never constrains P0 / P1
    return CooldownGuard(cfg.t_cool_s, clone_bypasses_cooldown=cfg.clone_bypasses_cooldown)


@dataclass
class RunResult:
    meta: Dict[str, Any]
    metrics: Dict[str, Any]
    trace: List[TraceRow]
    tvulns: list
    event_log: List[Tuple[str, float, float, str]]  # (kind, event t, clock.now(), container)
    registry: ContainerRegistry
    router_metrics: Any
    modeled_calls: int

    def to_dict(self) -> Dict[str, Any]:
        return {"meta": self.meta, "metrics": self.metrics, "definitions": DEFINITIONS}


def _merged_events(spec: ScenarioSpec) -> list:
    items = []
    for seq, ev in enumerate(spec.events):
        items.append((ev.t, event_rank(ev), seq, ev))
    k, seq = 1, len(spec.events)
    while k * spec.tick_s <= spec.duration_s:
        items.append((k * spec.tick_s, RANK_TICK, seq, None))
        k += 1
        seq += 1
    items.sort(key=lambda x: (x[0], x[1], x[2]))
    return items


def effective_b_quota(spec: ScenarioSpec, cfg: RunConfig) -> Optional[int]:
    """The run config's budget, else the scenario default (None = unbounded)."""
    return cfg.b_quota if cfg.b_quota is not None else spec.default_b_quota


async def _run_async(spec: ScenarioSpec, cfg: RunConfig, inner: Optional[EntropySource],
                     local: Optional[EntropySource],
                     quota_guard: Optional[QuotaGuard] = None) -> RunResult:
    b_quota = effective_b_quota(spec, cfg)
    if cfg.policy == "P4" and b_quota is None:
        raise ValueError("P4 requires a finite budget: use scenario S6 or pass b_quota (--b-quota)")
    created: List[Any] = []
    if inner is None:
        if cfg.source_kind == "simulated":
            inner = SimulatedSource(seed=spec.seed)
        elif cfg.source_kind == "mock":
            inner = MockQRNGSource()
            created.append(inner)
        else:
            inner = ANUSource()
            created.append(inner)
    local = local or LocalSource()

    clock = VirtualClock()
    up = spec.upstream
    # Modeled latency/faults are pure functions of virtual time = t_request
    # (the clock is not advanced between the router reading it and the fetch).
    modeled = ModeledSource(inner, latency_ms=lambda i: up.latency_ms(clock.now()),
                            faults=lambda i: up.fault(clock.now()))
    if quota_guard is not None:
        quota = quota_guard
    elif cfg.policy == "P4":
        quota = PriorityQuotaGuard(b_quota, cfg.reserve_pct)
    else:
        quota = QuotaGuard(b_quota)
    set_kind = getattr(quota, "set_kind", None)   # only the priority guard has it
    router = _make_router(clock, cfg, quota, local)
    registry = ContainerRegistry()
    policy = make_policy(cfg)

    trace: List[TraceRow] = []
    tvulns: list = []
    event_log: List[Tuple[str, float, float, str]] = []
    conn_log: List[Tuple[float, str, int]] = []
    clone_times: Dict[str, float] = {}
    counts = {"boot": 0, "clone": 0, "conn": 0, "tick": 0}
    peak = 0
    integral, prev_t, prev_v = 0.0, 0.0, 0

    async def process(requests) -> None:
        for req in requests:
            src = local if req.use_local else modeled
            state = registry.get(req.container_id)          # unknown id fails before the router
            try:
                if set_kind is not None:
                    set_kind(req.kind)                       # the router never passes the kind
                res = await router.request(req.container_id, req.kind, req.n_req, src)
            finally:
                if set_kind is not None:
                    set_kind(None)
            rec = registry.apply_result(state, req, res)     # EVERY result, incl. suppressed
            trace.append(TraceRow(
                t_request=res.t_request, t_complete=res.t_complete,
                container_id=res.container_id, kind=res.kind, status=res.status, tag=res.tag,
                degraded=res.degraded, fallback_reason=res.fallback_reason,
                cooldown_bypassed=res.cooldown_bypassed,
                ext_bytes_charged=res.ext_bytes_charged,
                charged_latency_ms=res.charged_latency_ms,
                quota_remaining_after=quota.remaining))
            if rec is not None:
                tvulns.append(rec)

    try:
        for t, _rank, _seq, ev in _merged_events(spec):
            clock.advance(t - clock.now())                   # the ONLY clock advance
            if clock.now() != t:
                raise RuntimeError(f"clock drift: now={clock.now()!r} event={t!r}")
            integral += prev_v * (t - prev_t)
            if isinstance(ev, Boot):
                counts["boot"] += 1
                registry.add_container(ev.cid, t)
                reqs = policy.on_boot(registry, ev.cid, t)
                kind, cid = "boot", ev.cid
            elif isinstance(ev, Clone):
                counts["clone"] += 1
                registry.clone(ev.parent, ev.child, t)
                clone_times[ev.child] = t
                reqs = policy.on_clone(registry, ev.parent, ev.child, t)
                kind, cid = "clone", ev.child
            elif isinstance(ev, Conn):
                counts["conn"] += 1
                delta = ev.total - registry.get(ev.cid).ew_total
                if delta > 0:
                    conn_log.append((t, ev.cid, delta))
                registry.record_connections(ev.cid, ev.total, t)
                peak = max(peak, registry.unreseeded_ew(ev.cid))
                reqs = policy.on_connections(registry, ev.cid, ev.total, t)
                kind, cid = "conn", ev.cid
            else:
                counts["tick"] += 1
                reqs = policy.on_tick(registry, t)
                kind, cid = "tick", ""
            event_log.append((kind, t, clock.now(), cid))
            await process(reqs)
            prev_t, prev_v = t, registry.fleet_unreseeded_ew()
        integral += prev_v * (spec.duration_s - prev_t)
    finally:
        for src in created:  # close only clients this run created
            client = getattr(src, "_client", None)
            if client is not None:
                await client.aclose()

    data = RunData(
        scenario_id=spec.scenario_id, scenario_name=spec.name, policy=cfg.policy, seed=spec.seed,
        duration_s=spec.duration_s, n_req=cfg.n_req, router_metrics=router.metrics,
        quota_debited_total=quota.debited_total, modeled_calls=modeled.calls, registry=registry,
        trace=trace, tvulns=tvulns, conn_log=conn_log, clone_times=clone_times,
        event_counts=counts, peak_unreseeded_ew=peak, ew_exposure_integral=integral,
        b_quota=b_quota, reserve_pct=cfg.reserve_pct,
        reserve_bytes=getattr(quota, "reserve_bytes", None), quota_remaining_end=quota.remaining)
    metrics = compute_metrics(data)
    check_invariants(data, metrics)

    meta = {
        "schema_version": SCHEMA_VERSION,
        "scenario_id": spec.scenario_id, "scenario_name": spec.name,
        "policy": cfg.policy, "seed": spec.seed,
        "source": cfg.source_kind,
        "source_note": ("only the simulated source is reproducible; it is a classical "
                        "stand-in, not quantum; mock/real bytes are not reproducible; "
                        "latency and faults are always modeled"),
        "params": {
            "scenario": spec.params, "duration_s": spec.duration_s, "tick_s": spec.tick_s,
            "config": {"n_req": cfg.n_req, "interval_s": cfg.interval_s,
                       "theta_conn": cfg.theta_conn, "t_cool_s": cfg.t_cool_s,
                       "t_timeout_ms": cfg.t_timeout_ms,
                       "clone_bypasses_cooldown": cfg.clone_bypasses_cooldown,
                       "quota": "unbounded" if b_quota is None else "finite",
                       "b_quota": b_quota, "reserve_pct": cfg.reserve_pct},
        },
        "scenario_info": spec.info,
        "framing": FRAMING,
        "quantum_entropy_used": metrics["bytes"]["real_quantum_bytes"] > 0,
        "caveats": CAVEATS,
    }
    return RunResult(meta, metrics, trace, tvulns, event_log, registry, router.metrics,
                     modeled.calls)


def _make_router(clock, cfg: RunConfig, quota: QuotaGuard, local: EntropySource):
    return FallbackRouter(clock, cooldown=make_cooldown(cfg), quota=quota, local_source=local,
                          t_timeout_ms=cfg.t_timeout_ms)


def run_scenario(spec: ScenarioSpec, cfg: RunConfig, *, inner_source: Optional[EntropySource] = None,
                 local_source: Optional[EntropySource] = None,
                 quota_guard: Optional[QuotaGuard] = None) -> RunResult:
    """Sync wrapper: ONE asyncio.run per run. Sources and the quota guard may be
    injected (tests); an injected guard must match the effective budget."""
    return asyncio.run(_run_async(spec, cfg, inner_source, local_source, quota_guard))
