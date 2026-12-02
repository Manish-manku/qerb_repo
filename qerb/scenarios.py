"""Scenarios S1-S5, event types, upstream model and a tiny integer PRNG (layer L4).

A scenario is an immutable, seed-determined list of events plus an
UpstreamModel. Events and upstream model depend only on (scenario, seed,
scenario params), never on the policy.

GRID RULE: every event time, phase boundary, duration and tick_s is a multiple
of 0.25 s (exactly representable in binary). ScenarioSpec rejects anything else.
Seed-derived "jitter" is a seed-derived 0.25 s SLOT, never a free float.

Total order at equal times (documented, enforced by ScenarioSpec and the
runner): boot, then clone, then conn, then tick, then insertion order.

No wall clock, no `random`, no numpy here: only the splitmix64 below.
"""
from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

GRID_S = 0.25
LATENCY_MIN_MS = 40
LATENCY_MAX_MS = 120
_MASK = (1 << 64) - 1

KIND_NORMAL = "normal"
KIND_THROTTLED = "throttled"
KIND_UNAVAILABLE = "unavailable"
_PHASE_TO_FAULT = {KIND_NORMAL: "ok", KIND_THROTTLED: "throttled",
                   KIND_UNAVAILABLE: "unavailable"}

RANK_BOOT, RANK_CLONE, RANK_CONN, RANK_TICK = 0, 1, 2, 3


def on_grid(x: Any) -> bool:
    """True iff x is a finite number that is a multiple of 0.25."""
    if isinstance(x, bool) or not isinstance(x, (int, float)):
        return False
    x = float(x)
    if not math.isfinite(x):
        return False
    q = x * 4.0
    return q == math.floor(q)


# ---- tiny deterministic PRNG -------------------------------------------------
class SplitMix64:
    """splitmix64: small, self-contained, integer-only."""

    def __init__(self, seed: int):
        self._s = int(seed) & _MASK

    def next_u64(self) -> int:
        self._s = (self._s + 0x9E3779B97F4A7C15) & _MASK
        z = self._s
        z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & _MASK
        z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & _MASK
        return z ^ (z >> 31)

    def randint(self, lo: int, hi: int) -> int:
        """Inclusive integer in [lo, hi]."""
        if hi < lo:
            raise ValueError("randint: hi < lo")
        return lo + self.next_u64() % (hi - lo + 1)

    def sample(self, population: Sequence, k: int) -> list:
        """k distinct items, in selection order (partial Fisher-Yates)."""
        pool = list(population)
        if not 0 <= k <= len(pool):
            raise ValueError("sample: k out of range")
        out = []
        for _ in range(k):
            out.append(pool.pop(self.randint(0, len(pool) - 1)))
        return out


def derive(seed: int, label: str) -> SplitMix64:
    """Independent sub-stream per purpose (FNV-1a over the label, no hash())."""
    x = (int(seed) ^ 0xCBF29CE484222325) & _MASK
    for ch in label:
        x = ((x ^ ord(ch)) * 0x100000001B3) & _MASK
    return SplitMix64(x)


# ---- events ------------------------------------------------------------------
@dataclass(frozen=True)
class Boot:
    t: float
    cid: str


@dataclass(frozen=True)
class Clone:
    t: float
    parent: str
    child: str


@dataclass(frozen=True)
class Conn:
    t: float
    cid: str
    total: int  # cumulative, non-decreasing per container


Event = Union[Boot, Clone, Conn]


def event_rank(ev: Event) -> int:
    if isinstance(ev, Boot):
        return RANK_BOOT
    if isinstance(ev, Clone):
        return RANK_CLONE
    if isinstance(ev, Conn):
        return RANK_CONN
    raise TypeError(f"unknown event {ev!r}")


# ---- upstream model (pure functions of virtual time) -------------------------
@dataclass(frozen=True)
class Phase:
    """[start_s, end_s) except the last phase, which is closed at duration_s."""
    start_s: float
    end_s: float
    kind: str = KIND_NORMAL
    latency_ms: Optional[int] = None  # explicit latency overrides the table


def make_latency_table(seed: int, duration_s: float) -> Tuple[int, ...]:
    """Seed-derived integer ms in [40, 120], one per 0.25 s slot over [0, duration]."""
    rng = derive(seed, "latency")
    n = int(duration_s * 4) + 1
    return tuple(rng.randint(LATENCY_MIN_MS, LATENCY_MAX_MS) for _ in range(n))


@dataclass(frozen=True)
class UpstreamModel:
    duration_s: float
    table: Tuple[int, ...]
    phases: Tuple[Phase, ...]

    def __post_init__(self):
        if not on_grid(self.duration_s) or self.duration_s <= 0:
            raise ValueError("upstream duration_s must be a positive multiple of 0.25")
        if len(self.table) < int(self.duration_s * 4) + 1:
            raise ValueError("latency table must cover [0, duration_s]")
        if not self.phases:
            raise ValueError("at least one phase is required")
        expect = 0.0
        for p in self.phases:
            if p.kind not in _PHASE_TO_FAULT:
                raise ValueError(f"unknown phase kind {p.kind!r}")
            if not (on_grid(p.start_s) and on_grid(p.end_s)):
                raise ValueError("phase boundaries must be multiples of 0.25")
            if p.start_s != expect or p.end_s <= p.start_s:
                raise ValueError("phases must be contiguous, increasing and start at 0")
            if p.latency_ms is not None and (isinstance(p.latency_ms, bool)
                                             or not isinstance(p.latency_ms, int)
                                             or p.latency_ms < 0):
                raise ValueError("phase latency_ms must be a non-negative int")
            expect = p.end_s
        if expect != self.duration_s:
            raise ValueError("phases must end exactly at duration_s")

    def phase_at(self, t: float) -> Phase:
        """Phase of a request by its t_request only. Half-open, last one closed."""
        if t < 0:
            raise ValueError("t must be >= 0")
        for p in self.phases:
            if p.start_s <= t < p.end_s:
                return p
        return self.phases[-1]  # t == duration_s (closed) or beyond: clamp

    def latency_ms(self, t: float) -> float:
        p = self.phase_at(t)
        if p.latency_ms is not None:
            return float(p.latency_ms)
        return float(self.table[min(int(t * 4), len(self.table) - 1)])

    def fault(self, t: float) -> str:
        return _PHASE_TO_FAULT[self.phase_at(t).kind]


def make_upstream(seed: int, duration_s: float,
                  phases: Optional[Sequence[Phase]] = None) -> UpstreamModel:
    if phases is None:
        phases = (Phase(0.0, float(duration_s), KIND_NORMAL),)
    return UpstreamModel(float(duration_s), make_latency_table(seed, duration_s), tuple(phases))


# ---- scenario spec -----------------------------------------------------------
@dataclass(frozen=True)
class ScenarioSpec:
    scenario_id: str
    name: str
    seed: int
    duration_s: float
    events: Tuple[Event, ...]
    upstream: UpstreamModel
    tick_s: float = 1.0
    params: Dict[str, Any] = field(default_factory=dict)
    info: Dict[str, Any] = field(default_factory=dict)
    # Finite upstream byte budget used when the run config does not give one
    # (None = unbounded, the S1-S5 behaviour).
    default_b_quota: Optional[int] = None

    def __post_init__(self):
        q = self.default_b_quota
        if q is not None and (isinstance(q, bool) or not isinstance(q, int) or q < 0):
            raise ValueError("default_b_quota must be None or an int >= 0")
        for label, v in (("duration_s", self.duration_s), ("tick_s", self.tick_s)):
            if not on_grid(v) or v <= 0:
                raise ValueError(f"{label} must be a positive multiple of 0.25, got {v!r}")
        if self.upstream.duration_s != self.duration_s:
            raise ValueError("upstream duration_s must equal scenario duration_s")
        known: set = set()
        totals: Dict[str, int] = {}
        prev = (-1.0, -1)
        for ev in self.events:
            t = ev.t
            if not on_grid(t) or t < 0 or t > self.duration_s:
                raise ValueError(f"event time {t!r} must be a multiple of 0.25 in [0, duration]")
            key = (float(t), event_rank(ev))
            if key < prev:
                raise ValueError("events must be sorted by (time, boot<clone<conn)")
            prev = key
            if isinstance(ev, Boot):
                if ev.cid in known:
                    raise ValueError(f"duplicate container {ev.cid!r}")
                known.add(ev.cid)
                totals[ev.cid] = 0
            elif isinstance(ev, Clone):
                if ev.parent not in known:
                    raise ValueError(f"clone parent {ev.parent!r} not booted yet")
                if ev.child in known:
                    raise ValueError(f"duplicate container {ev.child!r}")
                known.add(ev.child)
                totals[ev.child] = 0
            else:
                if ev.cid not in known:
                    raise ValueError(f"conn for unknown container {ev.cid!r}")
                if isinstance(ev.total, bool) or not isinstance(ev.total, int) \
                        or ev.total < totals[ev.cid]:
                    raise ValueError("connection totals must be ints and non-decreasing")
                totals[ev.cid] = ev.total


# ---- builders ----------------------------------------------------------------
class _Plan:
    """Collects boots, clones and connection DELTAS, then emits ordered events
    with cumulative totals (so overlapping traffic and spikes stay consistent)."""

    def __init__(self):
        self._items: List[tuple] = []
        self._seq = 0

    def _add(self, t: float, rank: int, payload: tuple) -> None:
        self._items.append((float(t), rank, self._seq, payload))
        self._seq += 1

    def boot(self, t: float, cid: str) -> None:
        self._add(t, RANK_BOOT, ("boot", cid))

    def clone(self, t: float, parent: str, child: str) -> None:
        self._add(t, RANK_CLONE, ("clone", parent, child))

    def delta(self, t: float, cid: str, d: int) -> None:
        self._add(t, RANK_CONN, ("delta", cid, d))

    def events(self) -> Tuple[Event, ...]:
        out: List[Event] = []
        totals: Dict[str, int] = {}
        for t, _rank, _seq, p in sorted(self._items, key=lambda x: (x[0], x[1], x[2])):
            if p[0] == "boot":
                out.append(Boot(t, p[1]))
            elif p[0] == "clone":
                out.append(Clone(t, p[1], p[2]))
            else:
                totals[p[1]] = totals.get(p[1], 0) + p[2]
                out.append(Conn(t, p[1], totals[p[1]]))
        return tuple(out)


def _steady(plan: _Plan, rng: SplitMix64, starts: Sequence[Tuple[str, float]],
            step_s: float, lo: int, hi: int, duration_s: float) -> None:
    """For each (cid, start): a delta in [lo, hi] at every multiple of step_s that
    is strictly after start and <= duration_s."""
    if step_s <= 0:
        raise ValueError("traffic step must be > 0")
    for cid, start in starts:
        k = math.floor(start / step_s) + 1
        while k * step_s <= duration_s:
            plan.delta(k * step_s, cid, rng.randint(lo, hi))
            k += 1


def _names(prefix: str, n: int) -> List[str]:
    width = max(2, len(str(n)))
    return [f"{prefix}{i + 1:0{width}d}" for i in range(n)]


def build_steady_baseline(seed: int = 0, *, n_containers: int = 20, boot_window_s: float = 10.0,
                          duration_s: float = 300.0, traffic_step_s: float = 5.0,
                          traffic_lo: int = 1, traffic_hi: int = 5,
                          tick_s: float = 1.0) -> ScenarioSpec:
    """S1: containers boot in seed-chosen slots within [0, boot_window_s); steady
    traffic; upstream jittered latency, no faults."""
    params = dict(n_containers=n_containers, boot_window_s=boot_window_s, duration_s=duration_s,
                  traffic_step_s=traffic_step_s, traffic_lo=traffic_lo, traffic_hi=traffic_hi)
    boot_rng, traffic_rng = derive(seed, "boot"), derive(seed, "traffic")
    plan, starts = _Plan(), []
    for cid in _names("c", n_containers):
        t = boot_rng.randint(0, int(boot_window_s * 4) - 1) * GRID_S
        plan.boot(t, cid)
        starts.append((cid, t))
    _steady(plan, traffic_rng, starts, traffic_step_s, traffic_lo, traffic_hi, duration_s)
    return ScenarioSpec("S1", "steady_baseline", seed, float(duration_s), plan.events(),
                        make_upstream(seed, duration_s), float(tick_s), params)


def build_boot_wave(seed: int = 0, *, n_containers: int = 200, boot_window_s: float = 5.0,
                    duration_s: float = 60.0, traffic_step_s: float = 10.0,
                    traffic_lo: int = 1, traffic_hi: int = 3,
                    tick_s: float = 1.0) -> ScenarioSpec:
    """S2: a boot wave. T_cool does not limit it (new ids have no earlier attempt)."""
    params = dict(n_containers=n_containers, boot_window_s=boot_window_s, duration_s=duration_s,
                  traffic_step_s=traffic_step_s, traffic_lo=traffic_lo, traffic_hi=traffic_hi)
    boot_rng, traffic_rng = derive(seed, "boot"), derive(seed, "traffic")
    plan, starts = _Plan(), []
    for cid in _names("c", n_containers):
        t = boot_rng.randint(0, int(boot_window_s * 4) - 1) * GRID_S
        plan.boot(t, cid)
        starts.append((cid, t))
    _steady(plan, traffic_rng, starts, traffic_step_s, traffic_lo, traffic_hi, duration_s)
    return ScenarioSpec("S2", "boot_wave", seed, float(duration_s), plan.events(),
                        make_upstream(seed, duration_s), float(tick_s), params)


def build_clone_burst(seed: int = 0, *, n_parents: int = 10, n_clones: int = 100,
                      clone_start_s: float = 30.0, clone_window_s: float = 2.0,
                      duration_s: float = 120.0, traffic_step_s: float = 10.0,
                      traffic_lo: int = 1, traffic_hi: int = 3, child_conn_lo: int = 1,
                      child_conn_hi: int = 5, tick_s: float = 1.0) -> ScenarioSpec:
    """S3: a clone burst. Children are named clone-0001... in event order and
    each opens connections at exactly its clone time."""
    params = dict(n_parents=n_parents, n_clones=n_clones, clone_start_s=clone_start_s,
                  clone_window_s=clone_window_s, duration_s=duration_s,
                  traffic_step_s=traffic_step_s, traffic_lo=traffic_lo, traffic_hi=traffic_hi,
                  child_conn_lo=child_conn_lo, child_conn_hi=child_conn_hi)
    clone_rng, traffic_rng = derive(seed, "clone"), derive(seed, "traffic")
    conn_rng = derive(seed, "child_conn")
    parents = _names("p", n_parents)
    plan = _Plan()
    for cid in parents:
        plan.boot(0.0, cid)
    slots = int(clone_window_s / GRID_S)
    draws = [(clone_rng.randint(0, slots - 1), clone_rng.randint(0, n_parents - 1), i)
             for i in range(n_clones)]
    draws.sort(key=lambda d: (d[0], d[2]))
    starts = [(cid, 0.0) for cid in parents]
    for n, (slot, pi, _i) in enumerate(draws, 1):
        t = clone_start_s + slot * GRID_S
        child = f"clone-{n:04d}"
        plan.clone(t, parents[pi], child)
        plan.delta(t, child, conn_rng.randint(child_conn_lo, child_conn_hi))
        starts.append((child, t))
    _steady(plan, traffic_rng, starts, traffic_step_s, traffic_lo, traffic_hi, duration_s)
    return ScenarioSpec("S3", "clone_burst", seed, float(duration_s), plan.events(),
                        make_upstream(seed, duration_s), float(tick_s), params)


def build_ew_spike(seed: int = 0, *, n_containers: int = 20, duration_s: float = 150.0,
                   traffic_step_s: float = 10.0, traffic_lo: int = 1, traffic_hi: int = 3,
                   spike_times_s: Sequence[float] = (60.0, 65.0, 90.0), spike_size: int = 5,
                   spike_overlap: int = 3, spike_total: int = 2000, spike_steps: int = 4,
                   tick_s: float = 1.0) -> ScenarioSpec:
    """S4: east-west spikes. Spike 2 = `spike_overlap` containers of spike 1 plus
    others, so the cooldown overlap is guaranteed by construction."""
    if len(spike_times_s) != 3:
        raise ValueError("ew_spike needs exactly three spike times")
    if spike_total % spike_steps != 0:
        raise ValueError("spike_total must be divisible by spike_steps")
    params = dict(n_containers=n_containers, duration_s=duration_s,
                  traffic_step_s=traffic_step_s, traffic_lo=traffic_lo, traffic_hi=traffic_hi,
                  spike_times_s=list(spike_times_s), spike_size=spike_size,
                  spike_overlap=spike_overlap, spike_total=spike_total, spike_steps=spike_steps)
    traffic_rng, spike_rng = derive(seed, "traffic"), derive(seed, "spike")
    cids = _names("c", n_containers)
    plan = _Plan()
    for cid in cids:
        plan.boot(0.0, cid)
    _steady(plan, traffic_rng, [(c, 0.0) for c in cids], traffic_step_s, traffic_lo,
            traffic_hi, duration_s)
    set_a = sorted(spike_rng.sample(cids, spike_size))
    others = [c for c in cids if c not in set_a]
    set_b = sorted(spike_rng.sample(set_a, spike_overlap)
                   + spike_rng.sample(others, spike_size - spike_overlap))
    set_c = sorted(spike_rng.sample(cids, spike_size))
    spikes = []
    for t0, chosen in zip(spike_times_s, (set_a, set_b, set_c)):
        spikes.append({"t": float(t0), "containers": list(chosen)})
        for cid in chosen:
            for j in range(spike_steps):
                plan.delta(t0 + j * GRID_S, cid, spike_total // spike_steps)
    return ScenarioSpec("S4", "ew_spike", seed, float(duration_s), plan.events(),
                        make_upstream(seed, duration_s), float(tick_s), params,
                        {"spikes": spikes})


S5_DEFAULT_PHASES = (
    (0.0, 60.0, KIND_NORMAL, None),
    (60.0, 90.0, KIND_NORMAL, 3000),       # slow: exceeds T_timeout=2000 -> timeout
    (90.0, 120.0, KIND_THROTTLED, None),   # 429
    (120.0, 150.0, KIND_UNAVAILABLE, None),  # 503
    (150.0, 180.0, KIND_NORMAL, 1500),     # slow but under timeout
    (180.0, 240.0, KIND_NORMAL, None),     # closed at duration_s
)


def build_upstream_degraded(seed: int = 0, *, n_containers: int = 20, duration_s: float = 240.0,
                            clone_start_s: float = 20.0, clone_every_s: float = 10.0,
                            traffic_step_s: float = 10.0, traffic_lo: int = 1,
                            traffic_hi: int = 3, child_conn_lo: int = 1, child_conn_hi: int = 5,
                            phases: Optional[Sequence[Sequence]] = None,
                            tick_s: float = 1.0) -> ScenarioSpec:
    """S5: degraded upstream by phase (decided by t_request) with a steady clone trickle."""
    if phases is None:
        if duration_s != 240.0:
            raise ValueError("custom duration_s needs explicit phases")
        phases = S5_DEFAULT_PHASES
    phase_objs = tuple(Phase(float(a), float(b), k, lat) for a, b, k, lat in phases)
    params = dict(n_containers=n_containers, duration_s=duration_s, clone_start_s=clone_start_s,
                  clone_every_s=clone_every_s, traffic_step_s=traffic_step_s,
                  traffic_lo=traffic_lo, traffic_hi=traffic_hi, child_conn_lo=child_conn_lo,
                  child_conn_hi=child_conn_hi, phases=[list(p) for p in phases])
    traffic_rng, clone_rng = derive(seed, "traffic"), derive(seed, "clone")
    conn_rng = derive(seed, "child_conn")
    cids = _names("c", n_containers)
    plan = _Plan()
    for cid in cids:
        plan.boot(0.0, cid)
    starts = [(c, 0.0) for c in cids]
    n, k = 0, 0
    while clone_start_s + k * clone_every_s <= duration_s:
        t = clone_start_s + k * clone_every_s
        n += 1
        child = f"clone-{n:04d}"
        plan.clone(t, cids[clone_rng.randint(0, n_containers - 1)], child)
        plan.delta(t, child, conn_rng.randint(child_conn_lo, child_conn_hi))
        starts.append((child, t))
        k += 1
    _steady(plan, traffic_rng, starts, traffic_step_s, traffic_lo, traffic_hi, duration_s)
    return ScenarioSpec("S5", "upstream_degraded", seed, float(duration_s), plan.events(),
                        make_upstream(seed, duration_s, phase_objs), float(tick_s), params)


S6_DEFAULT_B_QUOTA = 16384


def build_tight_budget(seed: int = 0, *, n_containers: int = 40, boot_window_s: float = 10.0,
                       duration_s: float = 300.0, traffic_step_s: float = 5.0,
                       traffic_lo: int = 20, traffic_hi: int = 40, n_clones: int = 50,
                       clone_start_s: float = 240.0, clone_window_s: float = 2.0,
                       child_conn_lo: int = 1, child_conn_hi: int = 5,
                       child_traffic_step_s: float = 10.0, child_traffic_lo: int = 1,
                       child_traffic_hi: int = 3, tick_s: float = 1.0,
                       b_quota: Optional[int] = S6_DEFAULT_B_QUOTA) -> ScenarioSpec:
    """S6: a finite upstream byte budget is the only stressor (no faults). Heavy
    parent traffic spends the budget; a clone storm arrives late, at t in
    [clone_start_s, clone_start_s + clone_window_s). `b_quota` is the default
    budget for runs of this scenario (a run config may override it)."""
    params = dict(n_containers=n_containers, boot_window_s=boot_window_s, duration_s=duration_s,
                  traffic_step_s=traffic_step_s, traffic_lo=traffic_lo, traffic_hi=traffic_hi,
                  n_clones=n_clones, clone_start_s=clone_start_s, clone_window_s=clone_window_s,
                  child_conn_lo=child_conn_lo, child_conn_hi=child_conn_hi,
                  child_traffic_step_s=child_traffic_step_s, child_traffic_lo=child_traffic_lo,
                  child_traffic_hi=child_traffic_hi, b_quota=b_quota)
    boot_rng, traffic_rng = derive(seed, "boot"), derive(seed, "traffic")
    clone_rng, conn_rng = derive(seed, "clone"), derive(seed, "child_conn")
    child_traffic_rng = derive(seed, "child_traffic")
    parents = _names("c", n_containers)
    plan, parent_starts = _Plan(), []
    for cid in parents:
        t = boot_rng.randint(0, int(boot_window_s * 4) - 1) * GRID_S
        plan.boot(t, cid)
        parent_starts.append((cid, t))
    _steady(plan, traffic_rng, parent_starts, traffic_step_s, traffic_lo, traffic_hi, duration_s)
    slots = int(clone_window_s / GRID_S)
    draws = [(clone_rng.randint(0, slots - 1), clone_rng.randint(0, n_containers - 1), i)
             for i in range(n_clones)]
    draws.sort(key=lambda d: (d[0], d[2]))
    child_starts = []
    for n, (slot, pi, _i) in enumerate(draws, 1):
        t = clone_start_s + slot * GRID_S
        child = f"clone-{n:04d}"
        plan.clone(t, parents[pi], child)
        plan.delta(t, child, conn_rng.randint(child_conn_lo, child_conn_hi))
        child_starts.append((child, t))
    _steady(plan, child_traffic_rng, child_starts, child_traffic_step_s, child_traffic_lo,
            child_traffic_hi, duration_s)
    return ScenarioSpec("S6", "tight_budget", seed, float(duration_s), plan.events(),
                        make_upstream(seed, duration_s), float(tick_s), params,
                        default_b_quota=b_quota)


SCENARIO_IDS = ("S1", "S2", "S3", "S4", "S5")            # core scenarios (unbounded quota)
ALL_SCENARIO_IDS = SCENARIO_IDS + ("S6",)                 # core + stretch
SCENARIO_NAMES = {"S1": "steady_baseline", "S2": "boot_wave", "S3": "clone_burst",
                  "S4": "ew_spike", "S5": "upstream_degraded", "S6": "tight_budget"}
DEFAULT_B_QUOTA = {"S1": None, "S2": None, "S3": None, "S4": None, "S5": None,
                   "S6": S6_DEFAULT_B_QUOTA}
_BUILDERS = {"S1": build_steady_baseline, "S2": build_boot_wave, "S3": build_clone_burst,
             "S4": build_ew_spike, "S5": build_upstream_degraded, "S6": build_tight_budget}


def resolve_scenario_id(token: str) -> str:
    """Map a name or id (case-insensitive) to S1..S5, or raise ValueError."""
    t = str(token).strip()
    if t.upper() in _BUILDERS:
        return t.upper()
    for sid, name in SCENARIO_NAMES.items():
        if t.lower() == name:
            return sid
    raise ValueError(f"unknown scenario {token!r}; valid: "
                     + ", ".join(f"{s} ({SCENARIO_NAMES[s]})" for s in ALL_SCENARIO_IDS))


def build_scenario(token: str, seed: int = 0, **params: Any) -> ScenarioSpec:
    return _BUILDERS[resolve_scenario_id(token)](seed, **params)
