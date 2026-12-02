"""L2: policies P0-P3, with L3 bookkeeping and the L1 router in the loop."""
import copy
import dataclasses
import inspect
import pkgutil
import re
from pathlib import Path

import pytest

import qerb
import qerb.containers as containers_mod
import qerb.policies as policies_mod
from qerb.clock import ModeledSource
from qerb.containers import ContainerRegistry
from qerb.guards import CooldownGuard, QuotaGuard, RequestKind
from qerb.policies import P0, P1, P2, P3, Policy, ReseedRequest
from tests.helpers import PatternSource
from tests.world import World

REPO = Path(__file__).resolve().parent.parent


def ext(**kw):
    return ModeledSource(PatternSource("mock"), **kw)


def snap(reg):
    return ({c: dataclasses.asdict(reg.get(c)) for c in reg.ids()},
            copy.deepcopy(reg._hist), list(reg.tvuln_records))


def ids(reqs):
    return [(r.container_id, r.kind.value) for r in reqs]


# ---- (a) policies only decide ----------------------------------------------
def test_request_is_frozen_validated_and_kind_coerced():
    r = ReseedRequest("c", "clone", 64)
    assert r.kind is RequestKind.CLONE and r.kind == "clone" and r.use_local is False
    with pytest.raises(dataclasses.FrozenInstanceError):
        r.n_req = 99
    for bad_n in (31, 1025, 64.0, True, None):
        with pytest.raises(ValueError):
            ReseedRequest("c", "boot", bad_n)
    with pytest.raises(ValueError):
        ReseedRequest("c", "bogus", 64)
    with pytest.raises(ValueError):
        ReseedRequest(5, "boot", 64)


@pytest.mark.parametrize("make", [lambda: P0(), lambda: P1(10), lambda: P2(), lambda: P3(3)])
def test_policies_only_decide_and_never_mutate(make):
    pol = make()
    reg = ContainerRegistry()
    reg.add_container("a", 0.0)
    reg.record_connections("a", 5, 0.0)
    reg.clone("a", "b", 1.0)
    before = snap(reg)
    outs = [pol.on_tick(reg, 20.0), pol.on_boot(reg, "a", 0.0),
            pol.on_clone(reg, "a", "b", 1.0), pol.on_connections(reg, "a", 5, 1.0)]
    assert snap(reg) == before
    for out in outs:
        assert isinstance(out, list) and all(isinstance(r, ReseedRequest) for r in out)
    for hook in ("on_tick", "on_boot", "on_clone", "on_connections"):
        assert not inspect.iscoroutinefunction(getattr(pol, hook))


def test_policy_module_has_no_fetch_machinery():
    src = Path(policies_mod.__file__).read_text()
    assert not re.search(r"^\s*(import|from)\s+qerb\.(sources|router|clock)\b", src, re.M)
    assert not re.search(r"\b(get_bytes|fetch|async def|await|asyncio|httpx|\.request\()", src)
    assert not re.search(r"\b(advance|sleep_ms)\b", src)


@pytest.mark.parametrize("cls,args", [(P0, ()), (P1, (10,)), (P2, ()), (P3, (3,))])
def test_n_req_validated_at_construction(cls, args):
    for bad in (31, 1025, 64.0, True):
        with pytest.raises(ValueError):
            cls(*args, n_req=bad)
    assert cls(*args, n_req=32).n_req == 32 and cls(*args, n_req=1024).n_req == 1024


# ---- (b) P0 baseline --------------------------------------------------------
def test_p0_never_touches_upstream_or_quota():
    q = QuotaGuard(100)
    w = World(P0(), quota=q)
    r1 = w.boot("p", 0.0)
    r2 = w.clone("p", "k", 1.0)
    r3 = w.clone("p", "k2", 1.0)          # same instant: T_cool = 0, nothing suppressed
    assert w.tick(5.0) == [] and w.conns("p", 99, 6.0) == []
    for res in r1 + r2 + r3:
        assert res.tag == "local" and not res.degraded and res.fallback_reason is None
        assert res.ext_bytes_charged == 0 and res.status == "reseeded"
    assert w.source.calls == 0 and w.source.inner.calls == []
    m = w.router.metrics
    assert m.api_calls == 0 and m.fallback_total == 0 and m.suppressed == 0
    assert q.remaining == 100 and q.debited_total == 0
    assert m.seeds_by_tag == {"local": 3} and m.real_quantum_bytes() == 0
    assert w.registry.get("k").pending_clone is False
    assert w.registry.tvuln_records[0].tag == "local" and not w.registry.tvuln_records[0].degraded


def test_p0_requests_are_local_routed():
    reg = ContainerRegistry()
    reg.add_container("a", 0.0)
    assert [r.use_local for r in P0().on_boot(reg, "a", 0.0)] == [True]
    assert ids(P0().on_clone(reg, "a", "b", 1.0)) == [("b", "clone")]


# ---- (c) P1 -----------------------------------------------------------------
@pytest.mark.parametrize("bad", [0.99, 60.01, 0, -5, True, None, "10"])
def test_p1_interval_validated(bad):
    with pytest.raises(ValueError):
        P1(bad)


def test_p1_interval_bounds_accepted():
    assert P1(1).interval_s == 1.0 and P1(60).interval_s == 60.0


def test_p1_never_seeded_first_tick_and_interval_boundary():
    w = World(P1(10))
    for cid in ("b", "c", "a"):                         # insertion order != sorted
        w.registry.add_container(cid, 0.0)
    assert w.policy.on_boot(w.registry, "a", 0.0) == []   # ignores boot
    out = w.tick(0.0)
    assert [r.container_id for r in out] == ["a", "b", "c"] and {r.kind for r in out} == {"tick"}
    assert all(w.registry.get(c).last_reseed_ts == 0.0 for c in "abc")
    assert w.tick(9.99) == [] and w.tick(10.0) != []     # >= interval
    assert w.policy.on_connections(w.registry, "a", 999, 10.0) == []
    assert w.policy.on_clone(w.registry, "a", "x", 10.0) == []


def test_p1_clone_of_unseeded_parent_seeded_on_first_tick():
    w = World(P1(10))
    w.registry.add_container("p", 0.0)
    w.registry.clone("p", "k", 1.0)
    assert w.registry.get("k").last_reseed_ts is None
    out = w.tick(5.0)
    assert [r.container_id for r in out] == ["k", "p"]
    rec = w.registry.tvuln_records[0]
    assert rec.container_id == "k" and rec.t_vuln_s == 4.0


def _p1_clone_sim(clone_t, interval=10.0, spacing=5.0, horizon=80.0):
    """Ticks at fixed spacing; clone inserted at clone_t. Latency 0 (L_fetch adds directly)."""
    w = World(P1(interval))
    w.registry.add_container("p", 0.0)
    events = [(t * spacing, 1) for t in range(int(horizon / spacing) + 1)] + [(clone_t, 0)]
    for t, k in sorted(events):
        if k == 1:
            w.tick(t)
        else:
            w.at(t)
            w.registry.clone("p", "k", t)
            w.policy.on_clone(w.registry, "p", "k", t)
    return w.registry.tvuln_records


def test_p1_exact_tvuln_example():
    (rec,) = [r for r in _p1_clone_sim(12.0) if r.container_id == "k"]
    assert rec.t_vuln_s == 8.0                     # parent last seeded t=10; child at tick 20


@pytest.mark.parametrize("clone_t", [0.0, 0.5, 4.99, 5.0, 9.99, 10.0, 12.0, 14.99, 20.0, 33.3, 44.9])
def test_p1_tvuln_bounded_by_interval_plus_tick_spacing(clone_t):
    # Assumes ticks at a fixed spacing (5 s) and zero modeled latency.
    (rec,) = [r for r in _p1_clone_sim(clone_t) if r.container_id == "k"]
    assert 0.0 <= rec.t_vuln_s <= 10.0 + 5.0 and not rec.degraded


# ---- (d) P2 lifecycle -------------------------------------------------------
def test_p2_lifecycle_requests():
    reg = ContainerRegistry()
    reg.add_container("a", 0.0)
    pol = P2()
    assert ids(pol.on_boot(reg, "a", 0.0)) == [("a", "boot")]
    assert ids(pol.on_clone(reg, "a", "b", 1.0)) == [("b", "clone")]
    assert pol.on_tick(reg, 5.0) == []
    assert pol.on_connections(reg, "a", 1000, 5.0) == []
    assert not any(r.use_local for r in pol.on_boot(reg, "a", 0.0))


def test_p2_end_to_end_boot_and_clone_reseed():
    w = World(P2())
    (boot,) = w.boot("p", 0.0)
    (cl,) = w.clone("p", "k", 3.0)
    assert boot.kind == "boot" and cl.kind == "clone" and cl.tag == "mock+local"
    assert w.tick(50.0) == [] and w.conns("p", 500, 51.0) == []
    assert w.registry.get("k").pending_clone is False


# ---- (e) P3 threshold + anti-storm ----------------------------------------
@pytest.mark.parametrize("bad", [0, -1, 1.5, True, None])
def test_p3_theta_validated(bad):
    with pytest.raises(ValueError):
        P3(bad)


def test_p3_threshold_boundary_and_reset_after_reseed():
    w = World(P3(5))
    w.boot("c", 0.0)
    assert w.conns("c", 4, 1.0) == []                  # 4 < 5
    (res,) = w.conns("c", 5, 2.0)                      # 5 >= 5
    assert res.kind == "traffic" and w.registry.get("c").ew_at_last_reseed == 5
    assert w.conns("c", 9, 3.0) == []                  # delta 4
    assert len(w.conns("c", 10, 4.0)) == 1
    assert w.registry.unreseeded_ew("c") == 0


def test_p3_includes_p2_behaviour():
    pol = P3(5)
    reg = ContainerRegistry()
    reg.add_container("a", 0.0)
    assert ids(pol.on_boot(reg, "a", 0.0)) == [("a", "boot")]
    assert ids(pol.on_clone(reg, "a", "b", 1.0)) == [("b", "clone")]
    assert pol.on_tick(reg, 9.0) == []


def test_p3_anti_storm_one_admitted_traffic_reseed_per_tcool():
    w = World(P3(3), cooldown=CooldownGuard(10.0))
    w.boot("c", 0.0)
    w.boot("d", 0.0)
    admitted, total = [], 0
    for t in range(1, 26):
        total += 3                                     # every second: delta >= theta
        for res in w.conns("c", total, float(t)):
            if res.status == "reseeded":
                admitted.append(res.t_request)
    assert admitted == [10.0, 20.0]                    # exactly one per T_cool window
    assert all(b - a >= 10.0 for a, b in zip(admitted, admitted[1:]))
    assert w.router.metrics.suppressed == 23           # 9 + 9 + 5 suppressed traffic requests
    assert w.registry.get("c").suppressed_count == 23
    (res_d,) = w.conns("d", 3, 26.0)                   # other container has its own cooldown
    assert res_d.status == "reseeded"


# ---- (f) pending-clone retry ------------------------------------------------
def _suppressed_clone_world(policy, latency_ms=0.0, bypass=False):
    """Child "k" already has an admitted attempt at t=0 (recorded straight in the
    cooldown guard), so its clone request at t=1 falls inside T_cool=10.
    NOTE: a brand-new child id has no prior attempt, so this setup is the only way
    to reach the suppressed-clone path."""
    w = World(policy, source=ext(latency_ms=latency_ms),
              cooldown=CooldownGuard(10.0, clone_bypasses_cooldown=bypass))
    w.registry.add_container("p", 0.0)
    w.router.cooldown.admit("k", "boot", 0.0)
    return w


@pytest.mark.parametrize("policy", [P2(), P3(5)], ids=["P2", "P3"])
def test_pending_clone_suppressed_then_retried_after_cooldown(policy):
    w = _suppressed_clone_world(policy)
    (res,) = w.clone("p", "k", 1.0)
    k = w.registry.get("k")
    assert res.status == "suppressed_cooldown" and k.pending_clone and k.suppressed_count == 1
    assert k.last_reseed_ts is None and w.registry.tvuln_records == []
    out = w.tick(5.0)                                   # retried, still inside cooldown
    assert [(r.container_id, r.kind) for r in out] == [("k", "clone")]   # results, not requests
    assert k.suppressed_count == 2 and k.pending_clone
    (done,) = w.tick(10.0)                              # cooldown expired
    assert done.status == "reseeded" and not done.cooldown_bypassed
    (rec,) = w.registry.tvuln_records
    assert rec.t_clone == 1.0 and rec.t_reseed == 10.0 and rec.t_vuln_s == 9.0   # exact
    assert not rec.degraded and not k.pending_clone
    assert w.tick(20.0) == []                           # not a periodic reseed


def test_pending_retry_exact_value_includes_latency():
    w = _suppressed_clone_world(P2(), latency_ms=250.0)
    w.clone("p", "k", 1.0)
    w.tick(10.0)
    assert w.registry.tvuln_records[0].t_vuln_s == pytest.approx(9.25)


def test_retry_only_touches_pending_clones():
    w = _suppressed_clone_world(P2())
    w.boot("a", 0.0)
    w.clone("p", "k", 1.0)
    assert ids(w.policy.on_tick(w.registry, 5.0)) == [("k", "clone")]   # "a" and "p" ignored


# ---- (g) T_vuln definition, degraded flag, bounds ---------------------------
CASES = [  # id, source kwargs, quota, expected t_vuln, degraded, reason, bound min(L_fetch, T_timeout)
    ("ok", dict(latency_ms=300.0), None, 0.3, False, None, 0.3),
    ("timeout", dict(latency_ms=5000.0), None, 2.0, True, "timeout", 2.0),
    ("throttled", dict(latency_ms=100.0, faults=lambda i: "throttled"), None, 0.1, True,
     "throttled", 0.1),
    ("unavailable", dict(latency_ms=80.0, faults=lambda i: "unavailable"), None, 0.08, True,
     "unavailable", 0.08),
    ("quota", dict(), QuotaGuard(0), 0.0, True, "quota", 0.0),
]


@pytest.mark.parametrize("make_policy", [lambda: P2(), lambda: P3(5)], ids=["P2", "P3"])
@pytest.mark.parametrize("name,skw,quota,expect,degraded,reason,bound", CASES,
                         ids=[c[0] for c in CASES])
def test_clone_tvuln_with_bypass_bounded_by_charged_latency(make_policy, name, skw, quota,
                                                            expect, degraded, reason, bound):
    kw = {"quota": quota} if quota is not None else {}
    w = World(make_policy(), source=ext(**skw), **kw)
    w.registry.add_container("p", 0.0)
    (res,) = w.clone("p", "k", 7.0)
    (rec,) = w.registry.tvuln_records
    assert rec.t_clone == 7.0 and rec.t_reseed == res.t_complete
    assert rec.t_vuln_s == pytest.approx(expect) and rec.t_vuln_s <= bound + 1e-9
    assert rec.degraded is degraded and res.degraded is degraded
    assert res.fallback_reason == reason
    assert rec.tag == ("fallback:local" if degraded else "mock+local")
    assert w.registry.get("k").degraded_reseed_count == (1 if degraded else 0)
    assert not w.registry.get("k").pending_clone


@pytest.mark.parametrize("policy", [P2(), P3(5)], ids=["P2", "P3"])
def test_bypass_closes_window_inside_cooldown(policy):
    w = _suppressed_clone_world(policy, latency_ms=100.0, bypass=True)
    (res,) = w.clone("p", "k", 1.0)
    assert res.status == "reseeded" and res.cooldown_bypassed
    (rec,) = w.registry.tvuln_records
    assert rec.cooldown_bypassed and rec.t_vuln_s == pytest.approx(0.1)
    assert w.router.metrics.bypassed == 1


# ---- (h) quota never bypassed by clone -------------------------------------
@pytest.mark.parametrize("policy", [P2(), P3(5)], ids=["P2", "P3"])
def test_clone_bypass_never_skips_quota(policy):
    q = QuotaGuard(0)
    w = World(policy, quota=q, source=ext(), cooldown=CooldownGuard(10.0))
    w.registry.add_container("p", 0.0)
    w.router.cooldown.admit("k", "boot", 0.0)           # force the bypass path
    (res,) = w.clone("p", "k", 1.0)
    assert res.cooldown_bypassed and res.fallback_reason == "quota" and res.degraded
    assert w.source.calls == 0 and q.remaining == 0 and w.router.metrics.api_calls == 0
    (rec,) = w.registry.tvuln_records
    assert rec.degraded and rec.cooldown_bypassed and rec.t_vuln_s == 0.0
    assert w.router.metrics.fallbacks["quota"] == 1


# ---- (j) scope --------------------------------------------------------------
def test_scope_stays_at_l2_l3():
    mods = {m.name for m in pkgutil.iter_modules(qerb.__path__)}
    assert {"sources", "clock", "mixer", "guards", "router", "containers", "policies"} <= mods   # additional (L4) modules are allowed
    assert not any(hasattr(policies_mod, n) for n in ("P4", "PriorityQuota", "Runner", "Scenario"))
    mk = next((p for p in (REPO / "Makefile", REPO / "makefile") if p.exists()), None)
    if mk:
        assert re.findall(r"^([A-Za-z_-]+):", mk.read_text(), re.M) == ["mock", "test", "run"]
    for mod in ("containers", "policies"):
        src = (REPO / "qerb" / f"{mod}.py").read_text()
        assert not re.search(r"^\s*(import|from)\s+(numpy|sklearn|torch|scipy)", src, re.M), mod
        assert not re.search(r"^\s*(import time|from time)\b", src, re.M), mod
        assert not re.search(r"\.(advance|sleep_ms)\(", src), mod     # never advances the clock
    src = Path(containers_mod.__file__).read_text()
    assert not re.search(r"\.(get_bytes|fetch)\(", src)               # L3 never calls a source
    assert not re.search(r"(?m)^\s*(scenario|runner|main)\b", src)
    assert Policy.__init__ and {c.name for c in (P0, P1, P2, P3)} == {"P0", "P1", "P2", "P3"}
