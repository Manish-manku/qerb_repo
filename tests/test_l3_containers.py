"""L3: ContainerRegistry, apply_result, T_vuln records, exposure, dispatch."""
import dataclasses

import pytest

from qerb.clock import ModeledSource
from qerb.containers import ContainerRegistry, TVulnRecord, dispatch
from qerb.guards import CooldownGuard, QuotaGuard
from qerb.policies import ReseedRequest
from tests.helpers import PatternSource, make_router, run


def ext(**kw):
    return ModeledSource(PatternSource("mock"), **kw)


def req(cid="c1", kind="boot", n=64, **kw):
    return ReseedRequest(cid, kind, n, **kw)


def do(router, registry, request, source):
    """router.request + apply_result, without using dispatch."""
    st = registry.get(request.container_id)
    res = run(router.request(request.container_id, request.kind, request.n_req, source))
    return res, registry.apply_result(st, request, res)


# ---- lifecycle / clone semantics -------------------------------------------
def test_add_container_defaults():
    reg = ContainerRegistry()
    st = reg.add_container("c1", 3.0)
    assert (st.parent_id, st.created_ts, st.last_reseed_ts) == (None, 3.0, None)
    assert (st.last_admitted_ts, st.last_clone_ts, st.pending_clone) == (None, None, False)
    assert (st.ew_total, st.ew_at_last_reseed, st.reseed_count) == (0, 0, 0)
    assert st.reseed_counts_by_tag == {} and reg.ids() == ["c1"] and "c1" in reg
    with pytest.raises(ValueError):
        reg.add_container("c1", 4.0)
    with pytest.raises(ValueError):
        reg.add_container(7, 4.0)


def test_clone_copies_metadata_only():
    router, clock, _ = make_router()
    reg = ContainerRegistry()
    parent = reg.add_container("p", 0.0)
    clock.advance(2.0)
    do(router, reg, req("p"), ext())                       # parent seeded at t=2
    reg.record_connections("p", 9, 2.5)
    child = reg.clone("p", "k", 5.0)
    assert child.parent_id == "p" and child.last_clone_ts == 5.0 and child.pending_clone
    assert child.last_reseed_ts == parent.last_reseed_ts == 2.0   # snapshot semantics
    assert (child.ew_total, child.ew_at_last_reseed, child.reseed_count) == (0, 0, 0)
    assert child.created_ts == 5.0 and child.reseed_counts_by_tag == {}
    assert parent.pending_clone is False and parent.ew_total == 9   # parent untouched
    # unseeded parent -> child's last_reseed_ts is None
    reg.add_container("u", 0.0)
    assert reg.clone("u", "uk", 1.0).last_reseed_ts is None


def test_clone_errors():
    reg = ContainerRegistry()
    reg.add_container("p", 0.0)
    with pytest.raises(KeyError):
        reg.clone("nope", "k", 1.0)
    reg.clone("p", "k", 1.0)
    with pytest.raises(ValueError):
        reg.clone("p", "k", 2.0)
    with pytest.raises(KeyError):
        reg.get("missing")


def test_record_connections_rules():
    reg = ContainerRegistry()
    reg.add_container("c", 0.0)
    assert reg.record_connections("c", 5, 1.0) == 5
    assert reg.record_connections("c", 5, 2.0) == 5       # same total is fine
    for bad in (4, -1, 6.0, True, None):
        with pytest.raises(ValueError):
            reg.record_connections("c", bad, 3.0)
    with pytest.raises(ValueError):
        reg.record_connections("c", 6, 0.5)               # time must not go backwards
    with pytest.raises(KeyError):
        reg.record_connections("zz", 1, 3.0)
    assert reg.get("c").ew_total == 5


def test_no_seed_bytes_stored_in_registry():
    router, _, _ = make_router()
    reg = ContainerRegistry()
    reg.add_container("c1", 0.0)
    do(router, reg, req(), ext())
    for st in reg.states():
        assert not any(isinstance(v, (bytes, bytearray)) for v in dataclasses.astuple(st))
    assert not any(isinstance(v, (bytes, bytearray))
                   for r in reg.tvuln_records for v in dataclasses.astuple(r))


# ---- apply_result -----------------------------------------------------------
def test_apply_suppressed_changes_only_suppressed_count():
    router, clock, _ = make_router(cooldown=CooldownGuard(10.0))
    reg = ContainerRegistry()
    st = reg.add_container("c1", 0.0)
    src = ext()
    do(router, reg, req(), src)
    reg.record_connections("c1", 4, 1.0)
    before = dataclasses.replace(st)
    clock.advance(5.0)
    res, rec = do(router, reg, req(kind="tick"), src)
    assert res.status == "suppressed_cooldown" and rec is None
    assert st.suppressed_count == 1
    assert dataclasses.replace(st, suppressed_count=0) == before
    assert reg.unreseeded_ew("c1") == 4                    # exposure keeps running


def test_apply_reseeded_fields_use_t_complete_and_t_request_snapshot():
    router, clock, _ = make_router()
    reg = ContainerRegistry()
    st = reg.add_container("c1", 0.0)
    clock.advance(12.0)
    reg.record_connections("c1", 5, 12.0)
    res, rec = do(router, reg, req(), ext(latency_ms=250.0))
    assert rec is None and st.last_reseed_ts == res.t_complete == 12.25
    assert st.last_admitted_ts == 12.0 and st.ew_at_last_reseed == 5
    assert st.reseed_count == 1 and st.reseed_counts_by_tag == {"mock+local": 1}
    assert st.degraded_reseed_count == 0 and st.suppressed_count == 0


def test_connections_in_latency_window_stay_unreseeded():
    router, _, _ = make_router()
    reg = ContainerRegistry()
    st = reg.add_container("c1", 0.0)
    reg.record_connections("c1", 5, 0.0)
    request = req(kind="traffic")
    res = run(router.request("c1", "traffic", 64, ext(latency_ms=500.0)))   # t_request = 0
    reg.record_connections("c1", 8, 0.2)                   # arrives inside the 500 ms window
    reg.apply_result(st, request, res)
    assert st.ew_total == 8 and st.ew_at_last_reseed == 5 and reg.unreseeded_ew("c1") == 3


def test_conn_recorded_at_exact_t_request_counts_as_reseeded():
    router, clock, _ = make_router()
    reg = ContainerRegistry()
    st = reg.add_container("c1", 0.0)
    clock.advance(4.0)
    reg.record_connections("c1", 6, 4.0)
    do(router, reg, req(kind="traffic"), ext())
    assert st.ew_at_last_reseed == 6


def test_fallback_reseed_counts_degraded_and_closes_window():
    router, clock, _ = make_router()
    reg = ContainerRegistry()
    reg.add_container("p", 0.0)
    st = reg.clone("p", "k", 1.0)
    clock.advance(1.0)
    res, rec = do(router, reg, req("k", "clone"), ext(faults=["unavailable"], latency_ms=100.0))
    assert res.tag == "fallback:local" and st.degraded_reseed_count == 1
    assert st.reseed_counts_by_tag == {"fallback:local": 1}
    assert isinstance(rec, TVulnRecord) and rec.degraded and rec.tag == "fallback:local"
    assert rec.t_clone == 1.0 and rec.t_reseed == res.t_complete
    assert rec.t_vuln_s == pytest.approx(0.1) and not rec.cooldown_bypassed
    assert st.pending_clone is False and reg.tvuln_records == [rec]


def test_tvuln_only_for_pending_clone_and_record_is_frozen():
    router, clock, _ = make_router()
    reg = ContainerRegistry()
    reg.add_container("p", 0.0)
    reg.clone("p", "k", 0.0)
    src = ext()
    _, rec = do(router, reg, req("k", "clone"), src)
    assert rec is not None and rec.t_vuln_s == 0.0 and not rec.degraded
    with pytest.raises(dataclasses.FrozenInstanceError):
        rec.t_vuln_s = 9.0
    clock.advance(5.0)
    _, rec2 = do(router, reg, req("k", "tick"), src)      # window already closed
    assert rec2 is None and len(reg.tvuln_records) == 1
    _, rec3 = do(router, reg, req("p", "boot"), src)      # non-clone container
    assert rec3 is None


def test_apply_result_consistency_checks():
    router, _, _ = make_router()
    reg = ContainerRegistry()
    st = reg.add_container("c1", 0.0)
    reg.add_container("c2", 0.0)
    res = run(router.request("c1", "boot", 64, ext()))
    with pytest.raises(ValueError):
        reg.apply_result(st, req("c2"), res)               # request/result id mismatch
    with pytest.raises(ValueError):
        reg.apply_result(st, req("c1", "tick"), res)       # kind mismatch
    with pytest.raises(ValueError):
        reg.apply_result(dataclasses.replace(st), req("c1"), res)   # unregistered copy
    assert st.reseed_count == 0


# ---- exposure getters -------------------------------------------------------
def test_exposure_getters():
    router, clock, _ = make_router()
    reg = ContainerRegistry()
    assert reg.fleet_unreseeded_ew() == 0 and reg.max_unreseeded_ew() == 0
    for cid, total in (("a", 3), ("b", 7), ("c", 0)):
        reg.add_container(cid, 0.0)
        reg.record_connections(cid, total, 0.0)
    assert [reg.unreseeded_ew(c) for c in "abc"] == [3, 7, 0]
    assert reg.fleet_unreseeded_ew() == 10 and reg.max_unreseeded_ew() == 7
    do(router, reg, req("b", "traffic"), ext())
    assert reg.unreseeded_ew("b") == 0
    assert reg.fleet_unreseeded_ew() == 3 and reg.max_unreseeded_ew() == 3
    reg.record_connections("a", 10, 1.0)
    assert reg.unreseeded_ew("a") == 10 and reg.max_unreseeded_ew() == 10


# ---- dispatch ---------------------------------------------------------------
def test_dispatch_in_order_applies_results_and_never_advances_clock():
    router, clock, local = make_router()
    reg = ContainerRegistry()
    reg.add_container("a", 0.0)
    reg.add_container("b", 0.0)
    reqs = [req("b", "boot"), req("a", "boot"), req("a", "tick", use_local=True)]
    src = ext(latency_ms=250.0)
    out = run(dispatch(reg, router, reqs, src, local))
    assert [r.container_id for r in out] == ["b", "a", "a"]
    assert [r.tag for r in out] == ["mock+local", "mock+local", "local"]
    assert src.calls == 2 and local.calls == [64, 64, 32]   # 2 mixed e_loc + 1 local path
    assert reg.get("a").reseed_count == 2 and reg.get("b").reseed_count == 1
    assert clock.now() == 0.0


def test_dispatch_needs_a_source():
    router, clock, local = make_router()
    reg = ContainerRegistry()
    reg.add_container("a", 0.0)
    with pytest.raises(ValueError):
        run(dispatch(reg, router, [req("a")], None, local))
    with pytest.raises(ValueError):
        run(dispatch(reg, router, [req("a", use_local=True)], ext(), None))
    with pytest.raises(KeyError):
        run(dispatch(reg, router, [req("zz")], ext(), local))
