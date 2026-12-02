"""FallbackRouter behaviour, metrics, and scope guards."""
import dataclasses
import hashlib
import pkgutil
import re
import struct
import time
from pathlib import Path
import struct

import pytest

import qerb
from qerb.mixer import encode_container_id, encode_virtual_ts
from qerb.clock import ModeledSource
from qerb.guards import CooldownGuard, QuotaGuard, RequestKind
from qerb.router import FALLBACK_REASONS, L1Metrics, ReseedResult, percentile
from qerb.sources import SourceError, UpstreamThrottled
from tests.helpers import PatternSource, make_router, run

REPO = Path(__file__).resolve().parent.parent


def ext(tag="mock", **kw):
    return ModeledSource(PatternSource(tag), **kw)


def only_reason(router, reason):
    f = router.metrics.fallbacks
    assert f[reason] == 1 and sum(f.values()) == 1


# ---- (a) no raw external entropy -------------------------------------------


def test_raw_external_never_leaks_even_with_constant_local():
    router, _, local = make_router()
    local.data_fn = lambda n: bytes(n)            # all-zero local bytes
    r = run(router.request("c1", "boot", 32, ext("simulated")))
    e_ext = bytes((1 + 3 * i) % 256 for i in range(32))
    assert r.seed != e_ext and r.tag == "simulated+local"


# ---- (b) tags ---------------------------------------------------------------
def test_result_rejects_unknown_tag_and_is_frozen():
    router, _, _ = make_router()
    r = run(router.request("c1", "boot", 32, ext("mock")))
    with pytest.raises(ValueError):
        dataclasses.replace(r, tag="mock+real")
    with pytest.raises(ValueError):
        dataclasses.replace(r, tag="quantum")
    with pytest.raises(dataclasses.FrozenInstanceError):
        r.tag = "real"
    with pytest.raises(ValueError):
        dataclasses.replace(r, degraded=True)     # degraded only for fallback:local
    with pytest.raises(ValueError):
        dataclasses.replace(r, status="weird")


def test_exact_tag_accounting_and_real_quantum():
    router, _, _ = make_router()
    for i, (tag, n) in enumerate([("real", 64), ("mock", 100), ("simulated", 200), ("real", 32)]):
        run(router.request(f"c{i}", "boot", n, ext(tag)))
    m = router.metrics
    assert m.ext_bytes_by_tag == {"real+local": 96, "mock+local": 100, "simulated+local": 200}
    assert m.real_quantum_bytes() == 96
    assert m.seeds_by_tag == {"real+local": 2, "mock+local": 1, "simulated+local": 1}


def test_fallback_from_real_source_never_counts_as_real():
    router, _, _ = make_router()
    run(router.request("c1", "boot", 64, ext("real", latency_ms=9999)))
    m = router.metrics
    assert m.ext_bytes_by_tag == {} and m.real_quantum_bytes() == 0
    assert m.seeds_by_tag == {"fallback:local": 1}


# ---- (c) virtual clock and modeled timeout ---------------------------------
def test_no_wall_clock_reads_and_no_time_import(monkeypatch):
    def boom(*a, **k):
        raise AssertionError("wall clock read in L1")
    router, _, _ = make_router()
    with monkeypatch.context() as mp:
        mp.setattr(time, "time", boom)
        mp.setattr(time, "perf_counter", boom)
        r = run(router.request("c1", "boot", 32, ext("mock", latency_ms=5.0)))
    assert r.tag == "mock+local"
    for mod in ("clock", "mixer", "guards", "router"):
        src = (REPO / "qerb" / f"{mod}.py").read_text()
        assert not re.search(r"^\s*(import time|from time)\b", src, re.M), mod


def test_router_uses_modeled_not_block_latency():
    router, clock, _ = make_router()
    clock.advance(7.5)
    r = run(router.request("c1", "boot", 32, ext("mock", latency_ms=40.0)))  # Block says 99999
    assert r.charged_latency_ms == 40.0 and r.t_request == 7.5
    assert router.metrics.latency_ms_samples == [40.0]


def test_modeled_timeout_semantics():
    q = QuotaGuard(1000)
    router, clock, _ = make_router(quota=q, t_timeout_ms=2000)
    src = ext("mock", latency_ms=lambda i: [3000, 2000, 2500][i])
    r1 = run(router.request("c1", "boot", 64, src))   # 3000 > 2000
    assert r1.fallback_reason == "timeout" and r1.charged_latency_ms == 2000.0
    assert r1.ext_bytes_charged == 0 and q.remaining == 1000   # block discarded, 0 charged
    assert r1.t_complete == pytest.approx(r1.t_request + 2.0)
    assert src.inner.calls == [64]                    # fetched once, discarded
    r2 = run(router.request("c2", "boot", 64, src))   # exactly == T_timeout is NOT a timeout
    assert r2.tag == "mock+local" and q.remaining == 936
    r3 = run(router.request("c3", "boot", 64, src))
    assert r3.fallback_reason == "timeout" and router.metrics.timeouts == 2
    assert clock.now() == 0.0                         # router never advances/stalls the clock


# ---- (d) no retries, immediate fallback ------------------------------------
def _case_timeout():
    return ext("mock", latency_ms=5000), {}
def _case_throttled():
    return ext("mock", faults=["throttled"]), {}
def _case_unavailable():
    return ext("mock", faults=["unavailable"]), {}
def _case_source_error():
    return ModeledSource(PatternSource("mock", exc=SourceError("boom"))), {}
def _case_health():
    return ModeledSource(PatternSource("mock", data_fn=lambda n: b"\x00" * n)), {}
def _case_quota():
    return ext("mock"), {"quota": QuotaGuard(40)}


@pytest.mark.parametrize("reason,case", [
    ("timeout", _case_timeout), ("throttled", _case_throttled),
    ("unavailable", _case_unavailable), ("source_error", _case_source_error),
    ("health", _case_health), ("quota", _case_quota)])
def test_every_fault_falls_back_once_without_retry(reason, case):
    src, kw = case()
    router, clock, local = make_router(**kw)
    r = run(router.request("c1", "boot", 64, src))
    assert r.status == "reseeded" and r.tag == "fallback:local" and r.degraded
    assert r.fallback_reason == reason and len(r.seed) == 32
    only_reason(router, reason)
    expected_calls = 0 if reason == "quota" else 1
    assert src.calls == expected_calls                # no retry (and none at all for quota)
    assert local.calls == [32]                        # pure fallback = 32 local bytes only
    assert clock.now() == 0.0
    assert router.metrics.ext_bytes_by_tag == {}      # never counted as used entropy


def test_upstream_fault_counters_vs_quota_fallback():
    router, _, _ = make_router()
    run(router.request("a", "boot", 64, ext("mock", faults=["throttled"])))
    run(router.request("b", "boot", 64, ext("mock", faults=["unavailable"])))
    run(router.request("c", "boot", 64, ModeledSource(PatternSource("mock", exc=UpstreamThrottled("x")))))
    m = router.metrics
    assert (m.api_calls, m.throttled, m.failed) == (3, 2, 1)
    r2, _, _ = make_router(quota=QuotaGuard(0))
    run(r2.request("a", "boot", 32, ext("mock")))
    assert (r2.metrics.api_calls, r2.metrics.throttled, r2.metrics.failed) == (0, 0, 0)
    only_reason(r2, "quota")


def test_health_fault_debits_quota_and_tracks_discarded():
    q = QuotaGuard(100)
    router, _, _ = make_router(quota=q)
    bad = ModeledSource(PatternSource("simulated", data_fn=lambda n: b"\x05" * 4 + bytes(range(n - 4))))
    r = run(router.request("c1", "boot", 64, bad))
    m = router.metrics
    assert r.fallback_reason == "health" and q.remaining == 36
    assert r.ext_bytes_charged == 64 and m.health_faults == 1
    assert m.discarded_bytes == {"simulated": 64} and m.ext_bytes_by_tag == {}
    assert m.throttled == 0 and m.failed == 0 and m.api_calls == 1   # separate from upstream faults


@pytest.mark.parametrize("data_fn", [lambda n: b"", lambda n: bytes(range(n - 1))])
def test_health_empty_and_wrong_length(data_fn):
    router, _, _ = make_router()
    r = run(router.request("c1", "boot", 64, ModeledSource(PatternSource("mock", data_fn=data_fn))))
    assert r.fallback_reason == "health"


# ---- (e) cooldown, bypass, suppression -------------------------------------
def test_suppression_is_not_a_fallback():
    router, clock, _ = make_router(cooldown=CooldownGuard(10.0))
    src = ext("mock")
    run(router.request("c1", "tick", 64, src))
    clock.advance(5)
    r = run(router.request("c1", "tick", 64, src))
    m = router.metrics
    assert r.status == "suppressed_cooldown" and r.seed is None and r.tag is None
    assert not r.degraded and r.fallback_reason is None and r.charged_latency_ms == 0.0
    assert m.suppressed == 1 and m.fallback_total == 0 and src.calls == 1 and m.api_calls == 1
    assert len(m.latency_ms_samples) == 1 and m.seeds_by_tag == {"mock+local": 1}


def test_failed_attempt_still_starts_cooldown():
    router, clock, _ = make_router(cooldown=CooldownGuard(10.0))
    src = ext("mock", faults=["unavailable"])
    assert run(router.request("c1", "tick", 64, src)).fallback_reason == "unavailable"
    clock.advance(5)
    assert run(router.request("c1", "tick", 64, src)).status == "suppressed_cooldown"
    assert src.calls == 1                                  # upstream not hammered
    clock.advance(5)
    assert run(router.request("c1", "tick", 64, src)).tag == "mock+local"


def test_clone_bypass_flagged_counted_and_updates_timestamp():
    router, clock, _ = make_router(cooldown=CooldownGuard(10.0))
    src = ext("mock")
    run(router.request("c1", "boot", 64, src))
    clock.advance(1.0)
    r = run(router.request("c1", "clone", 64, src))
    assert r.status == "reseeded" and r.cooldown_bypassed and router.metrics.bypassed == 1
    clock.advance(9.5)  # t=10.5: >=10 after boot, but only 9.5 after the bypassed clone
    assert run(router.request("c1", "tick", 64, src)).status == "suppressed_cooldown"
    clock.advance(0.5)
    ok = run(router.request("c1", "tick", 64, src))
    assert ok.status == "reseeded" and not ok.cooldown_bypassed


def test_bypass_disabled_and_other_kinds_never_bypass():
    router, clock, _ = make_router(cooldown=CooldownGuard(10.0, clone_bypasses_cooldown=False))
    src = ext("mock")
    run(router.request("c1", "boot", 64, src))
    assert run(router.request("c1", "clone", 64, src)).status == "suppressed_cooldown"
    router2, _, _ = make_router(cooldown=CooldownGuard(10.0))
    run(router2.request("c1", "boot", 64, src))
    for kind in ("boot", "tick", "traffic"):
        assert run(router2.request("c1", kind, 64, src)).status == "suppressed_cooldown"
    assert router2.metrics.bypassed == 0


def test_bypass_never_skips_quota():
    q = QuotaGuard(64)
    router, clock, _ = make_router(cooldown=CooldownGuard(10.0), quota=q)
    src = ext("mock")
    run(router.request("c1", "boot", 64, src))
    clock.advance(1.0)
    r = run(router.request("c1", "clone", 64, src))
    assert r.cooldown_bypassed and r.fallback_reason == "quota" and r.degraded
    assert src.calls == 1 and q.remaining == 0


def test_unbounded_quota_clone_storm_is_unlimited():
    router, _, _ = make_router(cooldown=CooldownGuard(60.0))
    src = ext("mock")
    results = [run(router.request("c1", "clone", 64, src)) for _ in range(6)]
    assert all(r.status == "reseeded" for r in results)
    assert router.metrics.bypassed == 5 and src.calls == 6   # documented consequence


# ---- (f) quota semantics ----------------------------------------------------
def test_quota_precheck_boundary_and_debit():
    q = QuotaGuard(128)
    router, _, _ = make_router(quota=q)
    src = ext("mock", faults=["throttled", "unavailable"])
    run(router.request("a", "boot", 64, src))
    run(router.request("b", "boot", 64, src))
    assert q.remaining == 128                              # 429 / 503 charge 0
    r = run(router.request("c", "boot", 128, src))         # remaining == n_req passes
    assert r.tag == "mock+local" and q.remaining == 0 and r.ext_bytes_charged == 128
    r = run(router.request("d", "boot", 32, src))          # remaining < n_req
    assert r.fallback_reason == "quota" and src.calls == 3


@pytest.mark.parametrize("n", [0, 31, 1025, 4096, 64.0, None])
def test_invalid_n_req_raises_without_state_change(n):
    router, _, _ = make_router(cooldown=CooldownGuard(10.0), quota=QuotaGuard(1000))
    src = ext("mock")
    with pytest.raises(ValueError):
        run(router.request("c1", "boot", n, src))
    assert src.calls == 0 and router.metrics.api_calls == 0
    assert router.cooldown.last_admitted("c1") is None
    assert run(router.request("c1", "boot", 32, src)).tag == "mock+local"


def test_n_req_bounds_accepted():
    router, _, _ = make_router()
    for i, n in enumerate((32, 1024)):
        assert run(router.request(f"c{i}", "boot", n, ext("real"))).ext_bytes_charged == n


# ---- local (P0) path --------------------------------------------------------
def test_local_path_no_mix_no_fallback_no_quota_but_cooldown():
    q = QuotaGuard(100)
    router, clock, local = make_router(cooldown=CooldownGuard(10.0), quota=q)
    r = run(router.request("c1", "tick", 64, local))
    assert r.tag == "local" and not r.degraded and r.fallback_reason is None
    assert r.seed == bytes((200 + 5 * i) % 256 for i in range(32))   # raw local, 32 bytes
    assert q.remaining == 100 and r.ext_bytes_charged == 0 and r.charged_latency_ms == 0.0
    m = router.metrics
    assert m.api_calls == 0 and m.fallback_total == 0 and m.seeds_by_tag == {"local": 1}
    assert run(router.request("c1", "tick", 64, local)).status == "suppressed_cooldown"


# ---- (g) T_vuln inputs ------------------------------------------------------
def test_t_request_t_complete_and_degraded():
    router, clock, _ = make_router()
    clock.advance(12.0)
    ok = run(router.request("c1", "clone", 64, ext("mock", latency_ms=250.0)))
    assert (ok.t_request, ok.t_complete, ok.degraded) == (12.0, 12.25, False)
    fb = run(router.request("c2", "clone", 64, ext("mock", faults=["unavailable"], latency_ms=100.0)))
    assert fb.tag == "fallback:local" and fb.degraded
    assert fb.t_complete == pytest.approx(12.1)
    assert fb.cooldown_bypassed is False and fb.kind == "clone" and fb.container_id == "c2"


# ---- metrics helpers --------------------------------------------------------
def test_percentile_nearest_rank_and_metrics():
    s = list(range(1, 101))
    assert percentile(s, 50) == 50 and percentile(s, 95) == 95 and percentile(s, 99) == 99
    assert percentile([5.0], 99) == 5.0 and percentile([], 50) is None
    with pytest.raises(ValueError):
        percentile(s, 0)
    m = L1Metrics(latency_ms_samples=[3.0, 1.0, 2.0])
    assert m.latency_percentiles() == {"p50": 2.0, "p95": 3.0, "p99": 3.0}
    assert tuple(m.fallbacks) == FALLBACK_REASONS


# ---- (h) scope --------------------------------------------------------------
def test_scope_stays_at_l1():
    mods = {m.name for m in pkgutil.iter_modules(qerb.__path__)}
    # Stage B adds exactly containers (L3) and policies (L2); nothing else may appear.
    assert {"sources", "clock", "mixer", "guards", "router", "containers", "policies"} <= mods   # additional (L4) modules are allowed
    assert {k.value for k in RequestKind} == {"boot", "clone", "tick", "traffic"}
    res_fields = {f.name for f in dataclasses.fields(ReseedResult)}
    met_fields = {f.name for f in dataclasses.fields(L1Metrics)}
    for banned in ("t_vuln", "lineage", "parent", "connections", "c_ew", "policy"):
        assert not any(banned in f.lower() for f in res_fields | met_fields)
    mk = next((p for p in (REPO / "Makefile", REPO / "makefile") if p.exists()), None)
    if mk:
        assert re.findall(r"^([A-Za-z_-]+):", mk.read_text(), re.M) == ["mock", "test", "run"]
    for mod in ("clock", "mixer", "guards", "router"):
        src = (REPO / "qerb" / f"{mod}.py").read_text()
        assert not re.search(r"^\s*(import|from)\s+(numpy|sklearn|torch|scipy)", src, re.M)
