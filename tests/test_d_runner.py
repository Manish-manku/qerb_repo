"""Stage D runner: kind plumbing, S6 matrix, budget behaviour, reserve guarantee, metrics."""
import ast
import json
import re
from pathlib import Path

import pytest

from qerb.guards import QuotaGuard
from qerb.metrics import (SUMMARY_COLUMNS, TRACE_COLUMNS, dump_json, write_summary_csv,
                          write_trace_csv, summary_row)
from qerb.priority import PriorityQuotaGuard
from qerb.runner import RunConfig, run_scenario
from qerb.scenarios import build_scenario
from tests.helpers import PatternSource
from tests.l4util import rows_for, run_cached

REPO = Path(__file__).resolve().parent.parent
ALL_POLICIES = ("P0", "P1", "P2", "P3", "P4")
SEEDS = (0, 1, 2)
FALLBACK_KEYS = {"boot", "clone", "tick", "traffic"}


# ---- (c) the runner sets and resets the kind for every request ------------------------
class SpyPriority(PriorityQuotaGuard):
    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.log, self.seen = [], []

    def set_kind(self, kind):
        self.log.append(kind)
        super().set_kind(kind)

    def can_afford(self, n):
        self.seen.append(self._kind)          # kind in force when the router asks the quota
        return super().can_afford(n)


class PlainSpy(QuotaGuard):
    """A plain guard: no set_kind at all, so the runner must not call one."""


def test_runner_sets_kind_before_and_resets_after_every_request():
    spy = SpyPriority(16384, 20)
    res = run_scenario(build_scenario("S6", 0), RunConfig(policy="P4"), quota_guard=spy)
    suppressed = [r for r in res.trace if r.status == "suppressed_cooldown"]
    assert suppressed                                                # suppressed requests included
    assert len(spy.log) == 2 * len(res.trace)
    assert [getattr(k, "value", k) for k in spy.log[0::2]] == [r.kind for r in res.trace]
    assert all(k is None for k in spy.log[1::2])
    assert None not in spy.seen                                      # kind was set whenever quota was asked
    # one pre-check per admitted request, plus one more inside debit() for each charged request
    debits = sum(1 for r in res.trace if r.ext_bytes_charged > 0)
    assert len(spy.seen) == res.metrics["requests"]["admitted"] + debits
    assert spy._kind is None


def test_plain_quota_guard_run_never_uses_set_kind():
    plain = PlainSpy(16384)
    assert not hasattr(plain, "set_kind")
    res = run_scenario(build_scenario("S6", 0), RunConfig(policy="P3"), quota_guard=plain)
    assert res.metrics["budget"]["b_quota"] == 16384 and plain.debited_total <= 16384


# ---- (a)(e) S6 matrix ------------------------------------------------------------------
@pytest.mark.parametrize("policy", ALL_POLICIES)
def test_s6_matrix_passes_all_invariants_and_clock_exact(policy):
    res = run_cached("S6", policy)                                   # invariants raise inside the runner
    m = res.metrics
    assert all(t == now for _k, t, now, _c in res.event_log)
    assert m["bytes"]["real_quantum_bytes"] == 0 and res.meta["quantum_entropy_used"] is False
    assert m["budget"]["b_quota"] == 16384
    assert sum(r.ext_bytes_charged for r in res.trace) == m["bytes"]["quota_debited_total"] <= 16384
    assert m["budget"]["quota_remaining_end"] == 16384 - m["bytes"]["quota_debited_total"]
    assert m["requests"]["admitted"] + m["requests"]["suppressed"] == len(res.trace)


def test_s6_deterministic_json_and_p0_never_touches_budget():
    spec = build_scenario("S6", 3)
    a = dump_json(run_scenario(spec, RunConfig(policy="P4")).to_dict())
    b = dump_json(run_scenario(spec, RunConfig(policy="P4")).to_dict())
    assert a == b
    p0 = run_cached("S6", "P0").metrics
    assert p0["upstream"]["api_calls"] == 0 and p0["bytes"]["quota_debited_total"] == 0
    assert p0["budget"]["quota_remaining_end"] == 16384 and p0["budget"]["quota_exhausted_t"] is None


def test_no_seed_bytes_in_budget_run_outputs(tmp_path):
    marker = bytes.fromhex("deadbeef")
    local = PatternSource("local", data_fn=lambda n: (marker * (n // 4 + 1))[:n])
    for pol in ("P0", "P4"):
        res = run_scenario(build_scenario("S6", 0), RunConfig(policy=pol), local_source=local)
        write_trace_csv(tmp_path / f"{pol}.csv", res.trace)
        blob = dump_json(res.to_dict()) + (tmp_path / f"{pol}.csv").read_text()
        assert "deadbeef" not in blob.lower()
        assert not any(isinstance(v, (bytes, bytearray)) for r in res.trace for v in vars(r).values())


# ---- (e) budget binding and the P4 vs P3 clone contrast ---------------------------------
def test_s6_budget_binds_and_clone_contrast_on_default_seed():
    p1, p2, p3, p4 = (run_cached("S6", p).metrics for p in ("P1", "P2", "P3", "P4"))
    assert p3["upstream"]["fallbacks"]["quota"] > 0 and p3["budget"]["quota_exhausted_t"] < 240
    assert p1["upstream"]["fallbacks"]["quota"] > 0 and p1["budget"]["quota_exhausted_t"] < 240
    assert p2["upstream"]["fallbacks"]["quota"] == 0 and p2["budget"]["quota_exhausted_t"] is None
    assert p4["clone_protection"]["clone_hybrid_closure_ratio"] > p3["clone_protection"]["clone_hybrid_closure_ratio"]
    assert p3["t_vuln"]["count_degraded"] > p4["t_vuln"]["count_degraded"]


@pytest.mark.parametrize("seed", SEEDS)
def test_p4_never_worse_than_p3_for_clones_and_withholds_general_bytes(seed):
    p3, p4 = run_cached("S6", "P3", seed=seed).metrics, run_cached("S6", "P4", seed=seed).metrics
    assert (p4["clone_protection"]["clone_hybrid_closure_ratio"]
            >= p3["clone_protection"]["clone_hybrid_closure_ratio"])
    assert p3["budget"]["charged_bytes_nonclone"] >= p4["budget"]["charged_bytes_nonclone"]


# ---- reserve_pct extremes and b_quota 0 --------------------------------------------------
def test_p4_with_reserve_zero_matches_p3():
    spec = build_scenario("S6", 0)
    p3 = run_scenario(spec, RunConfig(policy="P3", reserve_pct=0))
    p4 = run_scenario(spec, RunConfig(policy="P4", reserve_pct=0))
    assert p4.metrics["budget"]["reserve_bytes"] == 0 and p3.metrics["budget"]["reserve_bytes"] is None
    a, b = json.loads(dump_json(p3.metrics)), json.loads(dump_json(p4.metrics))
    a["budget"].pop("reserve_bytes"), b["budget"].pop("reserve_bytes")
    assert a == b
    assert p3.meta["policy"] == "P3" and p4.meta["policy"] == "P4"


def test_p4_with_reserve_100_blocks_all_general_requests():
    res = run_cached("S6", "P4", reserve_pct=100)
    general = [r for r in res.trace if r.kind != "clone" and r.status == "reseeded"]
    assert general and all(r.fallback_reason == "quota" and r.ext_bytes_charged == 0 for r in general)
    clone_upstream = [r for r in res.trace if r.kind == "clone" and r.status == "reseeded"
                      and r.tag != "local" and r.fallback_reason != "quota"]
    assert res.metrics["upstream"]["api_calls"] == len(clone_upstream)   # non-clone api_calls == 0
    assert res.metrics["budget"]["charged_bytes_nonclone"] == 0


def test_p4_with_zero_budget_refuses_everything():
    res = run_cached("S6", "P4", b_quota=0)
    b = res.metrics["budget"]
    reseeded = [r for r in res.trace if r.status == "reseeded"]
    assert reseeded and all(r.tag == "fallback:local" and r.fallback_reason == "quota" for r in reseeded)
    assert res.metrics["bytes"]["quota_debited_total"] == 0 and res.metrics["upstream"]["api_calls"] == 0
    assert b["budget_utilization"] is None and b["reserve_bytes"] == 0 and b["b_quota"] == 0
    assert b["quota_exhausted_t"] == reseeded[0].t_request
    assert res.metrics["clone_protection"]["clone_hybrid_closure_ratio"] == 0.0


def test_p4_without_finite_budget_is_an_error_but_explicit_budget_works():
    with pytest.raises(ValueError, match="finite budget"):
        run_scenario(build_scenario("S1", 0), RunConfig(policy="P4"))
    res = run_cached("S1", "P4", b_quota=8192)
    assert res.metrics["budget"]["b_quota"] == 8192 and res.metrics["budget"]["reserve_bytes"] == 1638
    assert run_cached("S1", "P4", b_quota=0).metrics["budget"]["budget_utilization"] is None


# ---- (f) the reserve is never consumed by general requests --------------------------------
@pytest.mark.parametrize("seed", SEEDS)
def test_reserve_never_consumed_by_general_requests(seed):
    res = run_cached("S6", "P4", seed=seed)
    reserve, b = res.metrics["budget"]["reserve_bytes"], res.metrics["budget"]["b_quota"]
    assert reserve == 3276
    general = [r for r in res.trace if r.kind != "clone" and r.status == "reseeded"
               and r.ext_bytes_charged > 0]
    assert general and all(r.quota_remaining_after >= reserve for r in general)
    assert sum(r.ext_bytes_charged for r in res.trace if r.kind != "clone") <= b - reserve
    rem = [r.quota_remaining_after for r in res.trace]
    assert all(y <= x for x, y in zip(rem, rem[1:]))


# ---- (g) new metrics, keys and unbounded runs ----------------------------------------------
@pytest.mark.parametrize("sid", ("S1", "S2", "S3", "S4", "S5"))
def test_unbounded_runs_report_null_budget_fields(sid):
    b = run_cached(sid, "P2").metrics["budget"]
    assert b["b_quota"] is None and b["quota_remaining_end"] is None
    assert b["budget_utilization"] is None and b["quota_exhausted_t"] is None
    assert b["reserve_bytes"] is None and sum(b["quota_fallback_by_kind"].values()) == 0
    assert run_cached(sid, "P2").metrics["upstream"]["fallbacks"]["quota"] == 0
    assert all(r.quota_remaining_after is None for r in run_cached(sid, "P2").trace)


def test_new_metric_keys_always_present_and_consistent():
    for sid, pol in (("S6", "P3"), ("S6", "P4"), ("S1", "P0"), ("S5", "P2")):
        m = run_cached(sid, pol).metrics
        b = m["budget"]
        assert set(b["quota_fallback_by_kind"]) == FALLBACK_KEYS == set(b["charged_bytes_by_kind"])
        assert b["charged_bytes_clone"] + b["charged_bytes_nonclone"] == sum(b["charged_bytes_by_kind"].values())
        assert sum(b["charged_bytes_by_kind"].values()) == m["bytes"]["quota_debited_total"]
        assert sum(b["quota_fallback_by_kind"].values()) == m["upstream"]["fallbacks"]["quota"]
    m = run_cached("S6", "P3").metrics
    assert m["budget"]["budget_utilization"] == pytest.approx(
        m["bytes"]["quota_debited_total"] / 16384)


def test_clone_hybrid_closure_ratio_null_without_clones_and_zero_under_p0():
    assert run_cached("S1", "P2").metrics["clone_protection"]["clone_hybrid_closure_ratio"] is None
    assert run_cached("S3", "P0").metrics["clone_protection"]["clone_hybrid_closure_ratio"] == 0.0
    cp = run_cached("S3", "P2").metrics["clone_protection"]
    assert 0.0 <= cp["clone_hybrid_closure_ratio"] <= 1.0 and cp["clone_children"] == 100


def test_quota_fallback_tvuln_is_zero_but_degraded():
    res = run_cached("S6", "P3")
    rows = {(r.container_id): r for r in res.trace if r.kind == "clone" and r.status == "reseeded"}
    quota_closed = [rec for rec in res.tvulns if rows[rec.container_id].fallback_reason == "quota"]
    assert quota_closed and all(rec.t_vuln_s == 0.0 and rec.degraded for rec in quota_closed)


def test_columns_are_append_only():
    assert TRACE_COLUMNS[:11] == ["t_request", "t_complete", "container_id", "kind", "status", "tag",
                                  "degraded", "fallback_reason", "cooldown_bypassed",
                                  "ext_bytes_charged", "charged_latency_ms"]
    assert TRACE_COLUMNS[11:] == ["quota_remaining_after"]
    assert SUMMARY_COLUMNS[-13:] == [
        "b_quota", "reserve_pct", "reserve_bytes", "quota_remaining_end", "budget_utilization",
        "quota_exhausted_t", "quota_fallback_boot", "quota_fallback_clone", "quota_fallback_tick",
        "quota_fallback_traffic", "charged_bytes_clone", "charged_bytes_nonclone",
        "clone_hybrid_closure_ratio"]
    assert SUMMARY_COLUMNS[:5] == ["scenario_id", "scenario_name", "policy", "seed", "source"]
    res = run_cached("S6", "P4")
    assert set(summary_row(res.meta, res.metrics)) == set(SUMMARY_COLUMNS)
    assert res.meta["schema_version"] == "2"
    assert any("refusing non-clone requests" in c for c in res.meta["caveats"])


def test_config_validation():
    for bad in (-1, True, 1.5):
        with pytest.raises(ValueError):
            RunConfig(policy="P3", b_quota=bad)
    for bad in (-1, 101, True, 20.0):
        with pytest.raises(ValueError):
            RunConfig(policy="P3", reserve_pct=bad)
    assert RunConfig(policy="P3", b_quota=0).b_quota == 0


# ---- (j) scope ---------------------------------------------------------------------------------
def test_scope_priority_module_no_wall_clock_no_ml():
    tree = ast.parse((REPO / "qerb" / "priority.py").read_text(encoding="utf-8"))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported |= {a.name.split(".")[0] for a in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    assert not imported & {"time", "datetime", "random", "numpy", "sklearn", "torch", "scipy"}
    assert (REPO / "qerb" / "policies.py").read_text().count("class P4") == 0
    text = (REPO / "makefile").read_text() if (REPO / "makefile").exists() else (REPO / "Makefile").read_text()
    assert re.findall(r"^([A-Za-z_-]+):", text, re.M) == ["mock", "test", "run"]
