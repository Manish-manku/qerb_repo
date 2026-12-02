"""L4 runner: invariants, clock, determinism, parity, anti-storm, S5 phases, scope."""
import ast
import re
from pathlib import Path

import pytest

import qerb
from qerb.metrics import dump_json
from qerb.runner import RunConfig, run_scenario
from qerb.scenarios import (Boot, Clone, Conn, ScenarioSpec, SCENARIO_IDS, build_scenario,
                            make_upstream)
from tests.helpers import PatternSource
from tests.l4util import healthy_inner, rows_for, run_cached

REPO = Path(__file__).resolve().parent.parent
POLICIES = ("P0", "P1", "P2", "P3")


# ---- (a)(d) full matrix, clock, determinism --------------------------------------
@pytest.mark.parametrize("policy", POLICIES)
@pytest.mark.parametrize("sid", SCENARIO_IDS)
def test_matrix_runs_pass_all_invariants(sid, policy):
    res = run_cached(sid, policy)          # invariants are also raised inside the runner
    m = res.metrics
    assert m["requests"]["admitted"] + m["requests"]["suppressed"] == len(res.trace)
    assert sum(s.suppressed_count for s in res.registry.states()) == m["requests"]["suppressed"]
    assert res.metrics["bytes"]["real_quantum_bytes"] == 0
    assert res.meta["quantum_entropy_used"] is False
    assert all(set(m["upstream"]["fallbacks"]) == {"timeout", "throttled", "unavailable",
                                                    "source_error", "health", "quota"}
               for _ in [0])


def test_clock_equals_event_time_at_every_event():
    res = run_cached("S4", "P3")
    assert res.event_log
    assert all(t == now for _k, t, now, _c in res.event_log)
    ticks = [t for k, t, _n, _c in res.event_log if k == "tick"]
    assert ticks == [float(i) for i in range(1, 151)]      # includes duration_s
    # total order at equal times: boot < clone < conn < tick
    rank = {"boot": 0, "clone": 1, "conn": 2, "tick": 3}
    keys = [(t, rank[k]) for k, t, _n, _c in res.event_log]
    assert keys == sorted(keys)


def test_only_runner_advances_clock():
    for mod in ("scenarios", "metrics", "cli", "containers", "policies", "router", "mixer", "guards"):
        src = (REPO / "qerb" / f"{mod}.py").read_text()
        assert not re.search(r"\.(advance|sleep_ms)\(", src), mod
    assert re.search(r"clock\.advance\(", (REPO / "qerb" / "runner.py").read_text())


def test_same_input_gives_identical_json():
    spec = build_scenario("S3", 7)
    cfg = RunConfig(policy="P3")
    a = dump_json(run_scenario(spec, cfg).to_dict())
    b = dump_json(run_scenario(spec, cfg).to_dict())
    assert a == b


def test_event_list_identical_across_policies():
    logs = [[e for e in run_cached("S3", p).event_log if e[0] != "tick"] for p in POLICIES]
    assert logs[0] == logs[1] == logs[2] == logs[3]


# ---- (b)(l) P0, S1 parity ----------------------------------------------------------
@pytest.mark.parametrize("sid", SCENARIO_IDS)
def test_p0_never_touches_upstream_or_quota(sid):
    m = run_cached(sid, "P0").metrics
    assert m["upstream"]["api_calls"] == 0 and m["bytes"]["quota_debited_total"] == 0
    assert m["bytes"]["real_quantum_bytes"] == 0
    assert m["latency_ms"]["all"] == {"p50": 0.0, "p95": 0.0, "p99": 0.0}
    assert m["latency_ms"]["upstream_attempted"] == {"p50": None, "p95": None, "p99": None}


def test_s1_parity_and_api_cost():
    runs = {p: run_cached("S1", p, healthy=True) for p in POLICIES}   # healthy stub: no RCT flake
    for p, r in runs.items():
        assert r.metrics["requests"]["fallback_ratio"] == 0.0, p
        assert r.metrics["exposure"]["containers_never_seeded"] == 0, p
    api = {p: r.metrics["upstream"]["api_calls"] for p, r in runs.items()}
    assert api["P0"] == 0 and api["P2"] == 20 and api["P1"] > api["P2"]
    # P0 exposure grows because it never reseeds on traffic
    assert (runs["P0"].metrics["exposure"]["ew_exposure_integral"]
            > runs["P3"].metrics["exposure"]["ew_exposure_integral"])


def test_p1_gap_bounded_by_interval_plus_tick():
    res = run_cached("S1", "P1", healthy=True)
    per = {}
    for r in rows_for(res, status="reseeded"):
        per.setdefault(r.container_id, []).append(r.t_request)
    assert len(per) == 20
    for cid, ts in per.items():
        gaps = [b - a for a, b in zip(ts, ts[1:])]
        assert gaps and all(g <= 30.0 + 1.0 for g in gaps), cid


# ---- (g)(h) S2/S3 ------------------------------------------------------------------
def test_p2_closes_clone_windows_within_charged_latency():
    res = run_cached("S3", "P2")
    assert len(res.tvulns) == 100
    by_close = {(r.container_id, r.t_complete): r for r in res.trace if r.status == "reseeded"}
    for rec in res.tvulns:
        row = by_close[(rec.container_id, rec.t_reseed)]
        assert rec.t_vuln_s == pytest.approx(row.charged_latency_ms / 1000.0)
        assert rec.t_vuln_s <= min(0.120, 2.0) + 1e-9 and not rec.degraded


@pytest.mark.parametrize("policy", ("P2", "P3"))
def test_s3_bypass_flag_changes_meta_only(policy):
    on = run_cached("S3", policy, clone_bypasses_cooldown=True)
    off = run_cached("S3", policy, clone_bypasses_cooldown=False)
    assert on.metrics == off.metrics
    assert on.meta["params"]["config"]["clone_bypasses_cooldown"] is True
    assert off.meta["params"]["config"]["clone_bypasses_cooldown"] is False


@pytest.mark.parametrize("sid", ("S2", "S3"))
def test_storms_not_limited_by_cooldown_under_p2(sid):
    m = run_cached(sid, "P2").metrics
    assert m["requests"]["suppressed"] == 0
    assert m["requests"]["admitted"] == m["requests"]["containers_total"]


def test_s3_clone_exposure_p1_ge_p2_and_tvuln_sum_strictly_greater():
    p1, p2 = run_cached("S3", "P1"), run_cached("S3", "P2")
    assert (p1.metrics["clone_exposure"]["unreseeded_connections_total"]
            >= p2.metrics["clone_exposure"]["unreseeded_connections_total"])
    assert p1.metrics["t_vuln"]["sum"] > p2.metrics["t_vuln"]["sum"]


def test_suppressed_results_never_close_windows_or_charge_quota():
    res = run_cached("S3", "P3", theta_conn=1)      # theta 1: a suppressed traffic request per child
    sup = rows_for(res, status="suppressed_cooldown")
    assert sup and all(r.ext_bytes_charged == 0 and r.tag is None for r in sup)
    assert sum(r.ext_bytes_charged for r in res.trace) == res.metrics["bytes"]["quota_debited_total"]
    closers = {(r.container_id, r.t_complete) for r in res.trace if r.status == "reseeded"}
    for rec in res.tvulns:
        assert (rec.container_id, rec.t_reseed) in closers
        first = next(r for r in res.trace
                     if r.container_id == rec.container_id and r.status == "reseeded")
        assert first.t_complete == rec.t_reseed        # the first RESEEDED result closed it
    assert len(res.tvulns) == 100
    assert sum(s.suppressed_count for s in res.registry.states()) == res.metrics["requests"]["suppressed"]


# ---- (g) S4 anti-storm --------------------------------------------------------------
def test_s4_anti_storm_and_cooldown_findings():
    res = run_cached("S4", "P3")
    spikes = res.meta["scenario_info"]["spikes"]
    a, b, c = (set(s["containers"]) for s in spikes)
    shared, new_b = a & b, b - a
    assert res.metrics["requests"]["suppressed"] > 0
    for cid in {r.container_id for r in res.trace}:
        adm = [r for r in rows_for(res, container_id=cid, kind="traffic", status="reseeded")]
        assert len(adm) <= int(150 / 10) + 1
    def traffic(cid, t0, t1):
        return [r for r in rows_for(res, container_id=cid, kind="traffic") if t0 <= r.t_request < t1]
    for cid in a:                                        # first step at 60.0 admitted, rest suppressed
        w = traffic(cid, 60.0, 61.0)
        assert w[0].t_request == 60.0 and w[0].status == "reseeded"
        assert [r.status for r in w[1:4]] == ["suppressed_cooldown"] * 3
    for cid in shared:                                   # 5 s after 60.0 < T_cool
        w = traffic(cid, 65.0, 66.0)
        assert w and all(r.status == "suppressed_cooldown" for r in w)
    for cid in new_b:
        w = traffic(cid, 65.0, 66.0)
        assert w[0].t_request == 65.0 and w[0].status == "reseeded"
    for cid in c:                                        # >= T_cool after earlier admitted traffic
        w = traffic(cid, 90.0, 91.0)
        assert w[0].t_request == 90.0 and w[0].status == "reseeded"
    # cooldown rule on t_request: consecutive admitted attempts of a container are >= T_cool apart
    for cid in {r.container_id for r in res.trace}:
        ts = [r.t_request for r in rows_for(res, container_id=cid, status="reseeded")]
        assert all(y - x >= 10.0 for x, y in zip(ts, ts[1:])), cid


# ---- (c)(f) S5 -----------------------------------------------------------------------
def test_s5_phases_by_t_request_no_retries_and_provenance():
    res = run_cached("S5", "P1", interval_s=1.0)         # a request nearly every tick
    def n(reason, t0, t1):
        return sum(1 for r in res.trace if r.fallback_reason == reason and t0 <= r.t_request < t1)
    assert n("timeout", 60, 90) > 0 and n("throttled", 90, 120) > 0 and n("unavailable", 120, 150) > 0
    assert n("timeout", 150, 180) == 0                   # 1500 ms is under T_timeout
    early = [r for r in res.trace if 59.0 <= r.t_request < 60.0]
    assert early and all(r.fallback_reason is None for r in early)
    assert n("timeout", 0, 60) == n("throttled", 0, 90) == n("unavailable", 0, 120) == 0
    assert n("timeout", 180, 241) == 0
    assert res.metrics["upstream"]["api_calls"] == res.modeled_calls   # no retries
    fb = [r for r in res.trace if r.status == "reseeded" and r.degraded]
    assert fb and all(r.tag == "fallback:local" for r in fb)
    assert res.metrics["bytes"]["real_quantum_bytes"] == 0
    assert any(k == "tick" and t == 240.0 for k, t, _n, _c in res.event_log)
    p2 = run_cached("S5", "P2")                          # clone at exactly t=240.0 is processed
    assert any(r.t_request == 240.0 and r.kind == "clone" for r in p2.trace)
    assert p2.event_log[-2][1] == 240.0 or any(k == "clone" and t == 240.0
                                               for k, t, _n, _c in p2.event_log)


def test_s5_p2_fallback_by_kind_and_efficiency():
    m = run_cached("S5", "P2").metrics
    assert m["upstream"]["fallback_by_kind"]["clone"] > 0
    assert set(m["upstream"]["fallback_by_kind"]) == {"boot", "clone", "tick", "traffic"}
    assert 0 < m["upstream"]["upstream_efficiency_ratio"] < 1


def test_provenance_fake_real_source_counts_only_mixed_real():
    spec = build_scenario("S5", 0)
    res = run_scenario(spec, RunConfig(policy="P2"), inner_source=PatternSource("real"))
    mixed = len(rows_for(res, tag="real+local"))
    b = res.metrics["bytes"]
    assert mixed > 0 and b["real_quantum_bytes"] == 64 * mixed == b["ext_bytes_by_tag"]["real+local"]
    assert res.meta["quantum_entropy_used"] is True
    assert b["quota_debited_total"] == b["real_quantum_bytes"]       # fallbacks charge 0, none counted


# ---- (h) unclosed clones and exposure values ------------------------------------------
def _tiny(events, duration=10.0):
    return ScenarioSpec("T", "tiny", 0, duration, tuple(events), make_upstream(0, duration))


def test_unclosed_clone_reported_and_exposure_to_end_of_run():
    spec = _tiny([Boot(0.0, "p"), Clone(9.75, "p", "k"), Conn(9.75, "k", 3), Conn(10.0, "k", 5)])
    res = run_scenario(spec, RunConfig(policy="P1"), inner_source=healthy_inner())
    t = res.metrics["t_vuln"]
    assert t["count"] == 0 and t["clones_unclosed"] == 1 and t["clone_children"] == 1
    assert res.metrics["clone_exposure"]["unreseeded_connections_total"] == 5


def test_clone_exposure_window_is_t_clone_to_t_reseed():
    spec = _tiny([Boot(0.0, "p"), Clone(2.0, "p", "k"), Conn(2.0, "k", 3), Conn(2.25, "k", 7)])
    res = run_scenario(spec, RunConfig(policy="P2"), inner_source=healthy_inner())
    assert res.metrics["clone_exposure"]["unreseeded_connections_total"] == 3   # latency < 0.25 s
    assert res.metrics["t_vuln"]["clones_unclosed"] == 0


def test_exposure_integral_peak_and_never_seeded_exact():
    spec = _tiny([Boot(0.0, "c"), Conn(2.0, "c", 4)], duration=5.0)
    res = run_scenario(spec, RunConfig(policy="P0"))
    e = res.metrics["exposure"]
    assert e["ew_exposure_integral"] == 12.0 and e["peak_unreseeded_ew"] == 4
    assert e["fleet_unreseeded_ew_end"] == 4 and e["containers_never_seeded"] == 0
    res = run_scenario(_tiny([Boot(0.0, "c")], duration=5.0), RunConfig(policy="P1"),
                       inner_source=healthy_inner())
    assert res.metrics["exposure"]["containers_never_seeded"] == 0     # first tick seeds it


# ---- (k) scope ----------------------------------------------------------------------
L4_FILES = ("scenarios", "runner", "metrics", "cli", "priority")


def _defs(path):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            yield node.name


def test_scope_l4_ast_no_p4_no_s6_no_clock_no_ml():
    p4_in, s6_in, builders = [], [], []
    for path in sorted((REPO / "qerb").glob("*.py")):      # EVERY qerb/*.py incl. cli.py
        for name in _defs(path):
            low = name.lower()
            if name == "P4":
                p4_in.append(path.name)
            if low.startswith("s6") or re.search(r"build_?s6|_s6(_|$)", low):
                s6_in.append((path.name, name))
            if name == "build_tight_budget":
                builders.append(path.name)
    assert p4_in == ["priority.py"]                         # exactly once, never in policies.py
    assert builders == ["scenarios.py"]                     # the S6 builder lives only in scenarios.py
    assert all(f == "scenarios.py" for f, _n in s6_in), s6_in
    for mod in L4_FILES:
        tree = ast.parse((REPO / "qerb" / f"{mod}.py").read_text(encoding="utf-8"))
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported |= {a.name.split(".")[0] for a in node.names}
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        assert not imported & {"time", "datetime", "random", "numpy", "sklearn", "torch", "scipy"}, mod
    import pkgutil
    mods = {m.name for m in pkgutil.iter_modules(qerb.__path__)}
    assert mods == {"sources", "clock", "mixer", "guards", "router", "containers", "policies",
                    "scenarios", "runner", "metrics", "cli", "priority"}
