"""Stage D: scenario S6 tight_budget definition, grid and policy independence."""
import pytest

from qerb.scenarios import (ALL_SCENARIO_IDS, Boot, Clone, Conn, build_scenario, on_grid,
                            resolve_scenario_id)
from tests.l4util import run_cached

ALL_POLICIES = ("P0", "P1", "P2", "P3", "P4")


def conns(spec):
    return [e for e in spec.events if isinstance(e, Conn)]


def test_s6_definition():
    s = build_scenario("S6", 0)
    assert (s.scenario_id, s.name, s.duration_s, s.tick_s) == ("S6", "tight_budget", 300.0, 1.0)
    assert s.default_b_quota == 16384 and s.params["b_quota"] == 16384
    boots = [e for e in s.events if isinstance(e, Boot)]
    clones = [e for e in s.events if isinstance(e, Clone)]
    assert len(boots) == 40 and all(0.0 <= e.t < 10.0 for e in boots)
    assert len(clones) == 50
    slots = {240.0 + 0.25 * i for i in range(8)}
    assert {c.t for c in clones} <= slots and all(240.0 <= c.t < 242.0 for c in clones)
    assert [c.child for c in clones] == [f"clone-{i:04d}" for i in range(1, 51)]
    assert {c.parent for c in clones} <= {b.cid for b in boots}
    boot_t = {b.cid: b.t for b in boots}
    clone_t = {c.child: c.t for c in clones}
    by = {}
    for c in conns(s):
        by.setdefault(c.cid, []).append(c)
    for cid, seq in by.items():
        diffs = [seq[0].total] + [y.total - x.total for x, y in zip(seq, seq[1:])]
        if cid in boot_t:                                           # parents: +20..40 every 5 s
            assert all(20 <= d <= 40 for d in diffs) and all(c.t % 5.0 == 0 for c in seq)
            assert seq[0].t == (boot_t[cid] // 5.0) * 5.0 + 5.0    # first multiple strictly after boot
        else:                                                       # children
            assert seq[0].t == clone_t[cid] and 1 <= diffs[0] <= 5
            assert all(1 <= d <= 3 for d in diffs[1:]) and all(c.t % 10.0 == 0 for c in seq[1:])
            assert all(c.t > clone_t[cid] for c in seq[1:])
    assert set(clone_t) <= set(by)                                  # every child opens connections
    assert len({int(t * 4) for t in clone_t.values()}) > 2


def test_s6_upstream_has_no_faults_and_jitter_only():
    u = build_scenario("S6", 0).upstream
    assert all(u.fault(t * 0.25) == "ok" for t in range(0, 1201))
    assert all(40 <= u.latency_ms(t * 0.25) <= 120 for t in range(0, 1201))
    assert len(u.phases) == 1


def test_s6_grid_totals_and_determinism():
    a, b, c = build_scenario("S6", 1), build_scenario("S6", 1), build_scenario("S6", 2)
    assert all(on_grid(e.t) for e in a.events) and on_grid(a.duration_s) and on_grid(a.tick_s)
    assert all(on_grid(p.start_s) and on_grid(p.end_s) for p in a.upstream.phases)
    last = {}
    for e in conns(a):
        assert e.total >= last.get(e.cid, 0)
        last[e.cid] = e.total
    assert a.events == b.events and a.upstream == b.upstream
    assert a.events != c.events and a.upstream.table != c.upstream.table


def test_s6_name_resolution_and_id_lists():
    assert resolve_scenario_id("tight_budget") == "S6" and resolve_scenario_id("s6") == "S6"
    assert ALL_SCENARIO_IDS == ("S1", "S2", "S3", "S4", "S5", "S6")


def test_s6_event_list_identical_across_all_policies():
    logs = [[e for e in run_cached("S6", p).event_log if e[0] != "tick"] for p in ALL_POLICIES]
    assert all(log == logs[0] for log in logs)
    assert all(t == now for p in ALL_POLICIES for _k, t, now, _c in run_cached("S6", p).event_log)


def test_other_scenarios_keep_unbounded_default():
    for sid in ("S1", "S2", "S3", "S4", "S5"):
        assert build_scenario(sid, 0).default_b_quota is None
