"""L4 scenarios: events, grid rule, determinism, upstream model."""
import pytest

from qerb.scenarios import (Boot, Clone, Conn, Phase, ScenarioSpec, SplitMix64, UpstreamModel,
                            build_scenario, make_upstream, on_grid, resolve_scenario_id,
                            SCENARIO_IDS)


def conns(spec):
    return [e for e in spec.events if isinstance(e, Conn)]


def boots(spec):
    return [e for e in spec.events if isinstance(e, Boot)]


def clones(spec):
    return [e for e in spec.events if isinstance(e, Clone)]


# ---- grid rule ---------------------------------------------------------------
def test_on_grid_helper():
    for ok in (0, 0.25, 1.0, 59.75, 300):
        assert on_grid(ok)
    for bad in (0.1, 0.3, 1.0000001, float("inf"), float("nan"), True, "1", None):
        assert not on_grid(bad)


def _up(d=10.0):
    return make_upstream(0, d)


def test_spec_rejects_off_grid_everything():
    ok = (Boot(0.0, "a"),)
    ScenarioSpec("X", "x", 0, 10.0, ok, _up())
    with pytest.raises(ValueError):
        ScenarioSpec("X", "x", 0, 10.0, (Boot(0.1, "a"),), _up())
    with pytest.raises(ValueError):
        ScenarioSpec("X", "x", 0, 10.0, ok, _up(), tick_s=0.3)
    with pytest.raises(ValueError):
        ScenarioSpec("X", "x", 0, 10.1, ok, make_upstream(0, 10.0))
    with pytest.raises(ValueError):
        UpstreamModel(10.0, (50,) * 41, (Phase(0.0, 5.3), Phase(5.3, 10.0)))


def test_spec_rejects_bad_event_streams():
    up = _up()
    with pytest.raises(ValueError):   # conn before boot
        ScenarioSpec("X", "x", 0, 10.0, (Conn(1.0, "a", 1),), up)
    with pytest.raises(ValueError):   # decreasing totals
        ScenarioSpec("X", "x", 0, 10.0,
                     (Boot(0.0, "a"), Conn(1.0, "a", 5), Conn(2.0, "a", 4)), up)
    with pytest.raises(ValueError):   # unsorted
        ScenarioSpec("X", "x", 0, 10.0, (Boot(2.0, "a"), Boot(1.0, "b")), up)
    with pytest.raises(ValueError):   # conn sorts before clone at the same time is invalid
        ScenarioSpec("X", "x", 0, 10.0,
                     (Boot(0.0, "a"), Conn(1.0, "a", 1), Clone(1.0, "a", "b")), up)
    with pytest.raises(ValueError):   # duplicate boot
        ScenarioSpec("X", "x", 0, 10.0, (Boot(0.0, "a"), Boot(0.0, "a")), up)
    with pytest.raises(ValueError):   # beyond duration
        ScenarioSpec("X", "x", 0, 10.0, (Boot(11.0, "a"),), up)


def test_splitmix64_reference_value():
    assert SplitMix64(0).next_u64() == 0xE220A8397B1DCDAF
    r = SplitMix64(5)
    assert all(1 <= r.randint(1, 3) <= 3 for _ in range(50))
    assert len(set(SplitMix64(1).sample(range(20), 5))) == 5


# ---- S1 ----------------------------------------------------------------------
def test_s1_definition():
    s = build_scenario("S1", 0)
    assert (s.scenario_id, s.name, s.duration_s, s.tick_s) == ("S1", "steady_baseline", 300.0, 1.0)
    b = boots(s)
    assert len(b) == 20 and all(0.0 <= e.t < 10.0 for e in b)
    assert all(c.t % 5.0 == 0 and c.t > 0 for c in conns(s))
    expect = sum(60 - int(e.t // 5) for e in b)       # multiples of 5 strictly after boot
    assert len(conns(s)) == expect
    for cid in {e.cid for e in b}:                    # steps of +1..5
        tot = [c.total for c in conns(s) if c.cid == cid]
        diffs = [tot[0]] + [y - x for x, y in zip(tot, tot[1:])]
        assert all(1 <= d <= 5 for d in diffs)


def test_s2_definition():
    s = build_scenario("S2", 0)
    b = boots(s)
    assert (s.duration_s, len(b)) == (60.0, 200)
    assert all(0.0 <= e.t < 5.0 for e in b) and len({e.t for e in b}) <= 20
    assert all(c.t % 10.0 == 0 for c in conns(s))


def test_s3_definition():
    s = build_scenario("S3", 0)
    cl = clones(s)
    assert s.duration_s == 120.0 and len(boots(s)) == 10 and len(cl) == 100
    assert all(e.t == 0.0 for e in boots(s))
    slots = {30.0 + 0.25 * i for i in range(8)}
    assert {c.t for c in cl} <= slots
    assert [c.child for c in cl] == [f"clone-{i:04d}" for i in range(1, 101)]
    assert {c.parent for c in cl} <= {e.cid for e in boots(s)}
    first = {}
    for c in conns(s):
        first.setdefault(c.cid, c)
    for c in cl:                                       # conn at exactly the clone time
        assert first[c.child].t == c.t and 1 <= first[c.child].total <= 5
    # latency table indices of the clone times: more than 2 distinct
    assert len({int(c.t * 4) for c in cl}) > 2


def test_s4_definition():
    s = build_scenario("S4", 0)
    sp = s.info["spikes"]
    assert [x["t"] for x in sp] == [60.0, 65.0, 90.0] and s.duration_s == 150.0
    assert all(len(x["containers"]) == 5 for x in sp)
    assert len(set(sp[0]["containers"]) & set(sp[1]["containers"])) == 3
    assert len(set(sp[1]["containers"])) == 5
    by = {}
    for c in conns(s):
        by.setdefault(c.cid, []).append(c)
    for x in sp:
        for cid in x["containers"]:
            seq = by[cid]
            for j in range(4):                         # steps 0.25 s apart, +500 each
                t = x["t"] + 0.25 * j
                step = [c for c in seq if c.t == t]
                prev = [c for c in seq if c.t < t or (c.t == t and c is not step[-1])]
                assert step
                assert step[-1].total - (prev[-1].total if prev else 0) >= 500


def test_s5_definition_and_phases():
    s = build_scenario("S5", 0)
    cl = clones(s)
    assert s.duration_s == 240.0 and len(boots(s)) == 20
    assert [c.t for c in cl] == [20.0 + 10 * k for k in range(23)]    # includes 240.0
    u = s.upstream
    assert u.fault(59.75) == "ok" and u.latency_ms(60.0) == 3000.0
    assert u.fault(89.75) == "ok" and u.fault(90.0) == "throttled"
    assert u.fault(119.75) == "throttled" and u.fault(120.0) == "unavailable"
    assert u.fault(150.0) == "ok" and u.latency_ms(150.0) == 1500.0
    assert u.latency_ms(180.0) <= 120 and u.fault(240.0) == "ok"      # closed at duration
    assert u.latency_ms(95.0) <= 120                                   # throttled: jittered


# ---- cross-cutting -------------------------------------------------------------
@pytest.mark.parametrize("sid", SCENARIO_IDS)
def test_all_times_on_grid_totals_monotone_and_ordered(sid):
    s = build_scenario(sid, 3)
    assert all(on_grid(e.t) for e in s.events) and on_grid(s.duration_s) and on_grid(s.tick_s)
    assert all(on_grid(p.start_s) and on_grid(p.end_s) for p in s.upstream.phases)
    last = {}
    for c in conns(s):
        assert c.total >= last.get(c.cid, 0)
        last[c.cid] = c.total


@pytest.mark.parametrize("sid", SCENARIO_IDS)
def test_same_seed_same_events_different_seed_differs(sid):
    a, b, c = build_scenario(sid, 1), build_scenario(sid, 1), build_scenario(sid, 2)
    assert a.events == b.events and a.upstream == b.upstream
    assert a.events != c.events and a.upstream.table != c.upstream.table


def test_latency_table_and_index():
    s = build_scenario("S1", 0)
    u = s.upstream
    assert len(u.table) == 300 * 4 + 1 and all(40 <= v <= 120 for v in u.table)
    for t in (0.0, 0.25, 7.75, 100.5, 299.75):
        assert u.latency_ms(t) == u.table[int(t * 4)]
    assert u.latency_ms(300.0) == u.table[-1]          # clamped lookup
    assert u.latency_ms(7.75) != u.table[7] or u.table[31] == u.table[7]   # not int(t)


def test_name_resolution():
    assert resolve_scenario_id("clone_burst") == "S3" and resolve_scenario_id("s5") == "S5"
    for bad in ("S7", "nope", ""):
        with pytest.raises(ValueError):
            resolve_scenario_id(bad)
