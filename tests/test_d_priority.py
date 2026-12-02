"""Stage D: PriorityQuotaGuard and P4 (decisions identical to P3)."""
import copy
import dataclasses
import re
from pathlib import Path

import pytest

import qerb.priority as priority_mod
from qerb.containers import ContainerRegistry
from qerb.guards import QuotaGuard
from qerb.policies import P3, ReseedRequest
from qerb.priority import P4, PriorityQuotaGuard

KINDS = ("boot", "clone", "tick", "traffic")


# ---- guard: arithmetic and validation ------------------------------------------
def test_reserve_uses_integer_arithmetic():
    g = PriorityQuotaGuard(16384, 20)
    assert g.reserve_bytes == 3276 and g.reserve_pct == 20 and isinstance(g.reserve_bytes, int)
    assert PriorityQuotaGuard(1000, 33).reserve_bytes == 330        # floor, never a float
    assert PriorityQuotaGuard(1000, 0).reserve_bytes == 0
    assert PriorityQuotaGuard(1000, 100).reserve_bytes == 1000
    assert PriorityQuotaGuard(1000).reserve_pct == 20               # default
    with pytest.raises(AttributeError):
        g.reserve_bytes = 1                                          # read-only


@pytest.mark.parametrize("bad", [None, True, False, -1, 1.5, "5", 10.0])
def test_budget_validated(bad):
    with pytest.raises(ValueError):
        PriorityQuotaGuard(bad)


def test_none_budget_message_and_zero_budget_valid():
    with pytest.raises(ValueError, match="P4 requires a finite budget"):
        PriorityQuotaGuard(None)
    g = PriorityQuotaGuard(0)
    assert g.remaining == 0 and g.reserve_bytes == 0
    for kind in KINDS + (None,):                                    # every non-local request refused
        g.set_kind(kind)
        assert not g.can_afford(32)
    with pytest.raises(ValueError):
        g.debit(32)
    assert g.remaining == 0 and g.debited_total == 0


@pytest.mark.parametrize("bad", [-1, 101, True, 20.0, None, "20"])
def test_reserve_pct_validated(bad):
    with pytest.raises(ValueError):
        PriorityQuotaGuard(1000, bad)


@pytest.mark.parametrize("pct", [0, 100])
def test_reserve_pct_bounds_accepted(pct):
    assert PriorityQuotaGuard(1000, pct).reserve_pct == pct


# ---- guard: priority semantics ---------------------------------------------------
def test_clone_may_use_the_whole_remaining_budget():
    g = PriorityQuotaGuard(1000, 20)
    g.set_kind("clone")
    assert g.can_afford(1000) and not g.can_afford(1001)
    g.debit(1000)
    assert g.remaining == 0 and g.debited_total == 1000


@pytest.mark.parametrize("kind", ["boot", "tick", "traffic"])
def test_general_kinds_need_remaining_minus_n_at_least_reserve(kind):
    g = PriorityQuotaGuard(1000, 20)                                # reserve 200
    g.set_kind(kind)
    assert g.can_afford(800)                                        # boundary: exactly equal is allowed
    assert not g.can_afford(801)
    g.debit(800)
    assert g.remaining == 200
    assert not g.can_afford(32)                                     # reserve is untouchable now
    g.set_kind("clone")
    assert g.can_afford(32)


def test_unset_kind_is_general_and_reset_restores_general():
    g = PriorityQuotaGuard(1000, 20)
    assert not g.can_afford(801) and g.can_afford(800)              # never set -> general
    g.set_kind("clone")
    assert g.can_afford(1000)
    g.set_kind(None)
    assert not g.can_afford(1000)                                   # reset -> general again


def test_set_kind_rejects_unknown_kinds():
    g = PriorityQuotaGuard(1000)
    for bad in ("bogus", "", "CLONE", 5):
        with pytest.raises(ValueError):
            g.set_kind(bad)


@pytest.mark.parametrize("kind", KINDS + (None,))
@pytest.mark.parametrize("n", [32, 64, 500, 800, 801, 1000, 1001])
def test_debit_raises_exactly_when_can_afford_is_false(kind, n):
    g = PriorityQuotaGuard(1000, 20)
    g.set_kind(kind)
    ok = g.can_afford(n)
    if ok:
        before = g.remaining
        g.debit(n)
        assert g.remaining == before - n >= 0
    else:
        with pytest.raises(ValueError):
            g.debit(n)
        assert g.remaining == 1000                                  # nothing changed


def test_remaining_never_negative_and_reserve_kept_for_general():
    g = PriorityQuotaGuard(16384, 20)
    spent = 0
    while True:                                                     # general traffic until refused
        g.set_kind("traffic")
        if not g.can_afford(64):
            break
        g.debit(64)
        spent += 64
    assert g.remaining >= g.reserve_bytes and spent <= 16384 - g.reserve_bytes
    g.set_kind("clone")
    while g.can_afford(64):
        g.debit(64)
    assert 0 <= g.remaining < 64


def test_plain_quota_guard_has_no_kind_api():
    assert not hasattr(QuotaGuard, "set_kind")


# ---- P4: decisions identical to P3 -----------------------------------------------
def _registry():
    reg = ContainerRegistry()
    reg.add_container("a", 0.0)
    reg.add_container("b", 0.0)
    reg.record_connections("a", 5, 0.5)
    reg.record_connections("b", 80, 0.5)
    reg.clone("b", "k", 1.0)                                        # pending clone -> retry path
    return reg


def snap(reg):
    return ({c: dataclasses.asdict(reg.get(c)) for c in reg.ids()},
            copy.deepcopy(reg._hist), list(reg.tvuln_records))


def _flat(reqs):
    return [(r.container_id, r.kind.value, r.n_req, r.use_local) for r in reqs]


@pytest.mark.parametrize("theta", [1, 5, 50])
def test_p4_requests_identical_to_p3_for_all_hooks(theta):
    reg = _registry()
    p3, p4 = P3(theta, 64), P4(theta, 64)
    for now in (1.0, 20.0):
        assert _flat(p4.on_tick(reg, now)) == _flat(p3.on_tick(reg, now))
    assert _flat(p4.on_boot(reg, "a", 0.0)) == _flat(p3.on_boot(reg, "a", 0.0))
    assert _flat(p4.on_clone(reg, "b", "k", 1.0)) == _flat(p3.on_clone(reg, "b", "k", 1.0))
    for cid, total in (("a", 5), ("b", 80), ("a", 4)):
        assert _flat(p4.on_connections(reg, cid, total, 2.0)) == _flat(p3.on_connections(reg, cid, total, 2.0))


def test_p4_name_type_and_validators_match_p3():
    assert P4.name == "P4" and issubclass(P4, P3) and P4(5).n_req == 64
    for bad in (0, -1, 1.5, True, None):
        with pytest.raises(ValueError):
            P4(bad)
    for bad_n in (31, 1025, 64.0, True):
        with pytest.raises(ValueError):
            P4(5, n_req=bad_n)
    assert P4(5, n_req=32).n_req == 32 and P4(5, n_req=1024).n_req == 1024


def test_p4_only_decides_and_never_mutates():
    reg = _registry()
    before = snap(reg)
    pol = P4(5)
    outs = [pol.on_tick(reg, 20.0), pol.on_boot(reg, "a", 0.0),
            pol.on_clone(reg, "b", "k", 1.0), pol.on_connections(reg, "b", 80, 1.0)]
    assert snap(reg) == before
    assert all(isinstance(r, ReseedRequest) for out in outs for r in out)


def test_priority_module_has_no_fetch_machinery_and_no_clock():
    src = Path(priority_mod.__file__).read_text()
    assert not re.search(r"^\s*(import|from)\s+qerb\.(sources|router|clock)\b", src, re.M)
    assert not re.search(r"\b(get_bytes|fetch|async def|await|asyncio|httpx|\.request\()", src)
    assert not re.search(r"\b(advance|sleep_ms)\b", src)
