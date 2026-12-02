"""Unit tests: clock, mixer/tags/health, guards."""
import hashlib
import struct

import pytest

from qerb.clock import ModeledSource, VirtualClock
from qerb.guards import CooldownGuard, QuotaGuard, RequestKind, validate_n_req
from qerb.mixer import (ALLOWED_TAGS, C_RCT, HealthValidator, HybridMixer, encode_container_id,
                        encode_virtual_ts, mixed_tag, real_quantum_bytes, rct_cutoff, validate_tag)
from qerb.sources import UpstreamThrottled, UpstreamUnavailable
from tests.helpers import PatternSource, run


# ---- clock / modeled source -------------------------------------------------
def test_virtual_clock():
    c = VirtualClock(1.0)
    assert c.now() == 1.0
    c.advance(2.5)
    c.sleep_ms(500)
    assert c.now() == 4.0
    with pytest.raises(ValueError):
        c.advance(-1)


def test_modeled_latency_and_faults_deterministic():
    src = ModeledSource(PatternSource(), latency_ms=lambda i: 10.0 * (i + 1),
                        faults=["ok", "throttled", "unavailable"])
    r = [run(src.fetch(32)) for _ in range(4)]
    assert [x.latency_ms for x in r] == [10.0, 20.0, 30.0, 40.0]
    assert r[0].block is not None
    assert isinstance(r[1].error, UpstreamThrottled)
    assert isinstance(r[2].error, UpstreamUnavailable)
    assert r[3].block is not None  # past the end of the sequence -> ok
    assert src.inner.calls == [32, 32]  # inner not called on injected faults
    with pytest.raises(ValueError):
        run(ModeledSource(PatternSource(), faults=["boom"]).fetch(32))


def test_modeled_get_bytes_overrides_block_latency():
    blk = run(ModeledSource(PatternSource(), latency_ms=42.0).get_bytes(32))
    assert blk.latency_ms == 42.0


# ---- tags -------------------------------------------------------------------
def test_allowed_tags_exact():
    assert ALLOWED_TAGS == frozenset({"real", "mock", "simulated", "local", "real+local",
                                      "mock+local", "simulated+local", "fallback:local"})
    assert mixed_tag("real") == "real+local"
    for bad in ("local", "fallback:local", "x"):
        with pytest.raises(ValueError):
            mixed_tag(bad)


@pytest.mark.parametrize("bad", ["", "REAL", "quantum", "real+mock", "local+real", "fallback"])
def test_unknown_tag_rejected(bad):
    with pytest.raises(ValueError):
        validate_tag(bad)


def test_real_quantum_bytes_only_real_counts():
    by_tag = {t: 10 for t in ALLOWED_TAGS}
    assert real_quantum_bytes(by_tag) == 20  # "real" + "real+local" only
    by_tag.pop("real")
    by_tag.pop("real+local")
    assert real_quantum_bytes(by_tag) == 0
    assert real_quantum_bytes({}) == 0
    with pytest.raises(ValueError):
        real_quantum_bytes({"real": 1, "bogus": 5})


# ---- health -----------------------------------------------------------------
def test_rct_cutoff_is_4():
    assert rct_cutoff() == 4 == C_RCT
    assert HealthValidator().cutoff == 4


def test_health_rules():
    v = HealthValidator()
    ok = bytes(range(64))
    assert v.check(ok, 64) is None
    assert v.check(b"", 64) == "empty"
    assert v.check(ok[:-1], 64) == "wrong_length"
    assert v.check(bytes([9, 9, 9]) + ok[:61], 64) is None          # run of 3 passes
    assert v.check(bytes([9, 9, 9, 9]) + ok[:60], 64) == "repetition"  # run of 4 fails
    assert v.check(ok[:30] + b"\x07" * 4 + ok[:30], 64) == "repetition"  # mid-block
    assert v.check(b"\x00" * 64, 64) == "repetition"


# ---- mixer encoding ---------------------------------------------------------
def test_encoding_exact():
    assert encode_container_id("ab") == b"\x00\x00\x00\x02ab"
    assert encode_container_id("é") == b"\x00\x00\x00\x02" + "é".encode()
    assert encode_virtual_ts(1.0) == bytes.fromhex("3ff0000000000000")






# ---- guards -----------------------------------------------------------------
def test_cooldown_guard_unit():
    g = CooldownGuard(10.0, clone_bypasses_cooldown=False)
    assert g.admit("a", "tick", 0.0).admitted
    assert not g.admit("a", RequestKind.TICK, 9.99).admitted
    assert g.admit("b", "tick", 1.0).admitted           # per-container
    assert g.admit("a", "tick", 10.0).admitted          # boundary: >= T_cool
    assert not g.admit("a", "clone", 11.0).admitted     # bypass disabled
    assert g.last_admitted("a") == 10.0                 # blocked attempt did not update
    with pytest.raises(ValueError):
        g.admit("a", "bogus", 0.0)


def test_cooldown_bypass_unit():
    g = CooldownGuard(10.0)
    g.admit("a", "boot", 0.0)
    adm = g.admit("a", "clone", 1.0)
    assert adm.admitted and adm.bypassed and g.last_admitted("a") == 1.0
    assert not g.admit("a", "tick", 2.0).admitted
    assert not g.admit("a", "traffic", 2.0).admitted
    far = g.admit("a", "clone", 100.0)
    assert far.admitted and not far.bypassed  # not admitted *because of* bypass


def test_quota_guard_unit():
    q = QuotaGuard(100)
    assert q.can_afford(100) and not q.can_afford(101)
    q.debit(60)
    assert q.remaining == 40 and q.debited_total == 60
    with pytest.raises(ValueError):
        q.debit(41)
    u = QuotaGuard(None)
    assert u.remaining is None and u.can_afford(10**9)
    u.debit(5)
    assert u.debited_total == 5
    with pytest.raises(ValueError):
        QuotaGuard(-1)


@pytest.mark.parametrize("n", [32, 33, 1024])
def test_n_req_valid(n):
    assert validate_n_req(n) == n


@pytest.mark.parametrize("n", [0, 31, 1025, 4096, -5, 32.0, True, "64", None])
def test_n_req_invalid(n):
    with pytest.raises(ValueError):
        validate_n_req(n)
