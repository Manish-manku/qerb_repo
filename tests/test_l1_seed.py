import hashlib
import struct

import pytest

from qerb.mixer import HybridMixer, encode_container_id, encode_virtual_ts

E_EXT = bytes(range(32))
E_LOC = bytes([0xAA]) * 32


def _expected(cid, payload, ts):
    return hashlib.sha256(
        encode_container_id(cid) + struct.pack(">I", len(payload)) + payload + encode_virtual_ts(ts)
    ).digest()


def test_mix_matches_documented_formula():
    xored = bytes(a ^ b for a, b in zip(E_EXT, E_LOC))
    seed, tag = HybridMixer.mix(E_EXT, E_LOC, "c1", 1.5, "mock")
    assert seed == _expected("c1", xored, 1.5)
    assert tag == "mock+local"


def test_mixed_seed_is_never_raw():
    seed, _ = HybridMixer.mix(E_EXT, E_LOC, "c1", 1.5, "real")
    assert len(seed) == 32
    assert seed != E_EXT
    assert E_EXT not in seed


def test_mix_validation():
    with pytest.raises(ValueError):
        HybridMixer.mix(b"", b"", "c1", 0.0, "mock")
    with pytest.raises(ValueError):
        HybridMixer.mix(E_EXT, E_LOC[:16], "c1", 0.0, "mock")
    with pytest.raises(ValueError):
        HybridMixer.mix(E_EXT, E_LOC, "c1", 0.0, "local")


def test_fallback_matches_documented_formula():
    seed = HybridMixer.condition_fallback(E_LOC, "c1", 2.0)
    assert seed == _expected("c1", E_LOC, 2.0)
    with pytest.raises(ValueError):
        HybridMixer.condition_fallback(E_LOC[:16], "c1", 2.0)


def test_seed_depends_on_container_and_time():
    a = HybridMixer.condition_fallback(E_LOC, "c1", 1.0)
    assert a != HybridMixer.condition_fallback(E_LOC, "c2", 1.0)
    assert a != HybridMixer.condition_fallback(E_LOC, "c1", 2.0)
