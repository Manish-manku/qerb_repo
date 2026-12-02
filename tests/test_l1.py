import hashlib, struct
from qerb.mixer import HybridMixer, encode_container_id, encode_virtual_ts

def test_seed_hash_is_length_prefixed():
    e_ext, e_loc = bytes(range(32)), bytes([0xAA]) * 32
    xored = bytes(a ^ b for a, b in zip(e_ext, e_loc))
    expected = hashlib.sha256(encode_container_id("c1") + struct.pack(">I", 32)
                              + xored + encode_virtual_ts(1.5)).digest()
    seed, tag = HybridMixer.mix(e_ext, e_loc, "c1", 1.5, "mock")
    assert seed == expected and tag == "mock+local"

    fb = hashlib.sha256(encode_container_id("c1") + struct.pack(">I", 32)
                        + e_loc + encode_virtual_ts(1.5)).digest()
    assert HybridMixer.condition_fallback(e_loc, "c1", 1.5) == fb