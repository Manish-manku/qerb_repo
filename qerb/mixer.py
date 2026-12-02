"""Provenance tags, health validation and hybrid conditioning (layer L1).

Seed encoding (exact, documented)
---------------------------------
    seed = SHA-256( enc_cid || len4(payload) || payload || enc_ts )   -> 32 bytes
    enc_cid  = 4-byte big-endian length of the UTF-8 bytes, then the UTF-8 bytes
    len4(p)  = 4-byte big-endian length of the payload
    enc_ts   = 8-byte IEEE-754 big-endian double of virtual seconds (">d")
    payload  = (E_ext XOR E_loc)   on the mixed path (equal lengths)
             = E_loc (32 bytes)    on the pure fallback path
Every field is length-prefixed or fixed-width, so the hash input parses unambiguously.
"""
from __future__ import annotations

import hashlib
import math
import struct
from typing import Mapping, Optional, Tuple

# ---- provenance tags --------------------------------------------------------
ALLOWED_TAGS = frozenset({
    "real", "mock", "simulated", "local",
    "real+local", "mock+local", "simulated+local",
    "fallback:local",
})
REAL_QUANTUM_TAGS = frozenset({"real", "real+local"})
EXTERNAL_BASE_TAGS = frozenset({"real", "mock", "simulated"})
SOURCE_TAGS = EXTERNAL_BASE_TAGS | {"local"}
LOCAL_TAG = "local"
FALLBACK_TAG = "fallback:local"
SEED_LEN = 32


def validate_tag(tag: str) -> str:
    if tag not in ALLOWED_TAGS:
        raise ValueError(f"unknown provenance tag {tag!r}")
    return tag


def mixed_tag(base_tag: str) -> str:
    if base_tag not in EXTERNAL_BASE_TAGS:
        raise ValueError(f"cannot mix non-external base tag {base_tag!r}")
    return f"{base_tag}+local"


def real_quantum_bytes(bytes_by_tag: Mapping[str, int]) -> int:
    """The single accessor for 'real quantum' bytes: only "real" and
    "real+local" count. Unknown tags are rejected, never silently ignored."""
    total = 0
    for tag, n in bytes_by_tag.items():
        validate_tag(tag)
        if tag in REAL_QUANTUM_TAGS:
            total += n
    return total


# ---- encoding ---------------------------------------------------------------
def encode_container_id(container_id: str) -> bytes:
    raw = container_id.encode("utf-8")
    return struct.pack(">I", len(raw)) + raw


def encode_virtual_ts(ts: float) -> bytes:
    return struct.pack(">d", float(ts))


# ---- health (NIST SP 800-90B Repetition Count Test only) -------------------
def rct_cutoff(alpha_exp: int = 20, h_bits_per_byte: float = 8.0) -> int:
    """C_RCT = 1 + ceil(-log2(alpha) / H) with alpha = 2**-alpha_exp."""
    return 1 + math.ceil(alpha_exp / h_bits_per_byte)


C_RCT = rct_cutoff()  # alpha = 2^-20, H = 8  ->  4


class HealthValidator:
    """Applies to external bytes only. APT and other tests are out of scope."""

    def __init__(self, cutoff: int = C_RCT):
        if cutoff < 2:
            raise ValueError("RCT cutoff must be >= 2")
        self.cutoff = cutoff

    def check(self, data: bytes, expected_len: int) -> Optional[str]:
        """Return None if healthy, else "empty" | "wrong_length" | "repetition"."""
        if len(data) == 0:
            return "empty"
        if len(data) != expected_len:
            return "wrong_length"
        run = 1
        for i in range(1, len(data)):
            run = run + 1 if data[i] == data[i - 1] else 1
            if run >= self.cutoff:
                return "repetition"
        return None

    def is_healthy(self, data: bytes, expected_len: int) -> bool:
        return self.check(data, expected_len) is None


# ---- conditioning -----------------------------------------------------------
def _seed_hash(container_id: str, payload: bytes, virtual_ts: float) -> bytes:
    return hashlib.sha256(
        encode_container_id(container_id)
        + struct.pack(">I", len(payload)) + payload
        + encode_virtual_ts(virtual_ts)
    ).digest()


class HybridMixer:
    """The only code path that turns entropy into a seed. External bytes are
    never returned or stored: they only ever appear XORed with local bytes
    inside a hash input."""

    @staticmethod
    def mix(e_ext: bytes, e_loc: bytes, container_id: str, virtual_ts: float,
            base_tag: str) -> Tuple[bytes, str]:
        tag = mixed_tag(base_tag)
        if len(e_ext) == 0 or len(e_ext) != len(e_loc):
            raise ValueError("E_ext and E_loc must be non-empty and equal length")
        xored = bytes(a ^ b for a, b in zip(e_ext, e_loc))
        return _seed_hash(container_id, xored, virtual_ts), tag

    @staticmethod
    def condition_fallback(e_loc: bytes, container_id: str, virtual_ts: float) -> bytes:
        if len(e_loc) != SEED_LEN:
            raise ValueError(f"fallback E_loc must be {SEED_LEN} bytes")
        return _seed_hash(container_id, e_loc, virtual_ts)
