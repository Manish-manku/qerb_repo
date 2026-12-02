"""FallbackRouter, ReseedResult and L1Metrics (layer L1).

Per request: cooldown admit -> quota pre-check -> modeled fetch + T_timeout ->
HealthValidator -> HybridMixer, or the pure fallback path. No retries, no
sleeps, no loops waiting on upstream: every failure falls back immediately and
records exactly one reason.

Conventions
-----------
* ext_bytes_charged on a result = bytes actually debited from the quota:
  n_req on a mixed success AND on a health-fault fallback (the block was
  received); 0 on timeout / 429 / 503 / source error / quota / local path.
* L1Metrics.failed counts 503/transport/other SourceError replies; timeouts are
  counted in `timeouts` (a modeled timeout wins over any simultaneous fault).
* Latency samples (virtual ms) are recorded for every non-suppressed result.
"""
from __future__ import annotations

import math
from dataclasses import dataclass, field
from fractions import Fraction
from typing import Dict, List, Optional, Sequence

from qerb.clock import ModeledSource, VirtualClock
from qerb.guards import CooldownGuard, QuotaGuard, RequestKind, validate_n_req
from qerb.mixer import (ALLOWED_TAGS, FALLBACK_TAG, LOCAL_TAG, SEED_LEN, SOURCE_TAGS,
                        HealthValidator, HybridMixer, real_quantum_bytes)
from qerb.sources import (EntropySource, LocalSource, UpstreamThrottled,
                          UpstreamUnavailable)

FALLBACK_REASONS = ("timeout", "throttled", "unavailable", "source_error", "health", "quota")
STATUS_RESEEDED = "reseeded"
STATUS_SUPPRESSED = "suppressed_cooldown"
_STATUSES = frozenset({STATUS_RESEEDED, STATUS_SUPPRESSED})


@dataclass(frozen=True)
class ReseedResult:
    status: str
    seed: Optional[bytes]
    tag: Optional[str]
    degraded: bool
    fallback_reason: Optional[str]
    cooldown_bypassed: bool
    ext_bytes_charged: int
    charged_latency_ms: float
    t_request: float
    t_complete: float  # t_request + charged latency; L3/L4 derive T_vuln from it
    container_id: str = ""
    kind: str = ""

    def __post_init__(self):
        if self.status not in _STATUSES:
            raise ValueError(f"unknown status {self.status!r}")
        if self.seed is None:
            if self.status != STATUS_SUPPRESSED or self.tag is not None:
                raise ValueError("only suppressed results may lack seed/tag")
            return
        if self.status != STATUS_RESEEDED or len(self.seed) != SEED_LEN:
            raise ValueError("a seed must be 32 bytes on a reseeded result")
        if self.tag not in ALLOWED_TAGS:
            raise ValueError(f"unknown provenance tag {self.tag!r}")
        if self.degraded != (self.tag == FALLBACK_TAG):
            raise ValueError("degraded must be True exactly for fallback:local")
        if (self.fallback_reason is not None) != self.degraded:
            raise ValueError("fallback_reason is set exactly when degraded")
        if self.fallback_reason is not None and self.fallback_reason not in FALLBACK_REASONS:
            raise ValueError(f"unknown fallback reason {self.fallback_reason!r}")


def percentile(samples: Sequence[float], p: float) -> Optional[float]:
    """Deterministic nearest-rank percentile, 0 < p <= 100; None if no samples."""
    if not 0 < p <= 100:
        raise ValueError("p must be in (0, 100]")
    if not samples:
        return None
    s = sorted(samples)
    k = max(1, math.ceil(Fraction(str(p)) * len(s) / 100))
    return s[k - 1]


@dataclass
class L1Metrics:
    api_calls: int = 0
    throttled: int = 0
    failed: int = 0
    timeouts: int = 0
    suppressed: int = 0
    bypassed: int = 0
    health_faults: int = 0
    fallbacks: Dict[str, int] = field(default_factory=lambda: {r: 0 for r in FALLBACK_REASONS})
    ext_bytes_by_tag: Dict[str, int] = field(default_factory=dict)   # accepted, exact compound tag
    discarded_bytes: Dict[str, int] = field(default_factory=dict)    # health-failed, by base tag
    seeds_by_tag: Dict[str, int] = field(default_factory=dict)
    latency_ms_samples: List[float] = field(default_factory=list)

    @property
    def fallback_total(self) -> int:
        return sum(self.fallbacks.values())

    def real_quantum_bytes(self) -> int:
        return real_quantum_bytes(self.ext_bytes_by_tag)

    def latency_percentiles(self) -> Dict[str, Optional[float]]:
        return {f"p{p}": percentile(self.latency_ms_samples, p) for p in (50, 95, 99)}


class FallbackRouter:
    def __init__(self, clock: VirtualClock, *, cooldown: Optional[CooldownGuard] = None,
                 quota: Optional[QuotaGuard] = None, validator: Optional[HealthValidator] = None,
                 mixer: Optional[HybridMixer] = None, local_source: Optional[EntropySource] = None,
                 t_timeout_ms: float = 2000.0, metrics: Optional[L1Metrics] = None):
        if t_timeout_ms <= 0:
            raise ValueError("t_timeout_ms must be > 0")
        self.clock = clock
        self.cooldown = cooldown or CooldownGuard(0.0)
        self.quota = quota or QuotaGuard(None)
        self.validator = validator or HealthValidator()
        self.mixer = mixer or HybridMixer()
        self.local = local_source or LocalSource()
        if self.local.tag != LOCAL_TAG:
            raise ValueError("local_source must carry tag 'local'")
        self.t_timeout_ms = float(t_timeout_ms)
        self.metrics = metrics or L1Metrics()

    # -- helpers -------------------------------------------------------------
    async def _local_bytes(self, n: int) -> bytes:
        data = (await self.local.get_bytes(n)).data
        if len(data) != n:
            raise ValueError("local source returned the wrong length")
        return data

    def _emit(self, ctx, seed: bytes, tag: str, reason: Optional[str],
              charged_bytes: int, latency_ms: float) -> ReseedResult:
        cid, kind, t_req, bypassed = ctx
        m = self.metrics
        m.seeds_by_tag[tag] = m.seeds_by_tag.get(tag, 0) + 1
        m.latency_ms_samples.append(latency_ms)
        if reason is not None:
            m.fallbacks[reason] += 1
        return ReseedResult(
            status=STATUS_RESEEDED, seed=seed, tag=tag, degraded=tag == FALLBACK_TAG,
            fallback_reason=reason, cooldown_bypassed=bypassed,
            ext_bytes_charged=charged_bytes, charged_latency_ms=latency_ms,
            t_request=t_req, t_complete=t_req + latency_ms / 1000.0,
            container_id=cid, kind=kind.value)

    async def _fallback(self, ctx, reason: str, charged_bytes: int,
                        latency_ms: float) -> ReseedResult:
        e_loc = await self._local_bytes(SEED_LEN)
        seed = self.mixer.condition_fallback(e_loc, ctx[0], ctx[2])
        return self._emit(ctx, seed, FALLBACK_TAG, reason, charged_bytes, latency_ms)

    # -- main entry ----------------------------------------------------------
    async def request(self, container_id: str, kind, n_req: int,
                      source: EntropySource) -> ReseedResult:
        if not isinstance(container_id, str):
            raise ValueError("container_id must be a plain string")
        kind = RequestKind(kind)
        base = source.tag
        if base not in SOURCE_TAGS:
            raise ValueError(f"unsupported source tag {base!r}")
        is_local = base == LOCAL_TAG
        if not is_local:
            validate_n_req(n_req)  # raises before any state changes

        m = self.metrics
        t_req = self.clock.now()
        adm = self.cooldown.admit(container_id, kind, t_req)
        if not adm.admitted:
            m.suppressed += 1
            return ReseedResult(
                status=STATUS_SUPPRESSED, seed=None, tag=None, degraded=False,
                fallback_reason=None, cooldown_bypassed=False, ext_bytes_charged=0,
                charged_latency_ms=0.0, t_request=t_req, t_complete=t_req,
                container_id=container_id, kind=kind.value)
        if adm.bypassed:
            m.bypassed += 1
        ctx = (container_id, kind, t_req, adm.bypassed)

        if is_local:  # P0 baseline: no mixing, no fallback, no quota, no latency
            raw = source.inner if isinstance(source, ModeledSource) else source
            data = (await raw.get_bytes(SEED_LEN)).data
            if len(data) != SEED_LEN:
                raise ValueError("local source returned the wrong length")
            return self._emit(ctx, data, LOCAL_TAG, None, 0, 0.0)

        if not self.quota.can_afford(n_req):
            return await self._fallback(ctx, "quota", 0, 0.0)

        modeled = source if isinstance(source, ModeledSource) else ModeledSource(source)
        res = await modeled.fetch(n_req)
        m.api_calls += 1

        if res.latency_ms > self.t_timeout_ms:  # block (if any) is discarded, 0 bytes charged
            m.timeouts += 1
            return await self._fallback(ctx, "timeout", 0, self.t_timeout_ms)
        if res.error is not None:
            if isinstance(res.error, UpstreamThrottled):
                m.throttled += 1
                reason = "throttled"
            elif isinstance(res.error, UpstreamUnavailable):
                m.failed += 1
                reason = "unavailable"
            else:
                m.failed += 1
                reason = "source_error"
            return await self._fallback(ctx, reason, 0, res.latency_ms)

        data = res.block.data
        self.quota.debit(n_req)  # received, so charged even if it fails health
        if self.validator.check(data, n_req) is not None:
            m.health_faults += 1
            m.discarded_bytes[base] = m.discarded_bytes.get(base, 0) + len(data)
            return await self._fallback(ctx, "health", n_req, res.latency_ms)

        e_loc = await self._local_bytes(n_req)
        seed, tag = self.mixer.mix(data, e_loc, container_id, t_req, base)
        m.ext_bytes_by_tag[tag] = m.ext_bytes_by_tag.get(tag, 0) + n_req
        return self._emit(ctx, seed, tag, None, n_req, res.latency_ms)
