"""Virtual time and modeled upstream behaviour (layer L1).

L1 never reads the wall clock. Time comes from `VirtualClock`; upstream
latency and faults come from `ModeledSource`, which wraps any L0
`EntropySource` without modifying it. The real `Block.ts` and
`Block.latency_ms` produced by L0 are ignored by the router.

The router only READS the clock. L4 owns advancing it (`advance`, `sleep_ms`).
"""
from __future__ import annotations

import dataclasses
from dataclasses import dataclass
from typing import Callable, Optional, Sequence, Union

from qerb.sources import (Block, EntropySource, SourceError, UpstreamThrottled,
                          UpstreamUnavailable)


class VirtualClock:
    """Deterministic simulation clock, in seconds."""

    def __init__(self, start: float = 0.0):
        self._t = float(start)

    def now(self) -> float:
        return self._t

    def advance(self, seconds: float) -> float:
        if seconds < 0:
            raise ValueError("cannot advance the clock backwards")
        self._t += float(seconds)
        return self._t

    def sleep_ms(self, ms: float) -> float:
        """Virtual sleep: advances the clock, never blocks."""
        return self.advance(ms / 1000.0)


FAULT_OK = "ok"
FAULT_THROTTLED = "throttled"
FAULT_UNAVAILABLE = "unavailable"
_FAULTS = frozenset({FAULT_OK, FAULT_THROTTLED, FAULT_UNAVAILABLE})

LatencyModel = Union[float, int, Callable[[int], float]]
FaultModel = Union[Sequence[str], Callable[[int], str], None]


@dataclass(frozen=True)
class ModeledFetch:
    """Outcome of one modeled upstream call. Exactly one of block/error is set."""
    latency_ms: float
    block: Optional[Block] = None
    error: Optional[SourceError] = None


class ModeledSource(EntropySource):
    """Wraps an EntropySource with modeled latency and deterministic faults.

    latency_ms: fixed number, or callable(call_index) -> virtual ms.
    faults:     None (always ok), a sequence indexed by call number (calls past
                the end are "ok"), or callable(call_index) -> fault name.
                Fault names: "ok" | "throttled" | "unavailable". On a throttled
                or unavailable fault the inner source is NOT called.
    Real errors raised by the inner source are captured as well, so "source
    error" paths can be tested with a raising fake.
    """

    def __init__(self, inner: EntropySource, latency_ms: LatencyModel = 0.0,
                 faults: FaultModel = None):
        self.inner = inner
        self.tag = inner.tag
        self._latency = latency_ms
        self._faults = faults
        self.calls = 0

    def _latency_for(self, i: int) -> float:
        v = self._latency(i) if callable(self._latency) else self._latency
        if v < 0:
            raise ValueError("modeled latency must be >= 0")
        return float(v)

    def _fault_for(self, i: int) -> str:
        if self._faults is None:
            return FAULT_OK
        if callable(self._faults):
            f = self._faults(i)
        else:
            f = self._faults[i] if i < len(self._faults) else FAULT_OK
        if f not in _FAULTS:
            raise ValueError(f"unknown modeled fault {f!r}")
        return f

    async def fetch(self, n: int) -> ModeledFetch:
        i = self.calls
        self.calls += 1
        latency = self._latency_for(i)
        fault = self._fault_for(i)
        if fault == FAULT_THROTTLED:
            return ModeledFetch(latency, error=UpstreamThrottled("modeled 429"))
        if fault == FAULT_UNAVAILABLE:
            return ModeledFetch(latency, error=UpstreamUnavailable("modeled 503"))
        try:
            block = await self.inner.get_bytes(n)
        except SourceError as e:
            return ModeledFetch(latency, error=e)
        return ModeledFetch(latency, block=block)

    async def get_bytes(self, n: int) -> Block:
        """EntropySource-compatible view: raises on fault, models latency_ms."""
        res = await self.fetch(n)
        if res.error is not None:
            raise res.error
        return dataclasses.replace(res.block, latency_ms=res.latency_ms)
