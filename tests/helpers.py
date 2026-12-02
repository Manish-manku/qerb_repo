"""In-process fakes for L1 tests. They never touch the mock server's `state`."""
import asyncio

from qerb.clock import VirtualClock
from qerb.router import FallbackRouter
from qerb.sources import Block, EntropySource


class PatternSource(EntropySource):
    """Deterministic fake. Reports absurd Block.ts/latency_ms on purpose: the
    router must ignore them. Default pattern has no 4-byte runs."""

    def __init__(self, tag="mock", start=1, step=3, data_fn=None, exc=None):
        self.tag = tag
        self.start, self.step = start, step
        self.data_fn, self.exc = data_fn, exc
        self.calls = []

    async def get_bytes(self, n):
        self.calls.append(n)
        if self.exc is not None:
            raise self.exc
        data = (self.data_fn(n) if self.data_fn
                else bytes((self.start + self.step * i) % 256 for i in range(n)))
        return Block(data, self.tag, 1e12, 99999.0)


def make_router(**kw):
    clock = VirtualClock()
    local = PatternSource("local", start=200, step=5)
    router = FallbackRouter(clock, local_source=local, **kw)
    return router, clock, local


def run(coro):
    return asyncio.run(coro)
