"""Entropy source adapters (layer L0).

Every block carries a source tag so reports never confuse real, mock,
simulated and local entropy:  "real" | "mock" | "simulated" | "local".
"""
from __future__ import annotations

import os
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass

import httpx
import numpy as np


class SourceError(Exception):
    """Base class for upstream entropy problems."""


class UpstreamThrottled(SourceError):
    """Rate limit hit (HTTP 429 or throttle text)."""


class UpstreamUnavailable(SourceError):
    """Timeout, connection failure or 5xx."""


@dataclass(frozen=True)
class Block:
    data: bytes
    source_tag: str
    ts: float
    latency_ms: float


class EntropySource(ABC):
    tag: str = "unknown"

    @abstractmethod
    async def get_bytes(self, n: int) -> Block:
        ...

    def _block(self, data: bytes, t0: float) -> Block:
        return Block(data, self.tag, time.time(), (time.perf_counter() - t0) * 1000)


class LocalSource(EntropySource):
    """Classical baseline: operating-system entropy."""
    tag = "local"

    async def get_bytes(self, n: int) -> Block:
        t0 = time.perf_counter()
        return self._block(os.urandom(n), t0)


class SimulatedSource(EntropySource):
    """Classical simulation of measuring |+> (Hadamard) qubits.

    NOT quantum randomness: a seeded pseudo-random stand-in used only for
    reproducible load tests. Always labelled "simulated".
    """
    tag = "simulated"

    def __init__(self, seed: int = 0):
        self._rng = np.random.default_rng(seed)

    async def get_bytes(self, n: int) -> Block:
        t0 = time.perf_counter()
        data = self._rng.integers(0, 256, n, dtype=np.uint8).tobytes()
        return self._block(data, t0)


class MockQRNGSource(EntropySource):
    """Client for mock_qrng/server.py (tag "mock")."""
    tag = "mock"

    def __init__(self, base_url: str = "http://localhost:8008",
                 client: httpx.AsyncClient | None = None, timeout: float = 5.0):
        self._client = client or httpx.AsyncClient(base_url=base_url, timeout=timeout)

    async def get_bytes(self, n: int) -> Block:
        t0 = time.perf_counter()
        try:
            r = await self._client.get("/bytes", params={"n": n})
        except (httpx.TimeoutException, httpx.TransportError) as e:
            raise UpstreamUnavailable(str(e)) from e
        if r.status_code == 429:
            raise UpstreamThrottled("mock throttled")
        if r.status_code >= 500:
            raise UpstreamUnavailable(f"mock status {r.status_code}")
        r.raise_for_status()
        return self._block(bytes.fromhex(r.json()["data"]), t0)


class ANUSource(EntropySource):
    """ANU Quantum Numbers API (tag "real"). Needs a free key in ANU_API_KEY.

    Endpoint and parameters are my best reading of ANU's public docs; check
    https://quantumnumbers.anu.edu.au/documentation before relying on them.
    Max 1024 items per request, so large requests are chunked.
    """
    tag = "real"
    MAX_PER_REQUEST = 1024

    def __init__(self, api_key: str | None = None,
                 base_url: str = "https://api.quantumnumbers.anu.edu.au",
                 client: httpx.AsyncClient | None = None, timeout: float = 10.0):
        self.api_key = api_key or os.environ.get("ANU_API_KEY")
        if not self.api_key:
            raise SourceError("ANU_API_KEY is not set")
        self._client = client or httpx.AsyncClient(base_url=base_url, timeout=timeout)

    async def get_bytes(self, n: int) -> Block:
        t0 = time.perf_counter()
        out = bytearray()
        while len(out) < n:
            out += await self._fetch(min(self.MAX_PER_REQUEST, n - len(out)))
        return self._block(bytes(out), t0)

    async def _fetch(self, length: int) -> bytes:
        try:
            r = await self._client.get(
                "/", params={"length": length, "type": "uint8"},
                headers={"x-api-key": self.api_key})
        except (httpx.TimeoutException, httpx.TransportError) as e:
            raise UpstreamUnavailable(str(e)) from e
        if r.status_code == 429:
            raise UpstreamThrottled("ANU quota exhausted")
        if r.status_code == 403:
            raise SourceError("ANU rejected the API key")
        if r.status_code >= 500:
            raise UpstreamUnavailable(f"ANU status {r.status_code}")
        try:
            body = r.json()
        except ValueError:  # legacy endpoint answers throttling with plain text
            raise UpstreamThrottled("non-JSON reply (likely throttled)")
        if not body.get("success"):
            raise UpstreamUnavailable("ANU reported failure")
        return bytes(body["data"])
