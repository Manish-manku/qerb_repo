import asyncio

import httpx
import pytest

from mock_qrng.server import app, state
from qerb.sources import (ANUSource, LocalSource, MockQRNGSource, SimulatedSource,
                          SourceError, UpstreamThrottled, UpstreamUnavailable)


def mock_source():
    client = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t")
    return MockQRNGSource(client=client)


@pytest.fixture(autouse=True)
def reset_state():
    state.update(mode="normal", latency_ms=0, calls=0, throttled=0, failed=0)


def run(coro):
    return asyncio.run(coro)


def test_local_and_simulated_tags():
    assert run(LocalSource().get_bytes(32)).source_tag == "local"
    a = run(SimulatedSource(seed=1).get_bytes(16))
    b = run(SimulatedSource(seed=1).get_bytes(16))
    assert a.source_tag == "simulated" and a.data == b.data and len(a.data) == 16


def test_mock_normal():
    blk = run(mock_source().get_bytes(64))
    assert blk.source_tag == "mock" and len(blk.data) == 64


def test_mock_throttled_and_offline():
    async def go():
        src = mock_source()
        state["mode"] = "throttled"
        with pytest.raises(UpstreamThrottled):
            await src.get_bytes(8)
        state["mode"] = "offline"
        with pytest.raises(UpstreamUnavailable):
            await src.get_bytes(8)
    run(go())
    assert state["throttled"] == 1 and state["failed"] == 1


def test_anu_requires_key(monkeypatch):
    monkeypatch.delenv("ANU_API_KEY", raising=False)
    with pytest.raises(SourceError):
        ANUSource()


def test_anu_chunking_and_errors():
    calls = []

    def handler(request: httpx.Request):
        calls.append(int(request.url.params["length"]))
        return httpx.Response(200, json={"success": True, "data": [7] * calls[-1]})

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler), base_url="http://anu")
    blk = run(ANUSource(api_key="k", client=client).get_bytes(2500))
    assert len(blk.data) == 2500 and calls == [1024, 1024, 452] and blk.source_tag == "real"

    bad = httpx.AsyncClient(transport=httpx.MockTransport(
        lambda r: httpx.Response(429)), base_url="http://anu")
    with pytest.raises(UpstreamThrottled):
        run(ANUSource(api_key="k", client=bad).get_bytes(8))
