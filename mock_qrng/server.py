"""Mock QRNG with injectable latency, throttling and outages."""
import asyncio
import os
from typing import Literal

from fastapi import FastAPI, HTTPException, Query
from pydantic import BaseModel

app = FastAPI(title="Mock QRNG")
state = {"mode": "normal", "latency_ms": 0, "calls": 0, "throttled": 0, "failed": 0}


class ModeBody(BaseModel):
    mode: Literal["normal", "throttled", "offline"]
    latency_ms: int = 0


@app.get("/bytes")
async def get_bytes(n: int = Query(..., ge=1, le=4096)):
    state["calls"] += 1
    if state["latency_ms"]:
        await asyncio.sleep(state["latency_ms"] / 1000)
    if state["mode"] == "offline":
        state["failed"] += 1
        raise HTTPException(503, "mock QRNG offline")
    if state["mode"] == "throttled":
        state["throttled"] += 1
        raise HTTPException(429, "rate limited", headers={"Retry-After": "60"})
    return {"data": os.urandom(n).hex(), "n": n}


@app.post("/mode")
async def set_mode(body: ModeBody):
    state["mode"], state["latency_ms"] = body.mode, body.latency_ms
    return state


@app.get("/stats")
async def stats():
    return state
