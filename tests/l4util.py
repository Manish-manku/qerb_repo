"""Shared helpers for L4 tests: cached runs and healthy stub sources.
L4 tests use the runner (one event loop), never tests/world.py."""
from qerb.runner import RunConfig, run_scenario
from qerb.scenarios import build_scenario
from tests.helpers import PatternSource

_CACHE = {}


def healthy_inner(tag="simulated"):
    """Deterministic source whose blocks never fail the RCT (no 4-byte runs)."""
    return PatternSource(tag)


def run_cached(sid, policy, seed=0, healthy=False, **cfg_kw):
    key = (sid, policy, seed, healthy, tuple(sorted(cfg_kw.items())))
    if key not in _CACHE:
        spec = build_scenario(sid, seed)
        cfg = RunConfig(policy=policy, **cfg_kw)
        _CACHE[key] = run_scenario(spec, cfg, inner_source=healthy_inner() if healthy else None)
    return _CACHE[key]


def rows_for(res, **conds):
    out = []
    for r in res.trace:
        if all(getattr(r, k) == v for k, v in conds.items()):
            out.append(r)
    return out
