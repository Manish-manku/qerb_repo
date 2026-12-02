"""Metric computation, invariants and JSON/CSV export (layer L4).

Pure functions over in-memory run data. No wall clock, no randomness. Seeds are
never stored here: TraceRow has no seed field and nothing below writes bytes.
All byte totals come from L1Metrics.ext_bytes_by_tag + discarded_bytes and
QuotaGuard.debited_total, never from summing result tags.
"""
from __future__ import annotations

import csv
import json
import math
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

from qerb.containers import ContainerRegistry, TVulnRecord
from qerb.mixer import FALLBACK_TAG, LOCAL_TAG, real_quantum_bytes
from qerb.router import FALLBACK_REASONS, L1Metrics, percentile

SCHEMA_VERSION = "2"
SEED_LEN = 32
KINDS = ("boot", "clone", "tick", "traffic")
MIXED_TAGS = ("real+local", "mock+local", "simulated+local")

FRAMING = ("QRNG-assisted seeding is not claimed stronger than os.urandom in healthy "
           "conditions; this benchmark measures budget, latency, exposure and degradation")

CAVEATS = [
    "T_cool is per-container: a new clone child or newly booted container has no earlier "
    "admitted attempt, so T_cool does not limit boot waves (S2) or clone storms (S3).",
    "Quota is unbounded in S1-S5, so nothing limits boot waves or clone storms; only "
    "B_quota can (S6 tight_budget, or --b-quota).",
    "P0 exposure grows because P0 never reseeds on traffic.",
    "The suppressed count counts ATTEMPTS, not bursts; it is inflated under P3 because a "
    "suppressed traffic request is re-requested on every later on_connections call.",
    "The router's CooldownGuard is the single authority for the last admitted time.",
    "Clone exposure is a proxy for connections during T_vuln, not an attack measurement.",
    "Only the simulated source is reproducible, and it is a classical stand-in, not quantum.",
    "P4 enforces priority by refusing non-clone requests, which fall back to local immediately.",
    "A refused request still uses up its cooldown admission. The cooldown is per container id, "
    "so this only delays that same container's later requests. It never affects a clone child, "
    "which has a new id (and no earlier admission) even when its parent's cooldown is active.",
    "S6 budget numbers are defaults chosen so the budget binds and are not calibrated to any "
    "real API plan.",
    "In S6 the budget is what finally limits a clone storm (T_cool never does, it is per container).",
]

DEFINITIONS = {
    "admitted": "sum(seeds_by_tag.values()): requests that produced a seed (incl. fallback:local)",
    "suppressed": "L1Metrics.suppressed: cooldown-blocked attempts (not fallbacks)",
    "requests_total": "admitted + suppressed",
    "fallback_ratio": "fallback_total / admitted (null if admitted == 0)",
    "fallback_by_kind": "fallback:local seeds counted by request kind, from the trace",
    "attempted_upstream_bytes": "api_calls * n_req: bytes requested upstream, incl. calls that charged 0",
    "quota_debited_total": "bytes actually debited from the quota (ok blocks and health-fault blocks)",
    "effective_hybrid_bytes": "32 * mixed_seeds: conditioned seed bytes produced from upstream",
    "bytes_per_admitted_reseed": "quota_debited_total / admitted (null if admitted == 0)",
    "real_quantum_bytes": "bytes tagged real or real+local, via mixer.real_quantum_bytes",
    "upstream_efficiency_ratio": "mixed_seeds / api_calls (null if api_calls == 0)",
    "latency_ms.all": "nearest-rank p50/p95/p99 of charged virtual latency, all non-suppressed results",
    "latency_ms.upstream_attempted": "same, excluding tag local and fallback reason quota",
    "t_vuln": "T_vuln = t_complete - t_clone of the first reseeded result after a clone (seconds)",
    "clones_unclosed": "clone children whose pending_clone is still True at the end of the run",
    "clone_exposure.unreseeded_connections": "per clone child: sum of connection deltas with t_clone <= t < t_reseed (or to end of run if unclosed); a proxy",
    "peak_unreseeded_ew": "max over the run of one container's ew_total - ew_at_last_reseed, sampled right after each connection update",
    "ew_exposure_integral": "fleet unreseeded EW integrated over virtual time (connection-seconds), piecewise constant, sampled after each event",
    "containers_never_seeded": "containers with reseed_count == 0 at the end",
    "budget.b_quota": "finite upstream byte budget of the run (null if unbounded)",
    "budget.reserve_pct": "configured reserve percentage (only used by P4's PriorityQuotaGuard)",
    "budget.reserve_bytes": "b_quota * reserve_pct // 100 under P4, null otherwise",
    "budget.quota_remaining_end": "quota remaining at the end of the run (null if unbounded)",
    "budget.budget_utilization": "quota_debited_total / b_quota (null if unbounded or b_quota == 0)",
    "budget.quota_exhausted_t": "t_request of the first trace row with fallback_reason quota (null if none)",
    "budget.quota_fallback_by_kind": "quota fallbacks by request kind (counts attempts, not bursts)",
    "budget.charged_bytes_by_kind": "sum of ext_bytes_charged by request kind, from the trace",
    "budget.charged_bytes_clone / charged_bytes_nonclone": "charged bytes of clone requests / of boot, tick and traffic requests",
    "clone_protection.clone_hybrid_closure_ratio": ("TVulnRecords tagged real+local, mock+local or simulated+local "
                                                    "divided by clone children (closed plus unclosed); null if no clones. "
                                                    "A closure by fallback:local or local, or an unclosed clone, does not count. "
                                                    "P0 yields 0.0 because it never uses upstream. T_vuln = 0 from a quota "
                                                    "fallback is NOT safe: it is a degraded local seed."),
}


class InvariantError(AssertionError):
    """A runner invariant was violated."""


@dataclass(frozen=True)
class TraceRow:
    t_request: float
    t_complete: float
    container_id: str
    kind: str
    status: str
    tag: Optional[str]
    degraded: bool
    fallback_reason: Optional[str]
    cooldown_bypassed: bool
    ext_bytes_charged: int
    charged_latency_ms: float
    quota_remaining_after: Optional[int] = None   # guard remaining after the request (None = unbounded)


TRACE_COLUMNS = ["t_request", "t_complete", "container_id", "kind", "status", "tag", "degraded",
                 "fallback_reason", "cooldown_bypassed", "ext_bytes_charged", "charged_latency_ms",
                 "quota_remaining_after"]


@dataclass
class RunData:
    scenario_id: str
    scenario_name: str
    policy: str
    seed: int
    duration_s: float
    n_req: int
    router_metrics: L1Metrics
    quota_debited_total: int
    modeled_calls: int
    registry: ContainerRegistry
    trace: List[TraceRow]
    tvulns: List[TVulnRecord]
    conn_log: List[Tuple[float, str, int]]
    clone_times: Dict[str, float]
    event_counts: Dict[str, int]
    peak_unreseeded_ew: int
    ew_exposure_integral: float
    b_quota: Optional[int] = None
    reserve_pct: int = 20
    reserve_bytes: Optional[int] = None
    quota_remaining_end: Optional[int] = None


def _pcts(samples: Sequence[float]) -> Dict[str, Optional[float]]:
    return {f"p{p}": percentile(samples, p) for p in (50, 95, 99)}


def _ratio(a: float, b: float) -> Optional[float]:
    return None if b == 0 else a / b


def compute_metrics(d: RunData) -> Dict[str, Any]:
    lm = d.router_metrics
    states = d.registry.states()
    admitted = sum(lm.seeds_by_tag.values())
    fallback_total = lm.fallback_total

    fb_by_kind = {k: 0 for k in KINDS}
    for r in d.trace:
        if r.status == "reseeded" and r.tag == FALLBACK_TAG:
            fb_by_kind[r.kind] += 1
    upstream_lat = [r.charged_latency_ms for r in d.trace
                    if r.status == "reseeded" and r.tag != LOCAL_TAG
                    and r.fallback_reason != "quota"]

    mixed_seeds = sum(lm.seeds_by_tag.get(t, 0) for t in MIXED_TAGS)
    debited = d.quota_debited_total

    tv = d.tvulns
    tv_vals = [r.t_vuln_s for r in tv]
    tv_by_tag: Dict[str, int] = {}
    for r in tv:
        tv_by_tag[r.tag] = tv_by_tag.get(r.tag, 0) + 1
    clone_children = [s for s in states if s.parent_id is not None and s.last_clone_ts is not None]
    clones_unclosed = sum(1 for s in clone_children if s.pending_clone)

    # clone exposure (runner-side connection log; see module docstring of runner)
    closed = {r.container_id: r.t_reseed for r in tv}
    by_cid: Dict[str, List[Tuple[float, int]]] = {}
    for t, cid, delta in d.conn_log:
        by_cid.setdefault(cid, []).append((t, delta))
    per_clone: Dict[str, int] = {}
    for child, t_clone in d.clone_times.items():
        t_end = closed.get(child, math.inf)
        per_clone[child] = sum(delta for t, delta in by_cid.get(child, ())
                               if t_clone <= t < t_end)

    quota_fb = {k: 0 for k in KINDS}
    charged = {k: 0 for k in KINDS}
    exhausted_t = None
    for r in d.trace:
        charged[r.kind] += r.ext_bytes_charged
        if r.fallback_reason == "quota":
            quota_fb[r.kind] += 1
            if exhausted_t is None:
                exhausted_t = r.t_request
    hybrid_closed = sum(1 for r in tv if r.tag in MIXED_TAGS)

    return {
        "requests": {
            "admitted": admitted,
            "suppressed": lm.suppressed,
            "requests_total": admitted + lm.suppressed,
            "fallback_total": fallback_total,
            "fallback_ratio": _ratio(fallback_total, admitted),
            "cooldown_bypassed": lm.bypassed,
            "degraded_reseed_count": sum(s.degraded_reseed_count for s in states),
            "containers_total": len(states),
            "events_by_type": dict(sorted(d.event_counts.items())),
        },
        "seeds_by_tag": dict(sorted(lm.seeds_by_tag.items())),
        "upstream": {
            "api_calls": lm.api_calls,
            "throttled": lm.throttled,
            "failed": lm.failed,
            "timeouts": lm.timeouts,
            "health_faults": lm.health_faults,
            "fallbacks": {r: lm.fallbacks.get(r, 0) for r in FALLBACK_REASONS},
            "fallback_by_kind": fb_by_kind,
            "upstream_efficiency_ratio": _ratio(mixed_seeds, lm.api_calls),
        },
        "bytes": {
            "ext_bytes_by_tag": dict(sorted(lm.ext_bytes_by_tag.items())),
            "discarded_bytes": dict(sorted(lm.discarded_bytes.items())),
            "real_quantum_bytes": real_quantum_bytes(lm.ext_bytes_by_tag),
            "quota_debited_total": debited,
            "attempted_upstream_bytes": lm.api_calls * d.n_req,
            "mixed_seeds": mixed_seeds,
            "effective_hybrid_bytes": SEED_LEN * mixed_seeds,
            "bytes_per_admitted_reseed": _ratio(debited, admitted),
        },
        "latency_ms": {
            "all": _pcts(lm.latency_ms_samples),
            "upstream_attempted": _pcts(upstream_lat),
        },
        "t_vuln": {
            "count": len(tv),
            **_pcts(tv_vals),
            "max": max(tv_vals) if tv_vals else None,
            "sum": float(sum(tv_vals)),
            "count_degraded": sum(1 for r in tv if r.degraded),
            "by_tag": dict(sorted(tv_by_tag.items())),
            "clones_unclosed": clones_unclosed,
            "clone_children": len(clone_children),
        },
        "clone_exposure": {
            "unreseeded_connections_total": sum(per_clone.values()),
            "unreseeded_connections_max": max(per_clone.values()) if per_clone else 0,
            "clones_with_exposure": sum(1 for v in per_clone.values() if v > 0),
        },
        "exposure": {
            "peak_unreseeded_ew": d.peak_unreseeded_ew,
            "fleet_unreseeded_ew_end": d.registry.fleet_unreseeded_ew(),
            "fleet_max_unreseeded_ew_end": d.registry.max_unreseeded_ew(),
            "ew_exposure_integral": d.ew_exposure_integral,
            "containers_never_seeded": sum(1 for s in states if s.reseed_count == 0),
        },
        "budget": {
            "b_quota": d.b_quota,
            "reserve_pct": d.reserve_pct,
            "reserve_bytes": d.reserve_bytes,
            "quota_remaining_end": d.quota_remaining_end,
            "budget_utilization": (None if d.b_quota in (None, 0) else debited / d.b_quota),
            "quota_exhausted_t": exhausted_t,
            "quota_fallback_by_kind": quota_fb,
            "charged_bytes_by_kind": charged,
            "charged_bytes_clone": charged["clone"],
            "charged_bytes_nonclone": sum(v for k, v in charged.items() if k != "clone"),
        },
        "clone_protection": {
            "clone_hybrid_closure_ratio": _ratio(hybrid_closed, len(clone_children)),
            "clone_children": len(clone_children),
            "closed_hybrid": hybrid_closed,
        },
    }


def check_invariants(d: RunData, m: Dict[str, Any]) -> None:
    """Raise InvariantError on the first violated invariant."""
    lm, states = d.router_metrics, d.registry.states()
    req, up, by = m["requests"], m["upstream"], m["bytes"]

    def need(cond: bool, msg: str) -> None:
        if not cond:
            raise InvariantError(msg)

    need(d.quota_debited_total == sum(lm.ext_bytes_by_tag.values()) + sum(lm.discarded_bytes.values()),
         "quota debited != accepted ext bytes + discarded bytes")
    need(sum(s.reseed_count for s in states) == req["admitted"],
         "sum(reseed_count) != admitted")
    need(sum(s.suppressed_count for s in states) == lm.suppressed,
         "sum(suppressed_count) != L1Metrics.suppressed (apply_result skipped a suppressed result?)")
    fb_seeds = lm.seeds_by_tag.get(FALLBACK_TAG, 0)
    need(sum(s.degraded_reseed_count for s in states) == fb_seeds,
         "sum(degraded_reseed_count) != fallback:local seeds")
    need(sum(up["fallbacks"].values()) == lm.fallback_total == fb_seeds
         == sum(up["fallback_by_kind"].values()),
         "fallback reasons / total / tag / kinds disagree")
    need(lm.api_calls == d.modeled_calls, "api_calls != ModeledSource.calls")
    need(lm.api_calls == sum(1 for r in d.trace if r.status == "reseeded"
                             and r.tag != LOCAL_TAG and r.fallback_reason != "quota"),
         "api_calls != non-suppressed, non-local, non-quota trace rows")
    need(len(d.trace) == req["requests_total"], "trace length != admitted + suppressed")
    if d.policy == "P0":
        need(lm.api_calls == 0 and d.quota_debited_total == 0 and by["real_quantum_bytes"] == 0,
             "P0 touched upstream, quota or real quantum bytes")
    need(by["effective_hybrid_bytes"] <= d.quota_debited_total,
         "effective_hybrid_bytes > quota_debited_total")
    need(len(d.tvulns) + m["t_vuln"]["clones_unclosed"] == m["t_vuln"]["clone_children"],
         "TVulnRecords + clones_unclosed != clone children")

    # ---- Stage D: finite-budget invariants --------------------------------------
    need(sum(r.ext_bytes_charged for r in d.trace) == d.quota_debited_total,
         "sum of trace ext_bytes_charged != quota debited")
    if d.b_quota is not None:
        need(d.quota_debited_total <= d.b_quota, "quota debited > b_quota")
        need(d.quota_remaining_end == d.b_quota - d.quota_debited_total,
             "quota_remaining_end != b_quota - debited")
    quota_rows = [r for r in d.trace if r.fallback_reason == "quota"]
    need(len(quota_rows) == lm.fallbacks["quota"], "quota fallback rows != L1Metrics.fallbacks[quota]")
    need(all(r.ext_bytes_charged == 0 and r.charged_latency_ms == 0 for r in quota_rows),
         "a quota fallback charged bytes or latency")
    rem = [r.quota_remaining_after for r in d.trace if r.quota_remaining_after is not None]
    need(all(b <= a for a, b in zip(rem, rem[1:])), "quota_remaining_after increased")
    if d.policy == "P4":
        need(d.b_quota is not None and d.reserve_bytes is not None, "P4 without a finite budget")
        general = [r for r in d.trace if r.kind != "clone" and r.status == "reseeded"
                   and r.ext_bytes_charged > 0]
        need(all(r.quota_remaining_after >= d.reserve_bytes for r in general),
             "a general request consumed the reserve")
        need(sum(r.ext_bytes_charged for r in d.trace if r.kind != "clone")
             <= d.b_quota - d.reserve_bytes,
             "non-clone charged bytes exceed b_quota - reserve_bytes")


# ---- JSON export ---------------------------------------------------------------
def to_jsonable(obj: Any) -> Any:
    """Recursively round floats to 6 decimals; reject bytes (no seeds in outputs)."""
    if isinstance(obj, (bytes, bytearray)):
        raise TypeError("bytes must never be written to outputs")
    if isinstance(obj, float):
        return round(obj, 6) + 0.0
    if isinstance(obj, dict):
        return {str(k): to_jsonable(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [to_jsonable(v) for v in obj]
    return obj


def dump_json(obj: Any) -> str:
    return json.dumps(to_jsonable(obj), sort_keys=True, indent=2) + "\n"


# ---- CSV export ----------------------------------------------------------------
SUMMARY_COLUMNS = (
    ["scenario_id", "scenario_name", "policy", "seed", "source", "containers_total",
     "admitted", "suppressed", "requests_total", "fallback_total", "fallback_ratio",
     "cooldown_bypassed", "api_calls", "throttled", "failed", "timeouts", "health_faults"]
    + [f"fallback_{r}" for r in FALLBACK_REASONS]
    + [f"fallback_kind_{k}" for k in KINDS]
    + ["upstream_efficiency_ratio", "quota_debited_total", "attempted_upstream_bytes",
       "effective_hybrid_bytes", "bytes_per_admitted_reseed", "real_quantum_bytes",
       "latency_all_p50", "latency_all_p95", "latency_all_p99",
       "latency_upstream_p50", "latency_upstream_p95", "latency_upstream_p99",
       "tvuln_count", "tvuln_p50", "tvuln_p95", "tvuln_p99", "tvuln_max", "tvuln_sum",
       "tvuln_degraded", "clones_unclosed", "clone_ew_total", "clone_ew_max",
       "clone_ew_clones_nonzero", "peak_unreseeded_ew", "fleet_unreseeded_ew_end",
       "fleet_max_unreseeded_ew_end", "ew_exposure_integral", "containers_never_seeded"]
    + ["b_quota", "reserve_pct", "reserve_bytes", "quota_remaining_end", "budget_utilization",
       "quota_exhausted_t"]
    + [f"quota_fallback_{k}" for k in KINDS]
    + ["charged_bytes_clone", "charged_bytes_nonclone", "clone_hybrid_closure_ratio"]
)


def summary_row(meta: Dict[str, Any], m: Dict[str, Any]) -> Dict[str, Any]:
    req, up, by, lat = m["requests"], m["upstream"], m["bytes"], m["latency_ms"]
    tv, ce, ex = m["t_vuln"], m["clone_exposure"], m["exposure"]
    row = {
        "scenario_id": meta["scenario_id"], "scenario_name": meta["scenario_name"],
        "policy": meta["policy"], "seed": meta["seed"], "source": meta["source"],
        "containers_total": req["containers_total"], "admitted": req["admitted"],
        "suppressed": req["suppressed"], "requests_total": req["requests_total"],
        "fallback_total": req["fallback_total"], "fallback_ratio": req["fallback_ratio"],
        "cooldown_bypassed": req["cooldown_bypassed"], "api_calls": up["api_calls"],
        "throttled": up["throttled"], "failed": up["failed"], "timeouts": up["timeouts"],
        "health_faults": up["health_faults"],
        "upstream_efficiency_ratio": up["upstream_efficiency_ratio"],
        "quota_debited_total": by["quota_debited_total"],
        "attempted_upstream_bytes": by["attempted_upstream_bytes"],
        "effective_hybrid_bytes": by["effective_hybrid_bytes"],
        "bytes_per_admitted_reseed": by["bytes_per_admitted_reseed"],
        "real_quantum_bytes": by["real_quantum_bytes"],
        "tvuln_count": tv["count"], "tvuln_p50": tv["p50"], "tvuln_p95": tv["p95"],
        "tvuln_p99": tv["p99"], "tvuln_max": tv["max"], "tvuln_sum": tv["sum"],
        "tvuln_degraded": tv["count_degraded"], "clones_unclosed": tv["clones_unclosed"],
        "clone_ew_total": ce["unreseeded_connections_total"],
        "clone_ew_max": ce["unreseeded_connections_max"],
        "clone_ew_clones_nonzero": ce["clones_with_exposure"],
        "peak_unreseeded_ew": ex["peak_unreseeded_ew"],
        "fleet_unreseeded_ew_end": ex["fleet_unreseeded_ew_end"],
        "fleet_max_unreseeded_ew_end": ex["fleet_max_unreseeded_ew_end"],
        "ew_exposure_integral": ex["ew_exposure_integral"],
        "containers_never_seeded": ex["containers_never_seeded"],
    }
    bu, cp = m["budget"], m["clone_protection"]
    for key in ("b_quota", "reserve_pct", "reserve_bytes", "quota_remaining_end",
                "budget_utilization", "quota_exhausted_t", "charged_bytes_clone",
                "charged_bytes_nonclone"):
        row[key] = bu[key]
    for k in KINDS:
        row[f"quota_fallback_{k}"] = bu["quota_fallback_by_kind"][k]
    row["clone_hybrid_closure_ratio"] = cp["clone_hybrid_closure_ratio"]
    for r in FALLBACK_REASONS:
        row[f"fallback_{r}"] = up["fallbacks"][r]
    for k in KINDS:
        row[f"fallback_kind_{k}"] = up["fallback_by_kind"][k]
    for p in (50, 95, 99):
        row[f"latency_all_p{p}"] = lat["all"][f"p{p}"]
        row[f"latency_upstream_p{p}"] = lat["upstream_attempted"][f"p{p}"]
    return row


def _cell(v: Any) -> Any:
    if v is None:
        return ""
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, float):
        return repr(round(v, 6) + 0.0)
    return v


def write_summary_csv(path, rows: Sequence[Dict[str, Any]]) -> None:
    with open(path, "w", encoding="utf-8", newline="") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(SUMMARY_COLUMNS)
        for row in rows:
            w.writerow([_cell(row[c]) for c in SUMMARY_COLUMNS])


def write_trace_csv(path, trace: Sequence[TraceRow]) -> None:
    with open(path, "w", encoding="utf-8", newline="") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(TRACE_COLUMNS)
        for r in trace:
            w.writerow([_cell(getattr(r, c)) for c in TRACE_COLUMNS])
