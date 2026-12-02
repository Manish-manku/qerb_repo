"""L4 metrics: definitions, null handling, export stability, no seed bytes."""
import csv
import json

import pytest

from qerb.metrics import (SUMMARY_COLUMNS, TRACE_COLUMNS, dump_json, summary_row, to_jsonable,
                          write_summary_csv, write_trace_csv)
from qerb.router import percentile
from qerb.runner import RunConfig, run_scenario
from qerb.scenarios import Boot, ScenarioSpec, build_scenario, make_upstream
from tests.helpers import PatternSource
from tests.l4util import run_cached

FALLBACK_KEYS = {"timeout", "throttled", "unavailable", "source_error", "health", "quota"}


def test_percentile_edge_cases():
    assert percentile([], 50) is None and percentile([4.0], 99) == 4.0
    assert percentile([3, 1, 2], 50) == 2 and percentile(list(range(1, 101)), 95) == 95
    for bad in (0, 100.01, -1):
        with pytest.raises(ValueError):
            percentile([1], bad)


def test_nulls_when_nothing_admitted_or_no_api_calls():
    spec = ScenarioSpec("T", "empty", 0, 3.0, (), make_upstream(0, 3.0))
    m = run_scenario(spec, RunConfig(policy="P2")).metrics
    assert m["requests"]["admitted"] == 0 and m["requests"]["fallback_ratio"] is None
    assert m["upstream"]["upstream_efficiency_ratio"] is None
    assert m["bytes"]["bytes_per_admitted_reseed"] is None
    assert m["latency_ms"]["all"]["p50"] is None and m["t_vuln"]["max"] is None
    spec = ScenarioSpec("T", "boot", 0, 3.0, (Boot(0.0, "a"),), make_upstream(0, 3.0))
    m = run_scenario(spec, RunConfig(policy="P0")).metrics
    assert m["upstream"]["upstream_efficiency_ratio"] is None and m["requests"]["fallback_ratio"] == 0.0


def test_keys_always_present_and_byte_relations():
    for sid, pol in (("S5", "P2"), ("S1", "P0"), ("S4", "P3")):
        m = run_cached(sid, pol).metrics
        assert set(m["upstream"]["fallbacks"]) == FALLBACK_KEYS
        assert set(m["upstream"]["fallback_by_kind"]) == {"boot", "clone", "tick", "traffic"}
        b = m["bytes"]
        for k in ("ext_bytes_by_tag", "discarded_bytes", "real_quantum_bytes", "quota_debited_total",
                  "attempted_upstream_bytes", "effective_hybrid_bytes", "bytes_per_admitted_reseed"):
            assert k in b
        assert b["effective_hybrid_bytes"] <= b["quota_debited_total"] <= b["attempted_upstream_bytes"]
        assert b["quota_debited_total"] == sum(b["ext_bytes_by_tag"].values()) + sum(b["discarded_bytes"].values())
        # exact tags are never merged: only compound tags appear for accepted blocks
        assert set(b["ext_bytes_by_tag"]) <= {"real+local", "mock+local", "simulated+local"}


def test_s5_p2_attempted_exceeds_charged_exceeds_effective():
    b = run_cached("S5", "P2").metrics["bytes"]
    assert b["attempted_upstream_bytes"] > b["quota_debited_total"] > b["effective_hybrid_bytes"] - 1
    assert b["effective_hybrid_bytes"] == 32 * b["mixed_seeds"]


def test_json_key_order_stable_and_rounded():
    res = run_cached("S4", "P3")
    text = dump_json(res.to_dict())
    obj = json.loads(text)
    assert list(obj) == ["definitions", "meta", "metrics"]
    assert text == json.dumps(obj, sort_keys=True, indent=2) + "\n"
    assert to_jsonable(0.12345678) == 0.123457 and to_jsonable({"a": (1, 2.0)}) == {"a": [1, 2.0]}
    with pytest.raises(TypeError):
        to_jsonable({"seed": b"\x00"})


def test_csv_column_order_stable(tmp_path):
    res = run_cached("S3", "P2")
    row = summary_row(res.meta, res.metrics)
    assert list(row) != [] and set(row) == set(SUMMARY_COLUMNS) and len(SUMMARY_COLUMNS) == len(set(SUMMARY_COLUMNS))
    write_summary_csv(tmp_path / "s.csv", [row, row])
    write_trace_csv(tmp_path / "t.csv", res.trace)
    with open(tmp_path / "s.csv", newline="") as f:
        rows = list(csv.reader(f))
    assert rows[0] == SUMMARY_COLUMNS and len(rows) == 3
    with open(tmp_path / "t.csv", newline="") as f:
        trows = list(csv.reader(f))
    assert trows[0] == TRACE_COLUMNS and len(trows) == len(res.trace) + 1
    assert "seed" not in TRACE_COLUMNS


def test_no_seed_bytes_in_outputs(tmp_path):
    marker = bytes.fromhex("deadbeef")
    local = PatternSource("local", data_fn=lambda n: (marker * (n // 4 + 1))[:n])
    res = run_scenario(build_scenario("S1", 0), RunConfig(policy="P0"), local_source=local)
    assert local.calls                                    # P0 seeds ARE the local bytes
    write_trace_csv(tmp_path / "t.csv", res.trace)
    blob = dump_json(res.to_dict()) + (tmp_path / "t.csv").read_text()
    assert "deadbeef" not in blob.lower() and "\\xde" not in blob
    assert not any(isinstance(v, (bytes, bytearray)) for r in res.trace for v in vars(r).values())
