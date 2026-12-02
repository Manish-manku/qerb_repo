"""Stage D CLI: S6/P4, --b-quota, --reserve-pct, matrix sizes, the P4 rules."""
import json
import re
from pathlib import Path

import pytest

from qerb.cli import main

REPO = Path(__file__).resolve().parent.parent


def files(d):
    return {p.name: p.read_bytes() for p in sorted(Path(d).iterdir())}


def summary_lines(d):
    return (Path(d) / "summary.csv").read_text().splitlines()


@pytest.mark.parametrize("pol", ["P3", "P4"])
def test_s6_single_run_succeeds(tmp_path, capsys, pol):
    assert main(["--scenario", "S6", "--policy", pol, "--out", str(tmp_path)]) == 0
    name = f"tight_budget__{pol}__seed0.json"
    assert list(files(tmp_path)) == [name]
    obj = json.loads((tmp_path / name).read_text())
    assert obj["meta"]["scenario_id"] == "S6" and obj["meta"]["params"]["config"]["b_quota"] == 16384
    assert obj["metrics"]["budget"]["b_quota"] == 16384
    assert "clone_hybrid_closure_ratio" in capsys.readouterr().out


def test_tight_budget_name_accepted(tmp_path):
    assert main(["--scenario", "tight_budget", "--policy", "p2", "--out", str(tmp_path)]) == 0


def test_s6_all_policies_writes_five_rows(tmp_path):
    assert main(["--scenario", "S6", "--policy", "all", "--out", str(tmp_path)]) == 0
    lines = summary_lines(tmp_path)
    assert [ln.split(",")[2] for ln in lines[1:]] == ["P0", "P1", "P2", "P3", "P4"]


def test_full_matrix_is_25_rows(tmp_path):
    assert main(["--scenario", "all", "--policy", "all", "--out", str(tmp_path)]) == 0
    lines = summary_lines(tmp_path)
    assert len(lines) == 26
    pairs = [tuple(ln.split(",")[:3:2]) for ln in lines[1:]]
    assert [p for p in pairs if p[1] == "P4"] == [("S6", "P4")]
    assert sum(1 for p in pairs if p[0] == "S6") == 5


def test_explicit_p4_on_unbounded_scenario_exits_2(tmp_path, capsys):
    assert main(["--scenario", "S1", "--policy", "P4", "--out", str(tmp_path / "o")]) == 2
    assert "finite budget" in capsys.readouterr().err
    assert not (tmp_path / "o").exists()


def test_scenario_all_with_p4_runs_only_budgeted_scenarios(tmp_path, capsys):
    assert main(["--scenario", "all", "--policy", "P4", "--out", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert sorted(files(tmp_path)) == ["summary.csv", "tight_budget__P4__seed0.json"]
    lines = summary_lines(tmp_path)
    assert len(lines) == 2 and lines[1].split(",")[0] == "S6"
    for sid in ("S1", "S2", "S3", "S4", "S5"):
        assert f"skip: {sid}" in out


def test_p4_with_b_quota_on_unbounded_scenario_succeeds(tmp_path):
    assert main(["--scenario", "S1", "--policy", "P4", "--b-quota", "8192",
                 "--out", str(tmp_path)]) == 0
    obj = json.loads((tmp_path / "steady_baseline__P4__seed0.json").read_text())
    assert obj["metrics"]["budget"]["b_quota"] == 8192 and obj["metrics"]["budget"]["reserve_pct"] == 20


def test_policy_all_adds_p4_when_b_quota_given(tmp_path):
    assert main(["--scenario", "S2", "--policy", "all", "--b-quota", "4096", "--out", str(tmp_path)]) == 0
    assert [ln.split(",")[2] for ln in summary_lines(tmp_path)[1:]] == ["P0", "P1", "P2", "P3", "P4"]


def test_s6_p4_with_zero_budget_succeeds(tmp_path):
    assert main(["--scenario", "S6", "--policy", "P4", "--b-quota", "0", "--out", str(tmp_path)]) == 0
    m = json.loads((tmp_path / "tight_budget__P4__seed0.json").read_text())["metrics"]
    assert m["bytes"]["quota_debited_total"] == 0 and m["budget"]["budget_utilization"] is None


def test_reserve_pct_changes_outputs_and_is_recorded(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    for d, pct in ((a, "0"), (b, "20")):
        assert main(["--scenario", "S6", "--policy", "P4", "--reserve-pct", pct, "--out", str(d)]) == 0
    ma = json.loads((a / "tight_budget__P4__seed0.json").read_text())
    mb = json.loads((b / "tight_budget__P4__seed0.json").read_text())
    assert ma["meta"]["params"]["config"]["reserve_pct"] == 0
    assert mb["meta"]["params"]["config"]["reserve_pct"] == 20
    assert ma["metrics"]["budget"]["reserve_bytes"] == 0 and mb["metrics"]["budget"]["reserve_bytes"] == 3276


@pytest.mark.parametrize("args,needle", [
    (["--scenario", "S6", "--policy", "P4", "--reserve-pct", "101"], "reserve_pct"),
    (["--scenario", "S6", "--policy", "P4", "--reserve-pct", "-1"], "reserve_pct"),
    (["--scenario", "S6", "--policy", "P3", "--b-quota", "-1"], "b_quota"),
    (["--scenario", "S7", "--policy", "P3"], "tight_budget"),
    (["--scenario", "S1", "--policy", "P5"], "P0, P1, P2, P3, P4"),
])
def test_rejections_exit_2_and_write_nothing(tmp_path, capsys, args, needle):
    assert main(args + ["--out", str(tmp_path / "o")]) == 2
    assert needle in capsys.readouterr().err
    assert not (tmp_path / "o").exists()


def test_identical_invocations_are_byte_identical_without_paths(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b" / "deep"
    for d in (a, b):
        assert main(["--scenario", "S6", "--policy", "all", "--trace", "--seed", "1",
                     "--out", str(d)]) == 0
    fa, fb = files(a), files(b)
    assert fa == fb and len(fa) == 11                         # 5 json + 5 trace + summary
    for name, blob in fa.items():
        assert str(a) not in blob.decode() and str(b) not in blob.decode(), name
    header = (a / "tight_budget__P4__seed1__trace.csv").read_text().splitlines()[0]
    assert header.endswith(",quota_remaining_after")


def test_makefile_targets_unchanged():
    text = (REPO / "makefile").read_text() if (REPO / "makefile").exists() else (REPO / "Makefile").read_text()
    assert re.findall(r"^([A-Za-z_-]+):", text, re.M) == ["mock", "test", "run"]
    assert ".PHONY: mock test run" in text
