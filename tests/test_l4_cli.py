"""L4 CLI: in-process main([...]), outputs, rejections, Makefile."""
import json
import re
from pathlib import Path

import pytest

from qerb.cli import main

REPO = Path(__file__).resolve().parent.parent


def files(d):
    return {p.name: p.read_bytes() for p in sorted(Path(d).iterdir())}


def test_single_run_writes_json_only(tmp_path, capsys):
    assert main(["--scenario", "boot_wave", "--policy", "p2", "--out", str(tmp_path)]) == 0
    assert list(files(tmp_path)) == ["boot_wave__P2__seed0.json"]
    obj = json.loads((tmp_path / "boot_wave__P2__seed0.json").read_text())
    assert obj["meta"]["source"] == "simulated" and obj["meta"]["quantum_entropy_used"] is False
    assert "not claimed stronger" in obj["meta"]["framing"] and obj["meta"]["caveats"]
    assert "boot_wave" in capsys.readouterr().out


def test_matrix_writes_summary_and_optional_trace(tmp_path):
    assert main(["--scenario", "S2", "--policy", "all", "--out", str(tmp_path), "--trace"]) == 0
    names = set(files(tmp_path))
    assert "summary.csv" in names and "boot_wave__P3__seed0__trace.csv" in names
    lines = (tmp_path / "summary.csv").read_text().splitlines()
    assert len(lines) == 5 and lines[1].split(",")[2] == "P0" and lines[4].split(",")[2] == "P3"


def test_two_runs_byte_identical_and_no_paths(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b" / "deep"
    for d in (a, b):
        assert main(["--scenario", "S3", "--policy", "all", "--out", str(d), "--trace", "--seed", "4"]) == 0
    fa, fb = files(a), files(b)
    assert fa == fb
    for name, blob in fa.items():
        text = blob.decode()
        assert str(a) not in text and str(b) not in text, name


def test_no_clone_bypass_flag_recorded(tmp_path):
    assert main(["--scenario", "S3", "--policy", "P2", "--out", str(tmp_path), "--no-clone-bypass"]) == 0
    obj = json.loads((tmp_path / "clone_burst__P2__seed0.json").read_text())
    assert obj["meta"]["params"]["config"]["clone_bypasses_cooldown"] is False


@pytest.mark.parametrize("args,needle", [
    (["--scenario", "S7", "--policy", "P3"], "tight_budget"),
    (["--scenario", "s1", "--policy", "P5"], "P0, P1, P2, P3, P4"),
    (["--scenario", "nope", "--policy", "P3"], "steady_baseline"),
    (["--scenario", "S1", "--policy", "P9"], "P0, P1, P2, P3"),
    (["--scenario", "S1", "--policy", "P1", "--interval-s", "99"], "invalid argument"),
    (["--scenario", "S1", "--policy", "P3", "--theta-conn", "0"], "invalid argument"),
    (["--scenario", "S1", "--policy", "P3", "--n-req", "5"], "invalid argument"),
    (["--scenario", "S1", "--policy", "P3", "--source", "real"], "--confirm-real"),
])
def test_rejections_exit_2_and_write_nothing(tmp_path, capsys, args, needle):
    assert main(args + ["--out", str(tmp_path / "o")]) == 2
    assert needle in capsys.readouterr().err
    assert not (tmp_path / "o").exists()               # nothing created before validation passes


def test_argparse_errors_exit_2():
    assert main(["--policy", "P3"]) == 2


def test_makefile_run_target():
    text = (REPO / "makefile").read_text() if (REPO / "makefile").exists() else (REPO / "Makefile").read_text()
    assert re.findall(r"^([A-Za-z_-]+):", text, re.M) == ["mock", "test", "run"]
    assert ".PHONY: mock test run" in text
    assert "\tpython -m qerb.cli --scenario $(SCENARIO) --policy $(POLICY)" in text
    assert "SCENARIO ?= clone_burst" in text and "POLICY ?= P3" in text
