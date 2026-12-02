"""Command line interface: python -m qerb.cli (layer L4).

Exit codes: 0 ok; 2 invalid scenario/policy/arguments (including P4 without a
finite budget); 1 internal invariant failure.
Output files never contain the --out path, timestamps or seed bytes. The file
name does not include --b-quota or --reserve-pct, so runs that differ only in
those values overwrite each other; the values are recorded in meta.

"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import List, Optional

from qerb.metrics import (InvariantError, dump_json, summary_row, write_summary_csv,
                          write_trace_csv)
from qerb.runner import CORE_POLICY_IDS, POLICY_IDS, SOURCE_KINDS, RunConfig, run_scenario
from qerb.scenarios import (ALL_SCENARIO_IDS, DEFAULT_B_QUOTA, SCENARIO_NAMES, build_scenario,
                            resolve_scenario_id)
from qerb.sources import SourceError


class CliError(Exception):
    pass


def _valid_scenarios() -> str:
    return ", ".join(f"{s} ({SCENARIO_NAMES[s]})" for s in ALL_SCENARIO_IDS) + ", all"


def _resolve_scenarios(token: str) -> List[str]:
    t = token.strip()
    if t.lower() == "all":
        return list(ALL_SCENARIO_IDS)
    try:
        return [resolve_scenario_id(t)]
    except ValueError:
        raise CliError(f"unknown scenario {token!r}. Valid: {_valid_scenarios()}") from None


def _plan(args, scenarios: List[str]):
    """Return ([(scenario id, policy)], [skip notes]). Rules for P4: it needs a
    finite budget (--b-quota, or a scenario default such as S6)."""
    def finite(sid: str) -> bool:
        return (args.b_quota if args.b_quota is not None else DEFAULT_B_QUOTA[sid]) is not None

    token = args.policy.strip().upper()
    scenario_all = args.scenario.strip().lower() == "all"
    plan, notes = [], []
    if token == "ALL":
        for sid in scenarios:
            for pol in CORE_POLICY_IDS + (("P4",) if finite(sid) else ()):
                plan.append((sid, pol))
        return plan, notes
    if token not in POLICY_IDS:
        raise CliError(f"unknown policy {args.policy!r}. Valid: {', '.join(POLICY_IDS)}, all")
    for sid in scenarios:
        if token == "P4" and not finite(sid):
            if scenario_all:
                notes.append(f"skip: {sid} ({SCENARIO_NAMES[sid]}) has no finite budget; "
                             "P4 needs --b-quota")
                continue
            raise CliError(f"policy P4 needs a finite budget: scenario {sid} "
                           f"({SCENARIO_NAMES[sid]}) is unbounded; pass --b-quota INT or use S6")
        plan.append((sid, token))
    return plan, notes


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="python -m qerb.cli",
                                description="QERB benchmark runner (scenarios S1-S6, policies P0-P4)")
    p.add_argument("--scenario", required=True,
                   help="steady_baseline|boot_wave|clone_burst|ew_spike|upstream_degraded|"
                        "tight_budget|S1..S6|all")
    p.add_argument("--policy", required=True,
                   help="P0|P1|P2|P3|P4|all (P4 needs a finite budget; 'all' adds P4 only then)")
    p.add_argument("--seed", type=int, default=0)
    p.add_argument("--out", default="results")
    p.add_argument("--source", default="simulated", choices=SOURCE_KINDS)
    p.add_argument("--interval-s", type=float, default=30.0)
    p.add_argument("--theta-conn", type=int, default=50)
    p.add_argument("--t-cool-s", type=float, default=10.0)
    p.add_argument("--n-req", type=int, default=64)
    p.add_argument("--t-timeout-ms", type=float, default=2000.0)
    p.add_argument("--b-quota", type=int, default=None,
                   help="finite upstream byte budget (0 is allowed); default: scenario default")
    p.add_argument("--reserve-pct", type=int, default=20,
                   help="P4 clone reserve, integer percent of the budget, 0..100")
    p.add_argument("--no-clone-bypass", action="store_true")
    p.add_argument("--trace", action="store_true")
    p.add_argument("--confirm-real", action="store_true")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    try:
        args = _parser().parse_args(argv)
    except SystemExit as e:
        return e.code if isinstance(e.code, int) else 2
    def make_cfg(pol: str) -> RunConfig:
        return RunConfig(policy=pol, n_req=args.n_req, interval_s=args.interval_s,
                         theta_conn=args.theta_conn, t_cool_s=args.t_cool_s,
                         t_timeout_ms=args.t_timeout_ms,
                         clone_bypasses_cooldown=not args.no_clone_bypass,
                         source_kind=args.source, b_quota=args.b_quota,
                         reserve_pct=args.reserve_pct)

    try:
        scenarios = _resolve_scenarios(args.scenario)
        plan, notes = _plan(args, scenarios)
        if args.seed < 0:
            raise CliError("--seed must be >= 0")
        if args.source == "real" and not args.confirm_real:
            raise CliError("--source real consumes real ANU API quota; refused without --confirm-real")
        for _sid, pol in plan:  # validate every parameter before running anything
            make_cfg(pol)
    except CliError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    except ValueError as e:
        print(f"error: invalid argument: {e}", file=sys.stderr)
        return 2

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    matrix = args.scenario.strip().lower() == "all" or args.policy.strip().lower() == "all"
    rows = []
    for note in notes:
        print(note)
    try:
        specs = {}
        for sid, pol in plan:
            spec = specs.get(sid) or specs.setdefault(sid, build_scenario(sid, args.seed))
            res = run_scenario(spec, make_cfg(pol))
            stem = f"{spec.name}__{pol}__seed{args.seed}"
            (out / f"{stem}.json").write_text(dump_json(res.to_dict()),
                                              encoding="utf-8", newline="\n")
            if args.trace:
                write_trace_csv(out / f"{stem}__trace.csv", res.trace)
            rows.append(summary_row(res.meta, res.metrics))
            rq = res.metrics["requests"]
            line = (f"{sid} {spec.name} {pol} seed={args.seed}: admitted={rq['admitted']} "
                    f"suppressed={rq['suppressed']} fallback_ratio={rq['fallback_ratio']} "
                    f"api_calls={res.metrics['upstream']['api_calls']}")
            bud = res.metrics["budget"]
            if bud["b_quota"] is not None:
                line += (f" b_quota={bud['b_quota']} quota_exhausted_t={bud['quota_exhausted_t']} "
                         f"clone_hybrid_closure_ratio="
                         f"{res.metrics['clone_protection']['clone_hybrid_closure_ratio']}")
            print(f"{line} -> {stem}.json")
        if matrix:
            write_summary_csv(out / "summary.csv", rows)
            print(f"wrote summary.csv ({len(rows)} rows)")
    except SourceError as e:
        print(f"error: source problem: {e}", file=sys.stderr)
        return 2
    except InvariantError as e:
        print(f"internal error: invariant violated: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
