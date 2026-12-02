# QERB - Quantum Entropy Reseeding Benchmark

Compares fixed-interval and event-driven entropy reseeding for ephemeral
containers under modeled upstream conditions. No AI or machine learning is used
anywhere; every rule is deterministic.

## Framing (read this first)
In healthy conditions QRNG-assisted seeding is treated as statistically equal to
`os.urandom` (the project's stated framing, not independently verified here).
QERB never claims stronger randomness. It measures **API-byte budget, tail
latency, clone-to-reseed exposure, unreseeded east-west exposure, fallback ratio,
survival under 429/503, and how a finite budget is allocated**.

## What "telemetry" means here
Two simple signals: container lifecycle events (boot, clone) and per-container
east-west connection counters (C_EW), turned into alerts by a fixed-threshold
rule. No learned models, no server performance metrics.

## Status
- Stage 0 (L0): source adapters (local, simulated, mock, ANU) and mock QRNG server. Done.
- Stage A (L1): conditioning, health check, quota, cooldown, fallback router. Done.
- Stage B (L2/L3): policies P0-P3 and container model. Done.
- Stage C (L4): scenarios S1-S5, runner, metrics, CLI. Done.
- Stage D (stretch): policy P4 (priority quota, `qerb/priority.py`) and scenario S6
  tight_budget, with finite-budget plumbing and new metrics. **Done (this stage).**

## Research questions
- RQ5: addressed by comparing P4 with P3 on S6 (see "Reading P4 versus P3").

## Quick start (Windows PowerShell, venv active)
    pip install -r requirements.txt
    python -m pytest -q
    python -m qerb.cli --scenario clone_burst --policy P3
    python -m qerb.cli --scenario S6 --policy all
    python -m qerb.cli --scenario all --policy all
Outputs go to `results/` (created if missing). With `make`: `make test`, `make mock`,
`make run SCENARIO=clone_burst POLICY=P3`.

## CLI
    python -m qerb.cli --scenario <name|S1..S6|all> --policy <P0..P4|all>
        [--seed 0] [--out results] [--source simulated|mock|real]
        [--interval-s 30] [--theta-conn 50] [--t-cool-s 10] [--n-req 64]
        [--t-timeout-ms 2000] [--b-quota INT] [--reserve-pct 20]
        [--no-clone-bypass] [--trace] [--confirm-real]
Scenarios: steady_baseline (S1), boot_wave (S2), clone_burst (S3), ew_spike (S4),
upstream_degraded (S5), tight_budget (S6). Exit codes: 0 ok, 2 invalid
scenario/policy/arguments, 1 internal invariant failure.

- `--b-quota INT` sets a finite upstream byte budget for any scenario (0 is a valid
  budget, negative is rejected). Without it S1-S5 are unbounded and S6 uses 16384.
- `--reserve-pct INT` (0..100, default 20) is the share of the budget P4 reserves for clones.
- `--scenario all` is S1..S6. `--policy all` is P0..P3, plus P4 only for a scenario with a
  finite budget (S6, or any scenario when `--b-quota` is given). The default full matrix is
  S1-S5 x P0-P3 (20) plus S6 x P0-P4 (5) = 25 rows.
- P4 needs a finite budget. A single explicit scenario without one (for example
  `--scenario S1 --policy P4`) exits 2. `--scenario all --policy P4` without `--b-quota`
  runs only the scenarios that have a finite budget (S6), prints a skip note for each
  other scenario, and exits 0.
- Output file names do not include `--b-quota` or `--reserve-pct`, so runs that differ only
  in those values overwrite each other. The values are recorded in `meta`.
- `--source mock` needs `make mock` running and its bytes are not reproducible.
  `--source real` needs `ANU_API_KEY`, consumes real API quota and is refused
  without `--confirm-real`. Latency and faults are always modeled. Tests never use
  mock or real.

## Outputs
- `<scenario>__<policy>__seed<seed>.json`: meta + metrics + definitions (sorted keys, floats rounded to 6 decimals).
- `summary.csv` (matrix runs only): one flat row per (scenario, policy), stable column order; new columns are appended at the end.
- `<...>__trace.csv` with `--trace`: one row per router result (never any seed bytes); `quota_remaining_after` is the last column.
The same input gives byte-identical files. No timestamps, hostnames or paths are written.

## Scenarios (all times are multiples of 0.25 s)
- S1 steady_baseline: 20 containers, 300 s, +1..5 every 5 s. Parity expectation: with no faults every policy seeds every container and fallback_ratio is 0; policies differ in API cost and exposure.
- S2 boot_wave: 200 containers boot within [0,5), 60 s.
- S3 clone_burst: 10 parents; 100 clones in [30,32) on 8 slots; 120 s.
- S4 ew_spike: 20 containers; three spikes (t=60, 65, 90) of +2000 delivered as four +500 steps 0.25 s apart; spike 2 shares 3 containers with spike 1; 150 s.
- S5 upstream_degraded: phases by t_request: [0,60) normal; [60,90) 3000 ms (timeout); [90,120) 429; [120,150) 503; [150,180) 1500 ms; [180,240] normal; one clone every 10 s from t=20; 240 s.
- S6 tight_budget: 40 containers boot within [0,10); each grows by 20..40 every 5 s; 50 clones in [240,242) on 8 slots, each opening 1..5 connections at once and then +1..3 every 10 s; 300 s; jittered latency, no faults, so the budget is the only stressor. Default budget 16384 bytes, n_req 64, reserve 20% (3276 bytes: 204 general reseeds, and the reserve covers 51 clone reseeds). These numbers are chosen so the budget binds; they are not calibrated to any real API plan.
Event order at equal times: boot, clone, conn, tick, then insertion order.

## Policies
P0 local only; P1 fixed interval; P2 lifecycle (boot, clone); P3 lifecycle plus a traffic threshold.
**P4 = P3 requests + a reserved clone budget.** P4 emits exactly the same requests as P3. The
difference is entirely in `PriorityQuotaGuard` (the router's quota under P4): a clone request may
spend the whole remaining budget; boot, tick and traffic requests may spend only while the remaining
budget stays at or above `reserve_bytes = b_quota * reserve_pct // 100`. A refused request falls back
to the local source immediately (reason `quota`); nothing is queued or retried. The runner tells the
guard each request's kind right before the router call and resets it afterwards.

## Reading P4 versus P3 (RQ5)
Two measures have to be read together for clone protection:
- `clone_hybrid_closure_ratio`: the share of clone children whose window was closed by a hybrid
  (mixed) seed. Closures by `fallback:local` or `local`, and unclosed clones, do not count.
- `tvuln_degraded`: how many windows were closed by a degraded local seed.

**T_vuln alone is misleading under a binding budget.** A quota fallback closes the window at once,
with T_vuln = 0, but only with a degraded local seed. A policy can therefore show a perfect T_vuln
while protecting no clone with fresh upstream entropy.

The cost of the reservation is the bytes withheld from boot, tick and traffic reseeds. The primary
measure is the difference in `charged_bytes_nonclone` between P3 and P4. `quota_fallback_traffic` and
`quota_fallback_tick` are secondary: they count attempts and depend on when the budget runs out. In S6
both P3 and P4 exhaust the budget early, so those counts can be close.

Example run (seed 0, simulated source, default S6 parameters; one run, not a guaranteed result):

| policy | quota exhausted at (s) | charged_bytes_nonclone | quota_fallback_traffic | tvuln_max (s) | tvuln_degraded | clone_hybrid_closure_ratio |
|---|---|---|---|---|---|---|
| P1 | 190.0 | 16384 | 0 (tick: 244) | 15.75 | 50 | 0.0 |
| P2 | none | 2560 | 0 | 0.116 | 0 | 1.0 |
| P3 | 70.0 | 16384 | 871 | 0.0 | 50 | 0.0 |
| P4 | 55.0 | 13056 | 923 | 0.116 | 0 | 1.0 |

In this run P3 shows `tvuln_max` 0.0 with all 50 windows degraded, while P4 closes all 50 with hybrid
seeds and charges 3328 fewer non-clone bytes (16384 vs 13056). P2 never hits the budget here because it
reseeds only on boot and clone. With `--reserve-pct 0`, P4 reproduces P3's numbers exactly.

## CAVEATS (also written into every JSON meta)
- T_cool is per-container: a new clone child or booted container has no earlier admitted attempt, so T_cool does not limit boot waves (S2) or clone storms (S3).
- Quota is unbounded in S1-S5, so nothing limits those storms; only B_quota can (S6, or --b-quota).
- P0 exposure grows because P0 never reseeds on traffic.
- The suppressed count counts ATTEMPTS, not bursts; it is inflated under P3 because a suppressed traffic request is re-requested on every later on_connections call.
- The router's CooldownGuard is the single authority for "last admitted".
- Clone exposure is a proxy for connections during T_vuln, not an attack measurement.
- Only the simulated source is reproducible, and it is not quantum.
- P4 enforces priority by refusing non-clone requests, which fall back to local immediately.
- A refused request still uses up its cooldown admission. The cooldown is per container id, so this only delays that same container's later requests. It never affects a clone child, which has a new id (and no earlier admission) even when its parent's cooldown is active.
- S6 budget numbers are defaults chosen so the budget binds and are not calibrated to any real API plan.
- In S6 the budget is what finally limits a clone storm (T_cool never does, it is per container).

## Metric definitions
- admitted = sum(seeds_by_tag); suppressed = L1Metrics.suppressed; requests_total = admitted + suppressed.
- fallback_ratio = fallback_total / admitted (null if admitted == 0). fallback_by_kind counts fallback:local seeds per request kind (boot, clone, tick, traffic).
- Bytes (never merged): ext_bytes_by_tag (exact tags), discarded_bytes, real_quantum_bytes (via mixer.real_quantum_bytes), quota_debited_total, attempted_upstream_bytes = api_calls * n_req, effective_hybrid_bytes = 32 * mixed_seeds, bytes_per_admitted_reseed = quota_debited_total / admitted.
- upstream_efficiency_ratio = mixed_seeds / api_calls (null if api_calls == 0).
- Latency (virtual ms, nearest rank): all non-suppressed results, and upstream-attempted only (excludes tag local and reason quota). P0 is all zeros.
- T_vuln = t_complete - t_clone of the first reseeded result after a clone (a fallback:local seed closes the window, flagged degraded); count, p50/p95/p99, max, sum, degraded count, counts by tag, clones_unclosed.
- Clone exposure (runner-side proxy): per clone child, connection deltas with t_clone <= t < t_reseed (to end of run if unclosed); fleet total, max, number of clones with a value > 0.
- Exposure: peak per-container unreseeded EW, fleet total and max at the end, ew_exposure_integral (connection-seconds; piecewise constant, sampled after each event; reseed effect applied at t_request), containers_never_seeded.
- Budget block (`metrics.budget`): `b_quota` (null if unbounded); `reserve_pct` (configured value; only P4 uses it); `reserve_bytes` (`b_quota * reserve_pct // 100` under P4, null otherwise); `quota_remaining_end` (null if unbounded); `budget_utilization = quota_debited_total / b_quota` (null if unbounded or `b_quota == 0`); `quota_exhausted_t` = t_request of the first trace row with fallback reason `quota` (null if none); `quota_fallback_by_kind` and `charged_bytes_by_kind` (all four kinds always present, from the trace); `charged_bytes_clone` and `charged_bytes_nonclone`.
- Clone protection (`metrics.clone_protection`): `clone_hybrid_closure_ratio` = TVulnRecords tagged `real+local`, `mock+local` or `simulated+local` divided by clone children (closed plus unclosed); null if there are no clone children. P0 yields 0.0 because it never uses upstream. A T_vuln of 0 from a quota fallback is not safe: it is a degraded local seed.
- Runner invariants (checked every run) include: charged bytes in the trace sum to quota_debited_total; with a finite budget, quota_debited_total <= b_quota and quota_remaining_end == b_quota - quota_debited_total; quota fallbacks charge 0 bytes and 0 latency; quota_remaining_after never increases; under P4 a general request never leaves less than reserve_bytes remaining, and non-clone charged bytes never exceed b_quota - reserve_bytes.
- `schema_version` is "2" (append-only change from "1").
