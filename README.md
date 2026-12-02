# QERB: Quantum Entropy Reseeding Benchmark

**A deterministic, rule-based benchmark that compares *fixed-interval* and *event-driven* entropy reseeding for ephemeral containers, under modeled upstream conditions (latency, rate limiting, outages).**

No AI. No machine learning. No server performance telemetry. Every rule is a fixed, explainable, deterministic rule, and every run is reproducible byte for byte.

---

## Table of Contents

1. [Read this first: what QERB does and does not claim](#1-read-this-first-what-qerb-does-and-does-not-claim)
2. [The problem in plain words](#2-the-problem-in-plain-words)
3. [Core concepts and vocabulary](#3-core-concepts-and-vocabulary)
4. [Architecture overview (L0 to L4)](#4-architecture-overview-l0-to-l4)
5. [Layer-by-layer reference](#5-layer-by-layer-reference)
   - [L0: Entropy source adapters](#layer-l0-entropy-source-adapters)
   - [L1: Middleware (clock, guards, mixer, router)](#layer-l1-middleware-clock-guards-mixer-router)
   - [L2: Reseeding policies P0 to P3](#layer-l2-reseeding-policies-p0-to-p3)
   - [L3: Container model and T_vuln tracking](#layer-l3-container-model-and-t_vuln-tracking)
   - [L4: Scenarios, runner, metrics, CLI](#layer-l4-scenarios-runner-metrics-cli)
6. [Quick start](#6-quick-start)
7. [CLI reference](#7-cli-reference)
8. [Outputs and how to read them](#8-outputs-and-how-to-read-them)
9. [Metric definitions](#9-metric-definitions)
10. [Determinism and reproducibility](#10-determinism-and-reproducibility)
11. [Testing](#11-testing)
12. [Project structure](#12-project-structure)
13. [Design decisions and known caveats](#13-design-decisions-and-known-caveats)
14. [Roadmap (stretch work, not implemented)](#14-roadmap-stretch-work-not-implemented)
15. [Research background and references](#15-research-background-and-references)
16. [Security notes](#16-security-notes)
17. [Contributing and license](#17-contributing-and-license)

---

## 1. Read this first: what QERB does and does not claim

In healthy, fault-free conditions, QRNG-assisted seeding is treated as **statistically equal** to a strong classical source such as `os.urandom`. This is the project's stated framing, drawn from the literature and **not independently verified here**.

QERB therefore **never claims stronger randomness.** Instead it measures the *operational* trade-offs of different reseeding strategies:

| What QERB measures | Why it matters |
| :--- | :--- |
| **API byte budget** | External entropy APIs are metered and rate limited. |
| **Tail latency (p50/p95/p99)** | Slow upstream calls hurt container startup and cloning. |
| **Clone-to-reseed exposure window (`T_vuln`)** | A cloned container may share RNG state with its parent until it is reseeded. |
| **Unreseeded east-west exposure** | How much internal traffic a container handles on a stale seed. |
| **Fallback ratio** | How often the system had to fall back to local entropy. |
| **Survival under `429` and `503`** | Whether containers keep running when the upstream is throttled or down. |

Every output JSON file repeats this framing in its `meta` section so results can never be quoted out of context.

---

## 2. The problem in plain words

Containers are cheap, short-lived, and often cloned or checkpointed (for example with CRIU). A random number generator that lives in user space (a DRBG or an application-level pool) can end up with **identical state in a parent and its clone**. Until the clone is reseeded, both can produce the same "random" output. This is a well-documented class of problem (snapshot and VM-clone RNG reuse).

A natural fix is to reseed from an external entropy service, such as a quantum random number generator (QRNG) delivered over an API. But external services have real costs:

- They have **quotas** and **rate limits** (`429`).
- They can be **slow** or **offline** (`503`, timeouts).
- A naive "reseed everything every N seconds" policy wastes budget, while a naive "reseed on every event" policy can **DDoS the upstream** during a boot wave or clone storm.

QERB asks: **which deterministic reseeding policy gives the best balance of low exposure, low API cost, and graceful degradation?** It answers by simulating thousands of container events against a modeled upstream and reporting reproducible metrics.

---

## 3. Core concepts and vocabulary

| Term | Meaning |
| :--- | :--- |
| **Reseed** | Producing a fresh 32-byte seed for a container. |
| **Boot** | A brand-new container appears (never seeded). |
| **Clone** | A child container is created from a parent (metadata-only in the model; no seed bytes are copied). |
| **C_EW** | Cumulative per-container count of east-west (internal service-to-service) connections. |
| **Unreseeded EW** | `C_EW(now) - C_EW(at last reseed)`: connections handled since the last reseed. |
| **T_vuln** | Clone-to-reseed exposure window: `t_complete(first reseed after clone) - t_clone`. |
| **T_cool** | Per-container cooldown: minimum time between admitted reseed attempts. |
| **B_quota** | Global upstream byte budget (unbounded in S1 to S5). |
| **T_timeout** | Maximum modeled upstream latency before the request is abandoned and a local fallback is used. |
| **n_req** | Bytes requested from the upstream per reseed, an integer in `[32, 1024]`. |
| **Provenance tag** | Immutable label saying where entropy came from (see below). |
| **Virtual time** | A deterministic simulation clock. The wall clock is never read in the benchmark core. |
| **Suppressed** | A request blocked by the cooldown. This is **not** a fallback. |
| **Fallback** | The upstream failed or was skipped; a locally conditioned seed was used instead. |

### Provenance tags

Every seed and every entropy block carries one of exactly these tags:

| Tag | Meaning |
| :--- | :--- |
| `real` | Raw bytes from the ANU Quantum Numbers API (source level) |
| `mock` | Raw bytes from the mock QRNG server (source level) |
| `simulated` | Raw bytes from the seeded NumPy stand-in (source level, **not quantum**) |
| `local` | OS entropy (`os.urandom`) |
| `real+local` | `real` bytes XOR-mixed with local bytes and hashed |
| `mock+local` | `mock` bytes mixed the same way |
| `simulated+local` | `simulated` bytes mixed the same way |
| `fallback:local` | Upstream failed; seed derived from local bytes only (flagged **degraded**) |

Unknown tags are rejected with an error. Simulated, mock, and fallback bytes are **never** counted as real quantum entropy; only `real` and `real+local` count, through a single accessor (`mixer.real_quantum_bytes`).

### The seed formula

External bytes are **never used raw**. They are always combined with local OS entropy and hashed:

```
payload = E_ext XOR E_loc                         (equal lengths, n_req bytes)
seed    = SHA-256( enc_cid || len4(payload) || payload || enc_ts )     -> 32 bytes

enc_cid = 4-byte big-endian length, then the UTF-8 container id
len4    = 4-byte big-endian payload length
enc_ts  = 8-byte big-endian IEEE-754 double of the virtual timestamp
```

Every field is length-prefixed or fixed width, so the hash input parses unambiguously. On the pure fallback path, `payload = E_loc` (32 local bytes).

**Security intuition:** if the two inputs are independent, the conditioned seed is at least as unpredictable as the stronger of the two, so mixing can never push security below the classical `os.urandom` baseline.

---

## 4. Architecture overview (L0 to L4)

QERB is organized as five layers. Data flows upward as *tagged entropy*, decisions flow downward as *reseed requests*, and metrics flow to the top for reporting.

```text
=====================================================================================
        INPUT: Workload scenarios S1..S5 (deterministic, seed-derived)
   [boot, clone events] + [east-west connection counters C_EW] + [upstream model:
        modeled latency, 429 throttle phases, 503 outage phases]
=====================================================================================
                                        |
                                        v
+-----------------------------------------------------------------------------------+
| L4  Experiment runner, metrics, exporters, CLI                                    |
|     scenarios.py  runner.py  metrics.py  cli.py                                   |
|     - one deterministic event loop per run; the ONLY code that advances the clock |
|     - computes metrics, checks invariants, writes JSON / CSV                      |
+-----------------------------------------------------------------------------------+
        |  events (boot / clone / conn / tick)             ^  results, T_vuln records
        v                                                  |
+-----------------------------------------------------------------------------------+
| L3  Container model and reseed state tracker                      containers.py   |
|     - per-container state, clone lineage, last_reseed_ts, C_EW history            |
|     - T_vuln records, unreseeded-EW exposure getters                              |
|     - bookkeeping only: never calls a source, never advances the clock            |
+-----------------------------------------------------------------------------------+
        ^  registry (read-only for policies)                |  apply_result(...)
        |                                                   v
+-----------------------------------------------------------------------------------+
| L2  Deterministic reseeding policies P0..P3 (zero ML)             policies.py     |
|     - P0 classical baseline   - P1 fixed interval                                 |
|     - P2 lifecycle (boot/clone)  - P3 lifecycle + traffic threshold               |
|     - policies only DECIDE: they return lists of ReseedRequest                    |
+-----------------------------------------------------------------------------------+
        |  ReseedRequest(container, kind, n_req, use_local)
        v
+-----------------------------------------------------------------------------------+
| L1  Conditioning, health check, quota, cooldown, fallback         clock.py        |
|                                                                   guards.py       |
|     CooldownGuard (T_cool)   QuotaGuard (B_quota)                 mixer.py        |
|     HealthValidator (NIST 800-90B RCT, cutoff 4)                  router.py       |
|     HybridMixer  SHA-256((E_ext XOR E_loc) || cid || ts)                          |
|     FallbackRouter: timeout / 429 / 503 / error / health / quota -> local         |
|     VirtualClock + ModeledSource (modeled latency and faults)                     |
+-----------------------------------------------------------------------------------+
        |  raw tagged Block(data, tag, ts, latency)
        v
+-----------------------------------------------------------------------------------+
| L0  Entropy source adapters                                       sources.py      |
|     LocalSource ("local")          os.urandom                                     |
|     SimulatedSource ("simulated")  seeded NumPy stand-in for measuring |+> qubits |
|     MockQRNGSource ("mock")        FastAPI server on :8008 (mock_qrng/server.py)  |
|     ANUSource ("real")             ANU Quantum Numbers API (chunked to <=1024)    |
+-----------------------------------------------------------------------------------+
                                        |
                                        v
=====================================================================================
   OUTPUT: <scenario>__<policy>__seed<N>.json, summary.csv, optional trace CSV
=====================================================================================
```

### What happens on one reseed request

```mermaid
flowchart TD
    A[Policy emits ReseedRequest] --> B{Cooldown admits?}
    B -- no --> S[Result: suppressed_cooldown<br/>not a fallback, no seed]
    B -- yes --> C{Local source P0?}
    C -- yes --> L[Raw local seed, tag local<br/>no quota, no latency]
    C -- no --> D{Quota can afford n_req?}
    D -- no --> F1[Fallback: quota]
    D -- yes --> E[Modeled upstream fetch]
    E --> G{Latency greater than T_timeout?}
    G -- yes --> F2[Fallback: timeout<br/>block discarded, 0 bytes charged]
    G -- no --> H{Upstream error?}
    H -- 429 --> F3[Fallback: throttled]
    H -- 503 --> F4[Fallback: unavailable]
    H -- other --> F5[Fallback: source_error]
    H -- no --> I[Debit quota n_req]
    I --> J{RCT health check passes?}
    J -- no --> F6[Fallback: health<br/>bytes charged and discarded]
    J -- yes --> K[Mix with local entropy<br/>tag base+local]
```

All fallbacks produce a `fallback:local` seed immediately. There are **no retries, no sleeps, and no waiting loops**; a container never stalls on the upstream.

---

## 5. Layer-by-layer reference

### Layer L0: Entropy source adapters

File: `qerb/sources.py` (plus `mock_qrng/server.py`)

Every adapter implements `async get_bytes(n) -> Block` and stamps the block with its source tag.

| Adapter | Tag | Description |
| :--- | :--- | :--- |
| `LocalSource` | `local` | `os.urandom`. The classical baseline. |
| `SimulatedSource(seed)` | `simulated` | Seeded NumPy generator standing in for measuring `\|+>` qubits. **Not quantum.** Reproducible. Used for all default runs and tests. |
| `MockQRNGSource` | `mock` | HTTP client for the bundled FastAPI mock server. Bytes are not reproducible. |
| `ANUSource` | `real` | Client for the ANU Quantum Numbers API. Needs `ANU_API_KEY`. Requests are chunked to at most 1024 items. Endpoint details are a best reading of ANU's public docs, so check them before relying on this adapter. |

**Errors** (all derive from `SourceError`): `UpstreamThrottled` (429 or throttle text) and `UpstreamUnavailable` (timeout, connection failure, 5xx).

**Mock QRNG server** (`mock_qrng/server.py`, port `8008`):

| Endpoint | Purpose |
| :--- | :--- |
| `GET /bytes?n=<1..4096>` | Returns `{"data": <hex>, "n": n}`, or `429` / `503` depending on mode. |
| `POST /mode` | Body `{"mode": "normal" \| "throttled" \| "offline", "latency_ms": int}` injects faults and latency. |
| `GET /stats` | Current mode and counters (`calls`, `throttled`, `failed`). |

> Note: `Block.ts` and `Block.latency_ms` come from the real wall clock. **L1 deliberately ignores them.** The benchmark uses only virtual time and modeled latency.

### Layer L1: Middleware (clock, guards, mixer, router)

Files: `qerb/clock.py`, `qerb/guards.py`, `qerb/mixer.py`, `qerb/router.py`

**`VirtualClock`** is the deterministic simulation clock. L1 only *reads* it. Only the L4 runner ever advances it.

**`ModeledSource`** wraps any L0 source with a **modeled** latency (a number or a function of the call index) and **modeled faults** (`ok`, `throttled`, `unavailable`). On an injected fault the inner source is not called. This is how the benchmark gets reproducible latency and outage behavior even when the underlying bytes come from a real or mock source.

**`CooldownGuard(T_cool, clone_bypasses_cooldown=True)`**
- Per-container. Stores the last *admitted* attempt, including attempts that ended in fallback, so a failing upstream is not hammered.
- A blocked request is *suppressed* (not a fallback).
- **Deliberate deviation:** by default a `clone` request bypasses the cooldown so the exposure window can close quickly. The bypass **never** skips the quota. Disable it with `--no-clone-bypass`.

**`QuotaGuard(B_quota | None)`** is a global byte budget. `None` means unbounded (the case for S1 to S5).

**`HealthValidator`** applies the NIST SP 800-90B **Repetition Count Test** to *external* bytes only. With false-positive rate `alpha = 2^-20` and `H = 8` bits/byte, the cutoff is `C_RCT = 1 + ceil(20/8) = 4`: any block containing **4 or more identical consecutive bytes** fails and triggers a fallback. Empty or wrong-length blocks also fail. (The Adaptive Proportion Test is out of scope.)

**`HybridMixer`** is the only code path that turns entropy into a seed. It implements the formula in [section 3](#the-seed-formula) and guarantees external bytes are never returned or stored raw.

**`FallbackRouter`** orchestrates one request: *cooldown, quota pre-check, modeled fetch and timeout, health check, mix* or *fallback*. Fallback reasons are exactly:

| Reason | Trigger | Bytes charged to quota |
| :--- | :--- | :--- |
| `timeout` | modeled latency > `T_timeout` (exactly equal is **not** a timeout) | 0 (block discarded) |
| `throttled` | modeled `429` | 0 |
| `unavailable` | modeled `503` | 0 |
| `source_error` | other upstream error | 0 |
| `health` | RCT / length check failed | `n_req` (block was received) |
| `quota` | remaining budget < `n_req` | 0 (no upstream call made) |

On timeout, the charged latency is `T_timeout`. On a 429 or 503 it is the modeled latency. `t_complete = t_request + charged_latency`.

### Layer L2: Reseeding policies P0 to P3

File: `qerb/policies.py`

Policies **only decide**. They read the container registry and return a list of `ReseedRequest(container_id, kind, n_req, use_local)`. They never call a source or the router, never mutate the registry, never touch the clock, and do no I/O. Containers are always visited in sorted id order, so output is deterministic.

Every policy implements the same interface: `on_tick`, `on_boot`, `on_clone`, `on_connections`.

| Policy | Name | Rule | Upstream use |
| :--- | :--- | :--- | :--- |
| **P0** | Classical baseline | Reseed on `boot` and `clone` from the **local** source. Never on ticks or traffic. | None (0 external bytes, 0 latency) |
| **P1** | Fixed interval | On every tick, reseed any container that was never seeded or whose last reseed is at least `interval_s` ago (`interval_s` in `[1, 60]`). Ignores boot, clone, and traffic events. | Highest |
| **P2** | Lifecycle-driven | Reseed on `boot` and on `clone` (for the child). Also retries a clone on tick **only** for containers still `pending_clone` (a clone request suppressed by cooldown when the bypass is off). | Low |
| **P3** | Hybrid telemetry | Everything P2 does, **plus** a `traffic` reseed when `total - ew_at_last_reseed >= theta_conn`. The cooldown applies to this traffic rule. | Medium |

The traffic rule in one line:

```
ΔC_EW(c, t) = C_EW(c, t) - C_EW(c, t_last_reseed)  >=  θ_conn   ->  request "traffic" reseed
```

Cooldown configuration at run time: P0 and P1 use `T_cool = 0` (never constrained); P2 and P3 use `--t-cool-s`.

### Layer L3: Container model and T_vuln tracking

File: `qerb/containers.py`

L3 is bookkeeping only. It stores metadata (timestamps, counters, lineage). It never stores seed bytes, never calls a source, and never advances the clock.

- **`ContainerRegistry`** owns all `ContainerState` objects (plain string ids, sorted for determinism).
- **Boot** creates a fresh, never-seeded container.
- **Clone** is metadata-only: the child inherits the parent's `last_reseed_ts` (snapshot semantics), starts with `pending_clone = True`, and has `C_EW = 0`.
- **`record_connections`** stores the cumulative `C_EW` total (must be a non-negative integer and never decrease) and keeps a history so the total *as of `t_request`* can be recovered when a result is applied later. Connections that arrive during the latency window of a reseed correctly remain "unreseeded".
- **`apply_result`** folds one router result into a container. Suppressed results only increment `suppressed_count`. Reseeded results update timestamps and counters, and if the container has a pending clone, close the window and emit a `TVulnRecord`.
- **`TVulnRecord`** (frozen): `container_id, t_clone, t_reseed, t_vuln_s, degraded, tag, cooldown_bypassed`.
- **Exposure getters:** `unreseeded_ew(cid)`, `fleet_unreseeded_ew()`, `max_unreseeded_ew()`.
- **`dispatch`** is a minimal test driver (not the runner).

`T_vuln` definition:

```
T_vuln(c) = result.t_complete - t_clone     for the FIRST "reseeded" result after the clone
```

A `fallback:local` seed also closes the window but is flagged **degraded**. Because `t_complete` includes modeled fetch latency, `T_vuln` includes upstream latency.

Expected bounds: under clone-triggered policies (P2, P3), `T_vuln <= min(L_fetch, T_timeout)`; under periodic P1 it is bounded by roughly the interval plus tick spacing.

### Layer L4: Scenarios, runner, metrics, CLI

Files: `qerb/scenarios.py`, `qerb/runner.py`, `qerb/metrics.py`, `qerb/cli.py`

**Scenarios** are immutable, seed-determined lists of events plus an `UpstreamModel`. They depend only on `(scenario, seed, params)`, **never on the policy**, so every policy faces the identical workload.

**Grid rule:** every event time, phase boundary, duration, and `tick_s` is a multiple of **0.25 s** (exactly representable in binary floating point). Seed-derived "jitter" is a seed-derived 0.25 s slot, never a free float. All randomness comes from a tiny integer-only **SplitMix64** PRNG (no `random`, no NumPy, no wall clock in the scenario code).

**Event order at equal times:** `boot`, then `clone`, then `conn`, then `tick`, then insertion order.

**Upstream model:** a seed-derived latency table (integer ms in `[40, 120]`, one entry per 0.25 s slot) plus phases that can override latency or inject faults. A request's phase is decided by its **`t_request` only**.

#### Scenarios

| ID | Name | Description | Duration |
| :--- | :--- | :--- | :--- |
| **S1** | `steady_baseline` | 20 containers boot in `[0,10)`; every 5 s each gets +1..5 connections. No faults. Parity expectation: with no faults every policy seeds every container and `fallback_ratio = 0`; policies differ only in API cost and exposure. | 300 s |
| **S2** | `boot_wave` | 200 containers boot within `[0,5)`; +1..3 connections every 10 s. | 60 s |
| **S3** | `clone_burst` | 10 parents boot at t=0; 100 clones created in `[30,32)` on 8 slots; each child opens 1..5 connections at its clone time. | 120 s |
| **S4** | `ew_spike` | 20 containers; three spikes at t=60, 65, 90 of +2000 connections each (delivered as four +500 steps 0.25 s apart) on 5 containers; spike 2 shares 3 containers with spike 1 to exercise the cooldown. | 150 s |
| **S5** | `upstream_degraded` | Phases by `t_request`: `[0,60)` normal; `[60,90)` 3000 ms (timeout); `[90,120)` 429; `[120,150)` 503; `[150,180)` 1500 ms (slow but under timeout); `[180,240]` normal. One clone every 10 s from t=20. | 240 s |

#### Runner (`runner.py`)

One deterministic event loop per run. It is **the only place that advances the `VirtualClock`**. For each event it updates the registry first, then calls the policy hook, then processes each request: pick the source, look up container state, call `router.request`, `apply_result` for **every** result (including suppressed ones), and record a trace row and any `TVulnRecord`.

After the run it computes metrics and checks invariants (for example: quota debited equals accepted plus discarded bytes; `api_calls` matches modeled calls; P0 never touched upstream; trace length equals admitted plus suppressed). A violation raises an `InvariantError` (CLI exit code `1`).

#### Metrics and CLI

`metrics.py` holds pure functions over in-memory run data plus JSON/CSV export. `cli.py` is the command-line front end. See [sections 7 to 9](#7-cli-reference).

---

## 6. Quick start

### Requirements

- Python **3.11** (matches the Dockerfile)
- Dependencies pinned in `requirements.txt`: `fastapi`, `uvicorn`, `httpx`, `numpy`, `pytest`

### Install

**Windows PowerShell** (virtual environment active):

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

**macOS / Linux:**

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### Run the tests

```bash
python -m pytest -q
```

### Run a benchmark

```bash
# One scenario, one policy
python -m qerb.cli --scenario clone_burst --policy P3

# The full matrix: 5 scenarios x 4 policies, plus summary.csv
python -m qerb.cli --scenario all --policy all

# Add per-request trace CSVs
python -m qerb.cli --scenario S3 --policy all --trace
```

Results are written to `results/` (created if missing).

### With `make`

```bash
make test                                   # run the test suite
make mock                                   # start the mock QRNG on :8008
make run SCENARIO=clone_burst POLICY=P3     # run one benchmark
```

### Mock QRNG server (optional)

Only needed for `--source mock`:

```bash
make mock                                   # uvicorn mock_qrng.server:app --port 8008
# or
docker compose up --build                   # builds ./mock_qrng and exposes :8008
```

Inject faults manually:

```bash
curl -X POST localhost:8008/mode -H "Content-Type: application/json" \
     -d '{"mode":"throttled","latency_ms":0}'
curl localhost:8008/stats
```

> Tests **never** use the mock or real source. Default benchmark runs use the reproducible `simulated` source.

---

## 7. CLI reference

```text
python -m qerb.cli --scenario <name|S1..S5|all> --policy <P0..P3|all>
    [--seed 0] [--out results] [--source simulated|mock|real]
    [--interval-s 30] [--theta-conn 50] [--t-cool-s 10] [--n-req 64]
    [--t-timeout-ms 2000] [--no-clone-bypass] [--trace] [--confirm-real]
```

| Option | Default | Meaning |
| :--- | :--- | :--- |
| `--scenario` | required | `steady_baseline` (S1), `boot_wave` (S2), `clone_burst` (S3), `ew_spike` (S4), `upstream_degraded` (S5), or `all`. Names and IDs are case-insensitive. |
| `--policy` | required | `P0`, `P1`, `P2`, `P3`, or `all`. |
| `--seed` | `0` | Seed for the scenario and the simulated source. Must be `>= 0`. |
| `--out` | `results` | Output directory. |
| `--source` | `simulated` | Entropy bytes source: `simulated`, `mock`, or `real`. Latency and faults are **always modeled**. |
| `--interval-s` | `30` | P1 reseed interval, in `[1, 60]` seconds. |
| `--theta-conn` | `50` | P3 connection-delta threshold (integer `>= 1`). |
| `--t-cool-s` | `10` | Per-container cooldown for P2 and P3 (seconds). |
| `--n-req` | `64` | Bytes requested per reseed, in `[32, 1024]`. |
| `--t-timeout-ms` | `2000` | Modeled upstream timeout. |
| `--no-clone-bypass` | off | Make `clone` requests obey the cooldown too. |
| `--trace` | off | Also write a per-request trace CSV. |
| `--confirm-real` | off | Required with `--source real` (it consumes real API quota). |

**Exit codes:** `0` success. `2` invalid scenario, policy, or argument (this includes the stretch items `S6` and `P4`, and nothing is written). `1` internal invariant failure.

`--source mock` needs the mock server running, and its bytes are not reproducible. `--source real` needs the `ANU_API_KEY` environment variable and is refused without `--confirm-real`.

---

## 8. Outputs and how to read them

All files go to `--out`. **The same input gives byte-identical files.** No timestamps, hostnames, paths, or seed bytes are ever written.

| File | When | Contents |
| :--- | :--- | :--- |
| `<scenario>__<policy>__seed<N>.json` | every run | `definitions`, `meta`, `metrics` (sorted keys, floats rounded to 6 decimals). |
| `summary.csv` | matrix runs (`all`) | One flat row per (scenario, policy), stable column order. |
| `<scenario>__<policy>__seed<N>__trace.csv` | with `--trace` | One row per router result: `t_request, t_complete, container_id, kind, status, tag, degraded, fallback_reason, cooldown_bypassed, ext_bytes_charged, charged_latency_ms`. **Never any seed bytes.** |

Example file name: `clone_burst__P3__seed0.json`.

### The JSON `meta` section

Records everything needed to interpret a result: schema version, scenario and policy, seed, source, the full parameter set (including `clone_bypasses_cooldown` and `quota: "unbounded"`), scenario info (for example S4's spike containers), the **framing statement**, `quantum_entropy_used` (true only if real quantum bytes were consumed), and the **caveats list**.

### The JSON `metrics` section

Groups: `requests`, `seeds_by_tag`, `upstream`, `bytes`, `latency_ms`, `t_vuln`, `clone_exposure`, `exposure`. See the next section for definitions.

---

## 9. Metric definitions

Definitions are also embedded in every JSON file under `definitions`.

### Requests

| Metric | Definition |
| :--- | :--- |
| `admitted` | `sum(seeds_by_tag)`: requests that produced a seed (including `fallback:local`). |
| `suppressed` | Cooldown-blocked **attempts** (not fallbacks). |
| `requests_total` | `admitted + suppressed`. |
| `fallback_ratio` | `fallback_total / admitted` (`null` if `admitted == 0`). |
| `fallback_by_kind` | `fallback:local` seeds per request kind (`boot`, `clone`, `tick`, `traffic`). |
| `cooldown_bypassed` | Requests admitted only because of the clone bypass. |

### Bytes (never merged)

| Metric | Definition |
| :--- | :--- |
| `ext_bytes_by_tag` | Accepted external bytes per exact compound tag. |
| `discarded_bytes` | Bytes received but discarded after failing the health check. |
| `real_quantum_bytes` | Bytes tagged `real` or `real+local`. |
| `quota_debited_total` | Bytes actually debited from the quota (accepted plus health-fault blocks). |
| `attempted_upstream_bytes` | `api_calls * n_req`, including calls that charged 0. |
| `effective_hybrid_bytes` | `32 * mixed_seeds`: conditioned seed bytes produced from upstream. |
| `bytes_per_admitted_reseed` | `quota_debited_total / admitted` (`null` if `admitted == 0`). |
| `upstream_efficiency_ratio` | `mixed_seeds / api_calls` (`null` if `api_calls == 0`). |

Invariant: `effective_hybrid_bytes <= quota_debited_total <= attempted_upstream_bytes`.

### Latency (virtual milliseconds, nearest-rank percentiles)

- `latency_ms.all`: all non-suppressed results. P0 is all zeros.
- `latency_ms.upstream_attempted`: excludes tag `local` and fallback reason `quota`.

### T_vuln

`count`, `p50`, `p95`, `p99`, `max`, `sum`, `count_degraded`, `by_tag`, `clones_unclosed` (clone children still pending at the end of the run), and `clone_children`.

### Clone exposure (runner-side proxy)

Per clone child: the sum of connection deltas with `t_clone <= t < t_reseed` (to the end of the run if unclosed). Reported as fleet total, maximum, and the number of clones with a value above zero.

### Exposure

| Metric | Definition |
| :--- | :--- |
| `peak_unreseeded_ew` | Maximum over the run of one container's unreseeded EW, sampled after each connection update. |
| `fleet_unreseeded_ew_end` / `fleet_max_unreseeded_ew_end` | Fleet total and per-container maximum at the end of the run. |
| `ew_exposure_integral` | Fleet unreseeded EW integrated over virtual time (connection-seconds), piecewise constant, sampled after each event. A reseed's effect is applied at `t_request`. |
| `containers_never_seeded` | Containers with `reseed_count == 0` at the end. |

---

## 10. Determinism and reproducibility

QERB is designed so that **two runs with the same inputs produce identical bytes on disk.** This is enforced, not just hoped for:

- **Virtual clock.** The router, mixer, guards, containers, policies, scenarios, metrics, and CLI never read the wall clock or advance the clock (verified by tests). Only `runner.py` advances time.
- **Modeled latency and faults.** Upstream behavior is a pure function of virtual time (`t_request`), not of real network conditions.
- **Seeded everything.** Scenarios use integer-only SplitMix64 with independent sub-streams per purpose. The `simulated` source is a seeded NumPy generator.
- **Grid rule.** All times are multiples of 0.25 s, so arithmetic is exact.
- **Sorted iteration.** Containers are always visited in sorted id order. JSON keys are sorted. CSV columns have a stable order.
- **No environmental leakage.** Outputs contain no paths, hostnames, or timestamps.

Only the `simulated` source is reproducible. It is a classical stand-in, **not** quantum. `mock` and `real` bytes are not reproducible, though the modeled latency and faults still are.

---

## 11. Testing

```bash
python -m pytest -q
```

| Test file | Layer | What it checks |
| :--- | :--- | :--- |
| `test_sources.py` | L0 | Tags, mock server modes (normal, 429, 503), ANU key requirement, chunking, error mapping. |
| `test_l1.py`, `test_l1_seed.py` | L1 | Exact seed formula, length-prefixed encoding, "never raw", fallback conditioning. |
| `test_l1_units.py` | L1 | Virtual clock, modeled source, tag allow-list, RCT cutoff and health rules, cooldown, quota, `n_req` bounds. |
| `test_l1_router.py` | L1 | Router behavior: every fault falls back once with no retry, modeled timeout semantics, suppression is not a fallback, clone bypass, quota never bypassed, byte accounting, no wall-clock reads, scope guards. |
| `test_l2_policies.py` | L2 | Policies only decide and never mutate, P0 to P3 behavior, threshold boundaries, anti-storm cooldown, pending-clone retry, `T_vuln` bounds, no fetch machinery in `policies.py`. |
| `test_l3_containers.py` | L3 | Clone semantics, connection rules, `apply_result` consistency, exposure getters, no seed bytes stored, dispatch. |
| `test_l4_scenarios.py` | L4 | S1 to S5 definitions, grid rule, event ordering, SplitMix64 reference value, seed determinism, latency table. |
| `test_l4_runner.py` | L4 | Full 5x4 matrix passes all invariants, clock equals event time, determinism, S1 parity, S3 clone windows, S4 anti-storm, S5 phases, no retries, scope (no P4, no S6, no ML imports). |
| `test_l4_metrics.py` | L4 | Percentiles, null handling, byte relations, stable JSON/CSV, no seed bytes in outputs. |
| `test_l4_cli.py` | L4 | In-process `main([...])`, output files, rejections with exit code 2 that write nothing, byte-identical reruns, Makefile targets. |

Shared helpers: `helpers.py` (`PatternSource`, `make_router`), `world.py` (a tiny L2/L3 test harness), `l4util.py` (cached runs).

Tests never contact a real or mock server.

---

## 12. Project structure

```text
qerb/                               <- repository root
├── qerb/                           the benchmark package
│   ├── __init__.py
│   ├── sources.py                  L0  entropy source adapters
│   ├── clock.py                    L1  VirtualClock, ModeledSource
│   ├── guards.py                   L1  CooldownGuard, QuotaGuard, request kinds, n_req validation
│   ├── mixer.py                    L1  provenance tags, HealthValidator (RCT), HybridMixer
│   ├── router.py                   L1  FallbackRouter, ReseedResult, L1Metrics, percentile
│   ├── policies.py                 L2  P0, P1, P2, P3
│   ├── containers.py               L3  ContainerRegistry, TVulnRecord, dispatch
│   ├── scenarios.py                L4  S1..S5 builders, events, upstream model, SplitMix64
│   ├── runner.py                   L4  event loop, RunConfig, invariants
│   ├── metrics.py                  L4  metric computation, JSON/CSV export
│   └── cli.py                      L4  command-line interface
├── mock_qrng/
│   ├── __init__.py
│   ├── server.py                   mock QRNG (FastAPI) with fault injection
│   └── Dockerfile
├── tests/
│   ├── __init__.py
│   ├── helpers.py  world.py  l4util.py
│   └── test_*.py
├── conftest.py                     makes the repo root importable for plain `pytest`
├── docker-compose.yml              runs the mock QRNG on :8008
├── makefile                        targets: mock, test, run
├── requirements.txt
├── qerb_architecture_and_improvements.md   literature mapping and design rationale
└── README.md
```

---

## 13. Design decisions and known caveats

These are written into every JSON `meta.caveats` so they travel with the data.

1. **T_cool is per-container.** A new clone child or newly booted container has no earlier admitted attempt, so `T_cool` does **not** limit boot waves (S2) or clone storms (S3).
2. **Quota is unbounded in S1 to S5.** Nothing limits those storms; only `B_quota` could (stretch scenario S6, not implemented).
3. **Clone bypass is a deliberate deviation.** By default `clone` requests are admitted even inside the cooldown, to close `T_vuln` quickly. The consequence is that, with an unbounded quota, a clone storm is limited by nothing. The bypass never skips the quota. Use `--no-clone-bypass` to compare.
4. **P0 exposure grows** because P0 never reseeds on traffic.
5. **The suppressed count counts attempts, not bursts.** It is inflated under P3 because a suppressed traffic request is re-requested on every later `on_connections` call.
6. **The router's `CooldownGuard` is the single authority** for "last admitted".
7. **Clone exposure is a proxy** for connections during `T_vuln`, not an attack measurement.
8. **Only the simulated source is reproducible**, and it is not quantum.
9. **Failed attempts still start the cooldown**, so a down upstream is not hammered.
10. **Exposure integral approximation:** sampled after each event and held constant until the next; a reseed's effect is applied at `t_request`, not `t_complete`.
11. **Scope boundaries.** QERB targets *runtime* burst, clone, and quota dynamics. It does not address raw boot-time entropy starvation (a separate problem studied in the literature). Only the Repetition Count Test is implemented from NIST SP 800-90B.

### Operating bounds at a glance

| Parameter | Bound |
| :--- | :--- |
| `n_req` | integer in `[32, 1024]` (ANU chunk limit) |
| Fixed interval `interval_s` | `[1, 60]` seconds |
| `theta_conn` | integer `>= 1` |
| RCT cutoff | 4 (`alpha = 2^-20`, `H = 8`) |
| Event times, durations, `tick_s` | multiples of 0.25 s |
| Modeled latency table | integer ms in `[40, 120]` |

---

## 14. Roadmap (stretch work, not implemented)

**Stage D (stretch):**

- **P4: priority-quota policy.** Reserve a low share of the budget (under 20%) strictly for `clone` events.
- **S6: tight byte budget.** Cap `B_quota` (for example 64 KB) to test how policies behave when the budget runs out.

Both are rejected by the CLI today with exit code `2` and the message "stretch, not implemented yet". Tests assert that no `P4` or `S6` code exists in the package. If these are skipped, the associated research question (RQ5) should be dropped from any report.

Stages completed so far:

| Stage | Layer | Status |
| :--- | :--- | :--- |
| 0 | L0 source adapters and mock server | Done |
| A | L1 conditioning, health check, quota, cooldown, fallback router | Done |
| B | L2 policies P0 to P3 and L3 container model | Done |
| C | L4 scenarios S1 to S5, runner, metrics, CLI | Done |
| D | P4 and S6 (stretch) | Not implemented |

---

## 15. Research background and references

QERB's design draws on the following work and standards (see `qerb_architecture_and_improvements.md` for the full mapping):

| Reference | How it informs QERB |
| :--- | :--- |
| Vassilev and Staples (2016), *IEEE Computer*: Entropy-as-a-Service | Validates the external-source layer and per-block latency and timestamp logging. |
| Ristenpart and Yilek (2010), *NDSS*; Everspaugh et al. (2014), *IEEE S&P*: snapshot and clone RNG state reuse | Motivates `T_vuln` as a primary metric and `clone` as a priority trigger. |
| Huang et al. (2021), *npj Quantum Information*; Fortanix DSM | Multi-source XOR mixing and external plus internal DRBG mixing; motivates the hybrid mixer. |
| Blanco-Romero et al. (2026), arXiv:2603.10274; E-Boot (2020) | Constrained QEaaS delivery and boot starvation; clarifies QERB's scope boundary. |
| Silva and Santos (2026), arXiv:2609.05092 | Baseline methodology: compare against a strong classical control (P0), include correlated clone and restart bursts, focus on operational trade-offs. |
| NIST SP 800-90A / 90B / 90C | DRBG reseeding, min-entropy, continuous health tests (RCT), and conditioning. |

> Please verify each citation (authors, year, venue, identifiers) against the original sources before citing this project in academic work.

**Minimum-entropy bound used for the conditioning argument** (NIST SP 800-90B / 90C):

```
H∞ = -log2(p_max)            in [0, 8] bits/byte
H∞(S_reseed) >= max( H∞(E_ext), H∞(E_loc) )     under source independence
```

---

## 16. Security notes

- **This is a benchmark and simulation, not a production entropy library.** Do not use its seeds to protect real secrets.
- **Never commit your `ANU_API_KEY`.** Keep it in an environment variable or a local `.env` file that is listed in `.gitignore`.
- **`--source real` consumes real API quota** and is refused without `--confirm-real`.
- **Outputs never contain seed bytes.** The trace row type has no seed field, and tests assert that marker bytes never appear in any output.
- **External entropy is never used raw.** It is always XOR-mixed with local OS entropy and hashed, so a compromised or biased upstream cannot weaken the result below the local baseline (assuming independence).
- The mock QRNG server has **no authentication** and is for local testing only. Do not expose port 8008 publicly.

---

## 17. Contributing and license

Contributions are welcome. Please:

1. Keep every rule deterministic and explainable (no ML, no randomness outside the seeded SplitMix64).
2. Keep layer boundaries intact: policies only decide, L3 only does bookkeeping, only the runner advances the clock.
3. Add or update tests, and run `python -m pytest -q` before opening a pull request.
4. Never write seed bytes, timestamps, or file-system paths into outputs.

**License:** *add your license here (for example MIT) and include a `LICENSE` file.*

**Author / citation:** *add your name, affiliation, and preferred citation here.*