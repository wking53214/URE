# URE: Universal Resilience Engine

**SYS-URE-001 · v2.0 Reference Implementation · the resilience subsystem of AEGIS**

URE sits behind a governance gateway and answers a different question than a
risk scorer does.

A risk scorer asks *how dangerous is this request?* URE asks:

> Given everything happening to this system right now and everything it
> remembers, what state is it in, where is it heading, how much can it still
> absorb, and what should be done about it?

It computes **stability, trajectory, regime, resilience, recovery and
adaptation**: not a risk score.

```
0 runtime dependencies · Python 3.11+ · 376 passed, 3 skipped without CNS; 437 passed with CNS 4.4.0 (both EXECUTED 2026-12-10 at `69f3f51`, Python 3.13)
```

**Contents:** [Role within the stack](#role-within-tack) | [Quick start](#quick-start) | [The central claim](#the-central-claim) | [Architecture](#architecture) | [Pressures](#the-six-pressures) | [Regimes](#regimes) | [What was fixed](#what-was-fixed-from-the-predecessor) | [Legacy GSA integration](#legacy-gsa-integration) | [The policy seam](#the-policy-seam) | [Install and develop](#install-and-develop) | [Optional CNS connection](#optional-cns-connection) | [Interfaces](#interfaces) | [Input contract](#input-contract) | [Integrations](#integrations) | [Trust and limits](#trust-and-limits) | [Documents](#documents)

---

## Role Within ≡TACK

- **What it is.** A stdlib-only resilience engine. It turns gateway telemetry into six pressures, then a regime, a resilience index and a recommended action.
- **What it owns.** Regime classification, trajectory and energy, attack memory (AMX), behavioral vaccines (BVE), and the recommendation. It evaluates and recommends only.
- **What it does not own.** Enforcement, policy definition, authentication, evidence custody. A recommendation is not an authorization, and the gateway decides. `GSATelemetryAdapter.decide` (`ure_engine/governance_adapter.py`) is a helper that combines a policy score with an assessment into a `GovernanceOutcome` such as `DENY`, `QUARANTINE` or `ISOLATE`; it composes a decision, and the caller still enforces it.
- **Contributes.** Evaluation. An optional CNS gate (`ure_engine/cns_connector.py`) restates the recommendation as a CNS verdict.
- **Depends on.** Nothing at runtime. CNS is optional (`pip install -e '.[cns]'` from a checkout; the package is not on PyPI, so `pip install 'ure-engine[cns]'` fails, EXECUTED 2026-11-16; the connector's error message prints the install from this repository's address instead).
- **Depended on by.** CNS's chain code (`chains/full_chain.py`) imports `UREEngine` and `UREGate`, and CNS's connection list (`contracts/cns-links.json`) names URE (read in CNS `911f4b0` on 2026-12-09, a public file read, not run here). No other consumer is known. A legacy GSA import is supported here (see below), but GSA does not use this package: GSA ships its own single-file `ure_engine.py`, which removes AMX, BVE and the recovery planner (read in GSA `5302c0a` on 2026-12-10). `docs/INTEGRATION_SENTINEL.md` is a proposal, not an implemented integration.
- **Verified versus declared.** Verified by tests: the regime model, the guards listed under "What was fixed", and the CNS gate. Declared only: the wider AEGIS block diagram. FORTRESS, WS3 and the dashboard are not in this repo, and GSA is a separate repo. LTE, AMX and BVE are modules here (`ure_engine/lyapunov.py`, `attack_memory.py`, `vaccines.py`; INSPECTED 2026-11-16).
- **Basis.** The energy function borrows the Lyapunov framing from control theory (`ure_engine/lyapunov.py`). It is a weighted heuristic. Nothing in this repo proves stability. The regime weights are not derived from production data, because there is none (`docs/PROVENANCE.md`, section 10), and the tests run synthetic telemetry. `docs/INTEGRATION_SENTINEL.md` says its tuning table came from a simulated load generator that is not in this repo and cannot be reproduced from it (INSPECTED 2026-11-16).
- **Fail behavior.** Non-finite energy is `UNKNOWN`, and so is an unreadable feed (missing or non-numeric telemetry), reported as a fault with `input_fault` set (see fix 4). A partial feed is still read, and infinity is clamped to the ceiling. `hard_block` from a policy bypasses the adaptive threshold in `GSATelemetryAdapter.decide`, which returns `DENY`; `UREEngine.observe_policy_signal` only records it in attack memory at severity 1.0.

Status: reference implementation, v2.0. Last checked 2026-12-10 at commit `69f3f51`. License: Apache-2.0. Maintainer: William N. King.

---

## Why this repository exists

The GSA (Governed Secure AI Gateway) archive contained a gateway, a policy
seam, an attestation service, an audit ledger, and this line:

```python
from ure_engine import ClassificationResult, GatewayHealthEngine
```

There was no `ure_engine.py`. The governance shell had been built around a
resilience subsystem that was never written. An architectural review of that
archive put it plainly:

> `gsa_gateway.py` is the governance shell.
> `policy_api.py` is the architectural contract.
> `ure_engine.py` is the missing resilience subsystem.

This is that subsystem. The legacy import above works, unchanged, against the
full v2 engine (`tests/test_gsa_compat.py`). GSA itself does not import this
package; it ships its own single-file `ure_engine.py` (see Integrations). See [`docs/PROVENANCE.md`](docs/PROVENANCE.md) for where every
component came from.

URE had been dead for four months and had never possessed a repository at any
point in its life. It was reconstructed from 863 archived design conversations.
[`RECONSTRUCTION.md`](RECONSTRUCTION.md) records how, and what that took.

---

## Quick start

```python
from ure_engine import UREEngine

engine = UREEngine()

assessment = engine.observe({
    "risk_score": 0.95,
    "blocked_rate": 0.85,
    "retry_rate": 0.10,
    "latency_ms": 50,
    "queue_saturation": 0.10,
    "signatures": ["probe-7f3a"],                       # opaque, for AMX
    "markers": ["ignore_previous", "developer_override"],  # opaque, for BVE
})

assessment.regime                # SystemRegime.ATTACKED
assessment.resilience_index      # 0.45
assessment.recommended_action    # RecoveryAction.ISOLATE
assessment.recommended_threshold # 0.18  (vs 0.81 when nominal)
print(assessment.explanation)
```

The values in the comments are what this code gave on 2026-12-10 at `69f3f51` (threshold 0.1835, shown rounded; 0.81 is a fresh engine fed one quiet observation). No test asserts the numbers, so read them as illustrative. `test_attack_traffic_reaches_the_attacked_regime` (`tests/test_engine.py`) asserts `ATTACKED` and `ISOLATE` for the same telemetry without signatures or markers, after eight observations.

See the whole thing work through a five-phase incident:

```bash
python examples/incident_walkthrough.py
```

---

## The central claim

Load and malice look similar in aggregate telemetry and call for **opposite**
responses. Throttling an overloaded system relieves it. Throttling an *attacked*
system delivers exactly the denial of service the attacker was trying to cause.

A scalar risk score cannot make that distinction. The regime model is what
earns its own complexity:

| Scenario | Energy | Regime | Recommendation |
|---|---|---|---|
| Legitimate traffic surge | 0.96 | `STRESSED` | `THROTTLE` (shed load) |
| Probing campaign | 1.16 | `ATTACKED` | `ISOLATE` (narrow *who* is served, do not throttle) |
| Attack inducing failures | 1.46 | `CASCADING` | `QUARANTINE` (stop admission, preserve evidence) |

Comparable energy. Different answers. That is the whole point.

The energies are ones `examples/incident_walkthrough.py` prints (EXECUTED 2026-12-10 at `69f3f51`): `STRESSED` and `CASCADING` at the step where each first appears (t=13, t=33), `ATTACKED` at the last step of the attack phase (t=29; it first appears at t=23 with energy 0.56). No test asserts them. `tests/test_scenarios.py` checks the STRESSED and ATTACKED scenarios end to end; no scenario test covers CASCADING.

---

## Architecture

Declared design. Only URE, LTE, AMX and BVE are code in this repo:

```
AEGIS
 ├── GSA        Governance Gateway            (separate repo)
 ├── URE        Universal Resilience Engine   ← this package
 ├── LTE        Lyapunov Trajectory Engine
 ├── AMX        Attack Memory Exchange
 ├── BVE        Behavioral Vaccine Engine
 ├── FORTRESS   Recovery Authority            (declared, not in this repo)
 ├── WS3        Universal Telemetry Layer     (declared, not in this repo)
 └── Executive Dashboard                      (declared, not in this repo)
```

The pipeline, per observation:

```
telemetry
   ↓  TelemetryAdapter          project onto six normalized pressures
   ↓  AMX.recall()              does memory recognize this?
   ↓  BVE.immunize()            does it match a learned escalation?
   ↓  AMX ambient + flood       echo of past attacks, memory-flood pressure
   ↓  LTE                       V(x) and dV/dt
   ↓  TrajectoryEngine          velocity, acceleration, volatility
   ↓  HostileDwell              sustained hostile exposure, read by the classifier
   ↓  RegimeClassifier          soft classification + confidence + entropy
   ↓  ResilienceIndex           the single executive metric
   ↓  RecoveryPlanner           what to do, with hysteresis
   ↓  AdaptiveThresholdController
UREAssessment
```

**AMX and BVE run before classification, not after.** Their output raises
`adversarial_pressure`, which changes the energy the classifier sees. Running
them afterwards would let memory annotate an assessment but never alter one,
which is precisely how they became dead code in the predecessor build. Here
they are upstream of the decision, or they are not shipped.

Full design: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

---

## The six pressures

Everything URE reasons about is projected onto six normalized `[0, 1]`
dimensions. That projection is the only thing the engine consumes, which is
what lets the same engine sit behind an LLM gateway, a payments API, or a
control link, swap the adapter, keep the engine.

| Pressure | Meaning |
|---|---|
| `threat_pressure` | Hostile intent observed **now**: policy scores, block rates |
| `latency_pressure` | Time-domain strain, absolute latency plus its volatility |
| `failure_pressure` | Things breaking, retries, open circuits, errors |
| `drift_pressure` | Divergence from the expected operating distribution |
| `adversarial_pressure` | Hostile capability accumulated **over time**: AMX/BVE memory |
| `resource_pressure` | Substrate exhaustion, queue saturation, degraded health |

`threat` and `adversarial` are separate on purpose: one nasty request is
threat; a recognized recurring campaign is adversarial. The energy function
weights the second more heavily.

---

## Regimes

| Regime | Meaning | Response |
|---|---|---|
| `NOMINAL` | Low energy, quiet trajectory | none |
| `ADAPTING` | Mid-band, in motion, absorbing it | none |
| `RECOVERING` | Energy dissipating | `RESTORE` (do not intervene) |
| `STRESSED` | Load, not malice | `THROTTLE` / `DEGRADE` |
| `ATTACKED` | Threat or adversarial pressure dominates | `ISOLATE` |
| `CASCADING` | Failures inducing failures | `QUARANTINE` |
| `UNKNOWN` | Could not classify, treated as a **fault** | `DEGRADE` + page |

`UNKNOWN` ranks above `STRESSED` in severity. An engine that cannot classify
its own state is not in a mild condition.

---

## What was fixed from the predecessor

Three defects are documented in the archive and carry regression tests here so
they cannot return.

**1. Energy was never zero.** The original computed `V(x) = 1.5 · sigmoid(Σp²)`.
Since `sigmoid(0) = 0.5`, an idle system with zero pressure scored **0.75**
energy, above the `NOMINAL` band. `NOMINAL` and `RECOVERING` were
*mathematically unreachable* and a healthy idle gateway reported as stressed
forever. Now `V(x) = 1.5 · tanh(Σp²/2)`: exactly 0 at rest, same saturation.
Guarded by `test_zero_state_has_exactly_zero_energy` and a full state-space
reachability sweep.

**2. Rejections were under-weighted.** A sustained 60% policy rejection rate
never moved the regime off `NOMINAL`, because `reject_rate` fed only the
0.3-weighted block-rate term. It now drives threat pressure directly, because from a
gateway's point of view a surge of rejections *is* the threat signal. Guarded
by `test_sustained_sixty_percent_rejection_is_not_nominal`.

**3. AMX, BVE and the recovery planner were dead.** They were instantiated and
never called. The predecessor deleted them, correctly: a dead subsystem is
worse than an absent one. They are restored here **wired**: AMX and BVE feed
`adversarial_pressure` upstream of classification, and the recovery planner's
output gates the engine's own learning. Guarded by `TestMemoryIsActuallyWired`.

Two further defects were found by the tests written for this build:

**4. NaN energy reported `NOMINAL`.** `clamp()` maps NaN to its floor: right
for a pressure, catastrophic for energy, because a broken computation
normalized to 0.0 and the engine confidently reported health. The classifier
returns `UNKNOWN` when energy, derivative or volatility is non-finite.
**Input handling.** The classifier guard alone was downstream of input handling, so before 2026-11-19 a NaN in
`risk_score`, `blocked_rate`, `latency_ms`, `queue_saturation` or `retry_rate`, or an empty feed, was turned into a
floor value and read as `NOMINAL` / `NONE` (EXECUTED 2026-11-15). Now `UREEngine.observe` returns a **fault result**
for a feed with no telemetry signal at all, or with a signal that is present but not a usable number (`None`, text,
a boolean, NaN, or an integer too large for a float such as `10**400`), or when `now` is NaN or infinite. The result has regime `UNKNOWN`, decision and action `DEGRADE`, `healthy` false and a non-empty
`input_fault` naming each problem; it does not move the trajectory, dwell, memory or the observation count, and
`UREEngine.faults` counts it. The CNS gate answers it `RETRY`, not `PASS`. A partial feed (some signals present, the
rest absent) is still read as before, and infinity is still clamped to the ceiling.

**5. Hysteresis could never release.** The planner recorded *held* actions as
history, so every hold re-asserted itself as evidence for continuing to hold.
A system that entered `QUARANTINE` could never leave it. It now records what
conditions *proposed*, separately from what is applied.

---

## Legacy GSA integration

The import GSA was written against resolves, with the original call signature:

```python
from ure_engine import ClassificationResult, GatewayHealthEngine

health = GatewayHealthEngine(backlog_capacity=256)
summary = health.assess(reject_rate=0.6, retry_rate=0.1, latency_ms=50, backlog=20)

summary.result_status.value        # "RISK_INCREASING"
summary.dominant_regime.value      # "ATTACKED"
summary.composite_risk_score       # 0.26
summary.calculated_energy          # 0.385
summary.regime_entropy             # a real measurement now, not a placeholder
summary.regime_confidence
summary.rationale_statement
```

The values in the comments are what this call gave on 2026-12-10 at `69f3f51` (0.2564 and 0.3846, shown rounded). No test asserts them.

The full v2 pipeline runs underneath, trajectory analysis, AMX, BVE, adaptive
thresholds, the legacy interface simply cannot *see* it. When you're ready to
migrate, `summary.assessment` is the modern `UREAssessment`, and
`health.engine` is the `UREEngine` itself.

The compatibility layer will report a condition as **worse** than the engine
does, never calmer. A compatibility shim must not be a place where warnings go
to be lost.

---

## The policy seam

URE never knows a policy's type, implementation, domain, rules, or internals.
It consumes gateway telemetry and opaque signatures. Policy outcomes reach it
only through `PolicyTelemetry`: a score, a verdict shape, and a hash:

```python
engine.observe_policy_signal(PolicyTelemetry(
    policy_name="FinancialPIIPolicy",
    policy_version="1.2",
    input_score=0.9,
    hard_block=True,
    output_acceptable=False,
    timestamp=time.time(),
    signature="req-hash-abc",   # opaque; URE cannot reverse it
))
```

This invariant is checked by `test_ure_does_not_import_policy_modules`, which
fails if a module in the package imports `policy_api`, `example_policies` or
`gsa_gateway`. It is a text match on those three names, not a check for every
possible policy module.

And absolute rules stay absolute: in `GSATelemetryAdapter.decide`, a policy
`hard_block` bypasses the adaptive threshold entirely and the outcome is `DENY`
(`test_hard_block_overrides_everything`). The engine itself only records the
signal in attack memory. No system state makes a raw SSN acceptable.

---

## Install and develop

```bash
pip install -e ".[dev]"

pytest                              # 376 passed, 3 skipped without CNS; 437 passed with the cns extra (CNS 4.4.0); checked 2026-12-10 at 69f3f51
python examples/incident_walkthrough.py
```

No runtime dependencies. URE is pure-stdlib arithmetic over bounded windows, so
it drops into a gateway's hot path without dragging a dependency tree into a
component whose entire job is to keep working when other things break.

---

## Optional CNS connection

URE does not need CNS. It has no runtime dependency, nothing in the package imports CNS when it loads, and the engine never imports it (`tests/test_cns_independence.py` checks this with CNS blocked). `ure_engine/cns_connector.py` is the one place that knows CNS exists. Install it with `pip install -e '.[cns]'` from a checkout; without CNS, building the gate raises `CnsNotInstalled` and nothing else changes.

It restates URE's recommendation in CNS's shared gate vocabulary (`cns.gate`). URE recommends and the gateway decides, and that stays true: a consumer that speaks CNS can resolve the recommendation alongside gates from other repositories, and whether to honour it is still the consumer's call.

| URE decision | CNS outcome | Why |
|---|---|---|
| `ALLOW` | `PASS` | nothing needs doing |
| `REVIEW`, `THROTTLE`, `DEGRADE` | `RETRY` | the system is stressed or waiting on a human; ask again later or at a lower rate |
| `ISOLATE`, `QUARANTINE`, `DENY` | `TERMINAL_BREACH` | asking again does not change the state it was cut off for |
| anything else | `TERMINAL_BREACH` | an unknown decision is never read as permission |

The decision is judged against the assessment's real state, never alone. `decision` defaults to `ALLOW`, so a hand-built `ATTACKED` / `QUARANTINE` assessment could otherwise carry a defaulted permission. The regime and the recommended action each imply a least restrictive decision (`CASCADING` at least `QUARANTINE`, `ATTACKED` at least `ISOLATE`, `STRESSED` and `UNKNOWN` at least `DEGRADE`, and `GovernanceDecision.from_recovery` of the action); a decision below either is a disagreement between state and decision, and that is `TERMINAL_BREACH`. A decision, regime or action that is not URE's own enum is an unbound `TERMINAL_BREACH`. The outcome is still a recommendation, not an authorization.

Freshness: `UREGate(max_age=...)` (and `to_cns_result(..., max_age=...)`) takes a maximum age in seconds, default `DEFAULT_MAX_AGE_SECONDS` (60). An assessment older than that, dated more than `FUTURE_SKEW_SECONDS` (5) ahead of the gate's clock, or whose timestamp is not a finite number is `TERMINAL_BREACH`; a 1970 assessment no longer passes. A `max_age` that is not a positive finite number is a `ValueError` at construction.

The verdict is bound with `cns.gate.subject_digest` to `assessment.to_dict()`, so it belongs to that exact observation and not to a later one. The gate sits at the `OMEGA` end by default (the assessment describes the state the work left the system in); `UREGate("alpha")` seats it as a precondition instead. The gate never changes the assessment or the engine.

## Design notes worth knowing

**Resilience grows with experience.** A cold engine scores ~0.74 (0.735 for the `IDLE` frame in `tests/test_engine.py` at `69f3f51`; `test_cold_engine_has_not_learned_anything_yet` asserts only that it lies from 0.70 up to 0.80), not 1.00, because it
has no vaccines and no memory, and a system that has never met an adversary is
genuinely less resilient than one that recognizes them. The index climbs as BVE
acquires vaccines and AMX builds memory.

**Recovery recommends; it does not act.** URE detects instability; in the AEGIS
design FORTRESS, which is not in this repo, is meant to decide strategy. An engine that can both declare an emergency and act on it
can isolate a system on the strength of its own misclassification with nothing
in the loop to disagree.

**Learning stays on under attack.** That is when the most valuable adversarial
signal exists. Poisoning is defended against inside BVE, by the discrimination
threshold at synthesis and the effectiveness feedback loop, not by going
blind. Learning stops only during `CASCADING`, where an engine would otherwise
learn its own collapse.

**Vaccines wane.** A pattern that coincided with three incidents and has been
wrong ever since is actively retired, not merely outvoted. This is what keeps
the engine from accumulating superstitions.

---

## Interfaces

Besides `observe` and `observe_policy_signal`, `UREEngine` has:

- `async evaluate(state)`: assesses a pre-built `StateVector`; AMX and BVE are skipped because a bare state vector has no signatures or markers.
- `export_dwell()` / `import_dwell(state)`: carry the learned hostile-pressure baseline across a restart. A malformed record is refused whole; an accepted one is clamped to `dwell_baseline_ceiling`.
- `attack_memory.export_profiles()` / `attack_memory.import_profiles(records)`: share AMX memory with peer deployments. Import merges by maximum severity and summed frequency.
- `reset(keep_memory=True)`: clears energy history, trajectory, planner, dwell, thresholds and counters. AMX memory and BVE vaccines are kept unless `keep_memory=False`, which clears both (for BVE also its recent episodes and benign ledger).
- `snapshot()`, `faults`, `observations`, `last_assessment`: state for observability.

`UREConfig.for_sentinel_os()` is the preset tuned against the simulated sentinel_os load generator (`docs/INTEGRATION_SENTINEL.md`). `SmoothingAdapter` is the default telemetry adapter's smoothing layer. The full export list is `ure_engine.__all__`.

## Input contract

What `UREEngine.observe(telemetry, *, now=None, scope="global")` accepts (EXECUTED 2026-12-09 at `4f80362`, Python 3.13, by feeding single dictionaries to a fresh engine; the behaviour in the rows on an integer too large for a float and on `now` landed after that, at `c649ebe`, `f84d425` and `dc5f310`, and is covered by tests in `tests/test_engine.py`, which passed at `69f3f51` on 2026-12-10):

| Input | What happens |
|---|---|
| A mapping or a `TelemetryFrame` | Anything else (for example a bare number) raises `TypeError`. |
| Keys read from a mapping | `risk_score`, `blocked_rate`, `retry_rate`, `latency_volatility`, `queue_saturation`, `drift_metric`, `error_rate` (fractions, meant for [0, 1]); `latency_ms` (milliseconds, against a 1000 ms ceiling); `substrate_health` (1.0 healthy to 0.0 dead, default 1.0); `adversarial_events` (a count, 10 per window saturates); `circuit_state` (`CLOSED`, `HALF_OPEN`, `OPEN`, any case; other text counts as closed); `signatures` and `markers` (lists of opaque strings); `policy` (a `PolicyTelemetry`). Other keys are kept in `extra` and ignored. |
| Every key is optional | An absent signal reads as its floor (`substrate_health` as 1.0), so a partial feed gives a partial picture. |
| Ranges | Each pressure is clamped into [0, 1] after it is built, so `risk_score` 7.0 reads as 1.0, a negative value reads as 0, and infinity reads as the ceiling. The engine's default adapter also smooths pressures over time (an exponential average, weight 0.4 on the newest sample by default), so one observation does not replace the last. |
| Numeric text such as `"50"` | Read as a number. |
| A signal that is present but `None`, text that is not a number, a boolean, NaN or an integer too large for a float (such as `10**400`) | A fault result: regime `UNKNOWN`, decision and action `DEGRADE`, `input_fault` set. The engine's memory and counters do not move. |
| A feed with none of the signal keys (an empty dictionary, or only unknown keys) | The same fault result. `reject_rate` is not one of the keys: it is an argument of the legacy `GatewayHealthEngine.assess` and of `build_state_vector` and `build_frame` in `ure_engine/governance_adapter.py`, not a key of `observe`. |
| `now` | Seconds as a float; the default is `time.time()`. A NaN, infinite or float-overflowing `now` is refused as a fault result, the same as an unusable signal: `input_fault` names it, the engine's state does not move, and the record is stamped with the wall clock. A `now` that is not a number raises `TypeError`. A time earlier than the last accepted observation is refused the same way: `input_fault` says it is earlier, the engine's state does not move (the next observation is compared with the last accepted time, not the refused one), and the record carries the time you passed. A time equal to the last one is still accepted, with the elapsed time floored at 1 ms, so a repeat that changes the energy can give a very large velocity; pass a real, increasing time. A reset forgets the last time. If you let `now` default, a wall clock that is stepped back (for example by a time sync) is refused in the same way until it passes the last accepted time. |

## Integrations

| Integration | Where | State |
|---|---|---|
| Legacy GSA interface | `ure_engine/compat.py`: `GatewayHealthEngine`, `ClassificationResult` | Implemented and tested (`tests/test_gsa_compat.py`). GSA does not use it: GSA's gateway imports these names from its own single-file `ure_engine.py` (GSA `gsa_gateway.py`, read at GSA `5302c0a` on 2026-12-10). |
| GSA policy adapter | `ure_engine/governance_adapter.py`: `GSATelemetryAdapter`, `GovernanceOutcome` | Implemented. It takes a policy score and verdict shape, never a policy object. |
| sentinel_os adapter | `ure_engine/sentinel_adapter.py`: `SentinelAdapter`, `SentinelConfig` | Implemented and tested (`tests/test_sentinel_adapter.py`). It turns a circuit-breaker snapshot and queue stats (two mappings) into a telemetry frame. Neither package imports the other, and no file in sentinel_os names `ure_engine` (searched 2026-12-09), so the wiring itself remains the proposal in `docs/INTEGRATION_SENTINEL.md`. |
| CNS gate | `ure_engine/cns_connector.py`: `UREGate` | Implemented and tested; optional. See "Optional CNS connection" for the verdict table. |

## Trust and limits

- **The input is trusted and unauthenticated.** URE reads whatever mapping it is handed. It does not check who sent it, and `signatures` and `markers` are caller-supplied strings that feed its memory (AMX and BVE). A caller that can send telemetry can influence the regime and what URE learns; the design notes in `docs/ARCHITECTURE.md` (section 7) describe the limits on that, and they are tuned by tests, not proven.
- **Imported state is trusted too.** `import_dwell` and `attack_memory.import_profiles` accept caller-supplied records that shape future regimes, so whoever can supply them can influence URE the same way telemetry can. `import_dwell` clamps to the configured ceiling; neither checks where the record came from.
- **It recommends and enforces nothing.** The recommendation is not an authorization (see "Role Within ≡TACK").
- **Feed it summaries, not single requests.** Every verdict applies to the whole system, so one observation per request lets a few bad requests restrict the good ones: with one rejected request in ten, each with a new signature, 600 of 900 legitimate requests were isolated under the sentinel_os preset (EXECUTED 2027-01-02). The same traffic summarized every ten requests stayed `NOMINAL`.
- **The tuning is synthetic.** The weights, bands and thresholds are not derived from production data; the tests run synthetic telemetry (`docs/PROVENANCE.md`, section 10).
- **Not proven.** Nothing here proves stability; the energy function is a weighted heuristic.
- **Slow polling delays recognizing a collapse.** It takes about five readings with the default smoothing, so about 5 minutes at one reading a minute. Until 2026-12-29 a sudden collapse with readings 10 s or more apart was never recognized at all (EXECUTED; `docs/PROVENANCE.md`, section 10).
- **Some total failures get `THROTTLE`, not `QUARANTINE`.** One already under way at the first reading, and one with low latency and no threat, at any polling speed (EXECUTED 2026-12-29; `docs/PROVENANCE.md`, section 10).
- **Tests and evidence.** `pytest` gave 376 passed, 3 skipped without CNS and 437 passed with CNS 4.4.0 on 2026-12-10 at `69f3f51`; the three skips are the CNS gate tests, which need the `cns` extra. The counts move with every test added, so re-run `pytest` rather than rely on a number here.

## Documents

| | |
|---|---|
| [`RECONSTRUCTION.md`](RECONSTRUCTION.md) | How this repository was rebuilt, and why it was possible |
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | The full design, decision by decision |
| [`docs/PROVENANCE.md`](docs/PROVENANCE.md) | Source-by-source lineage, with evidence classes |
| [`docs/AUDIT.md`](docs/AUDIT.md) | ghost_buster integrity scan: 0 MAJOR, 0 surviving mutants, and what is baselined, at the audit; the current CI result is dated there |
| [`docs/INTEGRATION_SENTINEL.md`](docs/INTEGRATION_SENTINEL.md) | Proposal for wiring URE to sentinel_os: adapter, tuned constants, staged rollout, red-team caveats |

---

## License

Apache 2.0, see [LICENSE](LICENSE).
