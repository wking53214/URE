# Integrity Audit

URE is scanned with [ghost_tools](https://github.com/wking53214/ghost_tools)
`ghost_buster` v1.5.0, the same integrity toolkit used on `sentinel_os` and
`innovation_os`. Since 2026-12-11 CI pins ghost_tools 1.11.0 by full commit SHA (`09612f9`, the commit the sibling repositories pin; before that, tag `V1.9.1`) in `.github/workflows/ci.yml`. This file records the current state, what was fixed because of
it, and what is deliberately left alone.

`.ghost_baseline.json` is tracked, matching the convention in the sibling
repositories. `.ghost_ledger.json` is run history and is gitignored.

## Reproducing

```bash
ghost-buster . --trust --secrets                # standard scan
ghost-buster . --mutate --mutate-timeout 120    # mutation analysis

# what the CI integrity job runs (Python 3.12, ghost_tools 09612f9, gitleaks 8.21.2)
python tools/integrity_gate.py . --secrets-binary /path/to/gitleaks --mutate --mutate-timeout 120
```

`--trust` records consent for the tool to execute this repository's test suite.
`--secrets` needs gitleaks on PATH. The gate adds `--trust` and `--json`
itself, `--secrets --secrets-binary` when given a gitleaks path, and
`--baseline` naming `.ghost_baseline.json` in the scanned folder.

## Current state

Rows are from the audit unless they give a date or a commit.

| | |
|---|---|
| Files scanned | 29 |
| MAJOR findings | **0** at the audit; 1 baselined on 2026-12-13 (`observe`, see below) |
| MINOR findings | 10 baselined (see below) and 1 open item beyond the baseline (see "Open items"). Measured 2026-12-13 with ghost_tools 1.11.0 (`09612f9`), gitleaks 8.21.2 and Python 3.12, running the CI integrity step locally on `ff279ec` plus the baseline and gate changes of that date: all 10 entries match and are suppressed, none is stale. 2 findings beyond the baseline: 1 minor (`assertless_test` on `test_json_is_canonical_and_reproducible`, open) and 1 major `unmerged_branch`, present only because the branch is ahead of `origin/main` and exempted by the gate. Gate PASS, exit 0. With `--baseline` named, ghost-buster reports scan `status` `ok`; its only unmeasured rows are `kernel` and `ledger`, both opt-in and not requested. What changed that day: the 2 stale entries were removed (`observe` at 113 lines, whose finding now has a new id because the line count is in its summary, and the `vaccines.py` `trigger`/`observation` disagreement, which no longer fires), and 4 findings were accepted after review with a `disposition_note` each (below). Previously, measured 2026-12-11 with ghost_tools 1.11.0 (`09612f9`) and gitleaks 8.21.2, running the CI integrity step locally on `3e378ea` plus the pin change: 6 of the 8 entries still match and are suppressed, 2 match nothing (`engine.py` `observe` grew from 113 to 158 lines and is reported again as new; the `vaccines.py` `trigger`/`observation` disagreement is gone). 7 findings beyond the baseline: 6 minor (`long_function` on `engine.py` `observe` and `regimes.py` `affinities`, `intra_function_duplicate_block` in `tests/test_adversarial.py`, `name_disagreement` `count`/`overflow` in `attack_memory.py`, `assertless_test` on `test_json_is_canonical_and_reproducible`, `stale_baseline`) and 1 major `unmerged_branch`, which the gate exempts. Gate PASS, exit 0. ghost-buster marks the scan `incomplete` because the gate does not name the baseline with `--baseline`; the gate does not read that status. V1.9.1 on the same tree gave the same result without the `assertless_test` finding, which 1.11.0 adds. Earlier: CI run 48432869650 at `69f3f51` (2026-12-09, ghost_tools V1.9.1) reported 5 minor findings beyond the baseline and nothing at major or critical severity |
| Tests | 278 collected, 278 passed, 0 reruns at the audit; 370 collected at `8d8e4c8` on 2026-12-09 (367 passed, 3 skipped without CNS); 376 passed, 3 skipped without CNS and 437 passed with CNS 4.4.0 at `69f3f51` on 2026-12-10 (Python 3.13); 379 passed, 3 skipped without CNS at `ff279ec` and after the 2026-12-13 changes, the same both times (Python 3.12) |
| Committed secrets | 0 (gitleaks 8.21.2) |
| Structure | 25 modules, 2 entry points, 0 findings |
| Surviving mutants | **0** |
| Serum candidacy | **CANDIDATE**, all six criteria met |

The six candidacy criteria: parses completely, tests run and pass, no committed
secrets, not a drifted copy, no swallowed-everything handlers, no hollow
contracts.

## What the scan caught, and what changed

### Mutation analysis found two vacuous tests

This is the finding worth reading. Both were rated MAJOR `vacuous_check`, and
both were mine:

| Test | Mutation that survived |
|---|---|
| `TestImmunization::test_interleaved_markers_still_match` | 9 numeric constants in `BehavioralVaccineEngine.immunize` moved by +100 |
| `TestAdaptationScore::test_learning_raises_the_score` | 4 numeric constants in `BehavioralVaccineEngine.adaptation_score` moved by +100 |

Both tests asserted only a direction (`> 0.0`). Because a vaccine synthesized
from purely adverse observations has potency exactly 1.0, the values under test
were already saturated at the clamp ceiling, so inflating every constant in the
function by 100 changed nothing the assertions could see. The tests passed for
a reason unrelated to whether the code was correct.

Both now pin the real arithmetic: exact pressure, `best_match`, the
`preemptive` flag, the activated vaccine ids, and `adaptation_score` against
its derived value of 0.85 (`0.70 x 1.0 + 0.30 x 0.5`). Re-running mutation
analysis afterwards: **0 survived, 1 killed**, and neither test is flagged as a
weak candidate any more.

This is the concrete instance of the claim in
[`RECONSTRUCTION.md`](../RECONSTRUCTION.md) section 6: a suite that agrees with
the code is not evidence the code is right. 278 tests passed throughout; two of
them were proving nothing, and only mutation testing could tell the difference.

### Two loop-invariant calls fixed

`examples/incident_walkthrough.py` rebuilt `list(ATTACK_MARKERS)` on every
iteration of two timeline loops. `ATTACK_MARKERS` is already an immutable tuple
and the telemetry layer normalizes it to a tuple regardless, so the call was
pure waste. Now passed directly. Demo output is byte-identical.

## What is baselined, and why

9 of the 10 are MINOR; `observe` is MAJOR since 2026-12-13 (see below). None are suppressed silently; each is a judgment recorded here.
The 8 baselined at the audit carry their reason here only; the 4 accepted on
2026-12-13 also carry it in their `disposition_note` in `.ghost_baseline.json`,
recorded with `ghost-triage --set ID=suppress:NOTE` and written by
`ghost_buster.baseline.Baseline.accept`, the function behind `ghost-buster
--accept`. The flag itself was not used because it accepts every current
finding, the open item below included.

### `long_function` x5

| Location | Lines |
|---|---|
| `ure_engine/engine.py:294` `observe` | 164 (113 at the audit; MAJOR from 160) |
| `ure_engine/regimes.py:254` `affinities` | 95 (accepted 2026-12-13) |
| `ure_engine/governance_adapter.py:177` `decide` | 123 |
| `ure_engine/recovery.py:162` `_propose` | 139 |
| `examples/incident_walkthrough.py:37` `phases` | 82 |

Threshold is 80 lines, and the tool is explicit that this is a line-count proxy
rather than cyclomatic complexity: "a long function that's mostly a flat
sequence of simple statements is a weaker signal than a short function with
deep branching."

All five are flat sequences, and in four of them the flatness is the design:

* `observe` is the ten-step pipeline that `docs/ARCHITECTURE.md` section 2
  documents in order. Splitting it would hide the ordering, and the ordering is
  load-bearing (AMX and BVE must run before classification). It grew from 113
  to 158 lines after the audit: the fault guards for unreadable telemetry and
  a non-finite clock, the backwards-clock refusal, the AMX flood term and
  hostile dwell, each commented in place. Re-accepted 2026-12-13 for the same
  reason. Re-accepted again 2026-12-13 at 164 lines, now MAJOR because the
  detector rates a function of 160 lines or more MAJOR: the only change to the
  function is that the default clock is read under the lock, so a thread that
  reads the clock first cannot be refused as backwards time by one that took
  the lock first. Only the `observe` entry in `.ghost_baseline.json` changed
  (severity, line count, disposition note). If it keeps growing, the input guards before the lock are the part
  that could move out without touching the ordering.
* `affinities` is a docstring and one dict literal of six regime formulas, no
  branching. About half of its 95 lines are the docstring and the comments
  that say why each formula has its shape; the formulas are scored side by
  side and normalized together, which splitting would hide.
* `decide` is a precedence ladder with four documented tiers. The precedence is
  the contract; breaking it into helpers would scatter it.
* `_propose` is a regime-to-action dispatch, one branch per regime, each
  constructing a `RecoveryVector` with its rationale.

Kept as is. Revisit if branching depth grows rather than length.

### `intra_function_duplicate_block` x3

`governance_adapter.py:290` and `incident_walkthrough.py:50`. Single repeated
statements with differing literals, inside branches that are deliberately
parallel in shape. Extracting a helper for one statement would cost more
indirection than it saves.

`tests/test_adversarial.py:830` (accepted 2026-12-13), in
`test_displacing_corroborated_memory_does_read_as_a_flood`: the two repeated
`remember` calls build two separate memories, one overflowed far past capacity
and one by a quarter, to pin both ends of the `flood_pressure` ramp. The
parallel shape is the point of the test.

### `name_disagreement` x2

* `ure_engine/attack_memory.py:390` (accepted 2026-12-13), parameter `count`
  of the private helper `_note_displacement` versus the caller's local
  `overflow`. At the caller, `overflow` is how far the memory exceeds
  capacity; the helper records how many corroborated profiles were pushed
  out, and the caller's eviction loop makes the two equal. Each name is
  accurate in its own scope. Kept.
* `ure_engine/regimes.py:163`, parameter `x` versus local `normalized_energy`.
  `x` is the parameter of the generic math helpers `_bump` and `_gate`, which
  are deliberately domain-agnostic. Naming it `normalized_energy` would bind a
  general function to one caller's meaning. Kept.

Both are genuine 1:1 disagreements and the tool is right to surface them. The
decision for `x` is that the callee's name is the better one; for `count` and
`overflow`, that both are.

The `vaccines.py:222` `trigger`/`observation` entry baselined at the audit no
longer fires and was removed from the baseline on 2026-12-13.

## Open items

Findings left beyond the baseline on purpose. They are reported on every scan
and do not block the gate (minor).

| Since | Finding | Why it is open |
|---|---|---|
| 2026-12-11 (first reported by ghost_tools 1.11.0) | `assertless_test` `ghost-722c0030dbeb`, `tests/test_engine.py:343` `TestSerializationAndIntrospection::test_json_is_canonical_and_reproducible` | Its only assertion is `assessment.to_json() == assessment.to_json()`, which the detector reads as a tautology. It is weaker than its name: checked 2026-12-13 in a scratch copy, removing both `sort_keys=True` and the compact separators from `UREAssessment.to_json` left the test passing, so it does not check that the JSON is canonical. A real weakness in an existing test; the test is not edited by an integrity run. The fix is to assert the canonical form (sorted keys, compact separators) or equality across two independently built engines. |

## The CI gate

`.github/workflows/ci.yml` runs an `integrity` job on every push and pull
request. It installs ghost_tools and gitleaks, then runs (the gate names
`.ghost_baseline.json` in the scanned folder with `--baseline` when the file exists, so
ghost-buster takes the baseline on purpose and does not report the scan as
`incomplete`; a missing file is still read as an empty baseline, as before):

```bash
python tools/integrity_gate.py . --secrets-binary /tmp/gitleaks --mutate --mutate-timeout 120
```

The gate blocks on any **new** finding at `major` or `critical`. Baselined
findings are suppressed by ghost_buster itself, so anything reaching the gate
is new since this baseline was accepted. Mutation analysis runs inside the same
step, measured at about 9 seconds on this suite, which is cheap enough to run
on every push rather than on a schedule.

Verified in a clean checkout at the audit, both directions (the latest CI result is under Current state):

| Condition | Result |
|---|---|
| Unmodified tree | `0 finding(s) beyond baseline`, exit 0 |
| Injected `swallowed_exception` | `FAIL -- 1 blocking finding(s)`, exit 1 |

The gate deliberately does **not** use ghost_buster's exit code. That is
non-zero whenever the tool has anything at all to say, INFORMATIONAL blind
spots included, so gating on it would fail every build for non-defects, and a
gate that always fails gets switched off.

### The one detector the gate filters

`unmerged_branch` reports MAJOR when a branch carries commits not in the
default branch. On a pull request that is the definition of a pull request, and
the detector says so itself: it "has no visibility into GitHub pull-request
state". Left blocking, it fails every PR by construction.

The obvious move, `--no-branches`, is wrong. ghost_buster escalates a check
that has not run to MAJOR after five consecutive skips, on the correct
principle that a check which never runs is indistinguishable from one that ran
clean. Suppressing the branch check therefore makes the gate fail on its own
suppression a few runs later. CI hid this because the ledger does not survive a
fresh checkout; it reproduces immediately on a developer machine.

So the check runs and the gate filters the detector. It also follows
`attributes.source_detector`, because the ledger reports a finding that was
fixed and came back one severity step higher, and a branch legitimately has
unmerged commits, then does not once it merges, then does again on the next
branch. That oscillation is the normal shape of development, and it arrived as
a CRITICAL `regressed_finding` the first time a second branch was pushed.

This is the only exemption. Every entry in `EXEMPT_DETECTORS` is a hole, which
is why the set is kept to one.

### What the gate does not catch

Measured, not assumed. `--mutate` selects tests "shaped like they check
nothing". That judgment is made over the whole test, so a weak assertion inside
an otherwise strong test is invisible to it. Reverting
`test_learning_raises_the_score` to a bare `assert ... > 0.0` while leaving the
neighbouring `assert len(bve) == 4` in place produced **zero** findings, where
the original fully-vacuous form had been caught as MAJOR.

A green gate therefore means "no new finding of a kind ghost_buster looks for".
It is not evidence that the suite is load-bearing.

## Checks that do not run here, and why

The tool flags checks that never run, on the grounds that "a check that never
runs and says nothing is indistinguishable in the output from a check that ran
and found nothing." Recording the reasons, as it asks:

| Check | Status | Why |
|---|---|---|
| `boundary` | Not applicable | Single repository reaching for no unprovided packages. URE has zero runtime dependencies, so there is no boundary to scan. |
| `kernel` | Not applicable | Opt-in, requires `--kernel PATH` pointing at a kernel spec. URE defines no kernel contract. |
| `correlate` | Nothing to connect | No second finding source to correlate against. |
| `branches` | Runs; `unmerged_branch` filtered by the gate (see "The one detector the gate filters") | `unmerged_branch` reports MAJOR when a branch has commits not in the default branch. On a pull request that is the definition of a pull request, and the detector states it "has no visibility into GitHub pull-request state". Left blocking, it would fail every PR by construction, so the gate exempts that one detector instead of passing `--no-branches`. |
| `ledger` | Not run | Opt-in (`--ledger` or `--ledger-path FILE`) in ghost_tools 1.11.0; the gate does not request it. `.ghost_ledger.json` stays gitignored. |

These are configuration facts, not defects, which is why they are documented
here rather than carried in the baseline: they depend on run history and would
otherwise churn it on every scan.

## Trajectory

Trajectory assessment needs three comparable runs. The ledger was reset when
this baseline was written, so the first meaningful trend reading is three scans
from now.
