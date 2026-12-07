# AlgoGuard test cycle 6: Defect Reports (2026-12-06 onwards)

Numbering continues from cycle 5 (DEF-52). Each defect also has a card on the Testing Kanban.
DEF-52 itself is reported in `docs/testing/cycle-5/defects.md`; this cycle tests its fix
(release 0.9) and records its re-test in the Test Log.

## DEF-53 The port-scan integration test reads a receipt's alert number without checking it has one

| Field | Value |
|---|---|
| Found by | TC6-04, Pyright on fb83e0b, in the first full run on the branch (C6-REG-01, Cel Hendrix N. San Miguel) |
| Date found | 2026-12-06 |
| Severity / Priority | Low (test only; it would have stopped CI at the type check) / High |
| Build | fb83e0b (`feature/0.9`); never on main |
| Environment | PC A, Pyright 1.1.414 as `npm run typecheck` runs it |
| Status | **Closed** 2026-12-07: release 0.9 merged into main as 548bb2e; CI run 47723966818 passed, type check 0 errors on Python 3.14.6 and 3.14.10 (Test Log row 16) |
| Cause | `test_a_port_scan_is_stored_with_its_alert` passed `receipt.alert_id`, which may be `None` for a flow without an alert, straight to `int()`; the commit had been checked with Pyright on the other changed files only |
| Fixed in commit | eb95869 (`feature/0.9`): the test asserts the receipt has an alert before reading it |
| Re-test | Pyright: 0 errors (2 before, at `tests/integration/test_port_scan_policy.py` line 76); Ruff clean |

**Expected:** Pyright reports 0 errors, as CI requires.

**Actual:** 2 errors, an argument of type "int | None" given to `int()`, in the new test.

## DEF-54 The browser walk counts Stop's refusal as a problem when a replay has just ended on its own

| Field | Value |
|---|---|
| Found by | TC6-05, the browser walk in the integration lane's second run on 43cac60 (C6-SYS-01, Victor Alexander A. Ong) |
| Date found | 2026-12-06 |
| Severity / Priority | Low (test only; AlgoGuard answered correctly) / Medium |
| Build | 43cac60 (`feature/0.9`); the walk's code is the same on main |
| Environment | PC A, local Supabase stack in Docker, the walk in headless Microsoft Edge at phone width (390 px), right after the 13-minute run of the other integration tests |
| Status | **Closed** 2026-12-07: release 0.9 merged into main as 548bb2e and pushed (Test Log rows 13 to 15) |
| Cause | After 12 seconds of a sample replay the walk checks that Stop is enabled, then clicks it. A replay of 50 rows ends on its own at about that time; when it ends between the check and the click, AlgoGuard rightly answers 409 "No monitoring session is running", and the walk counted that answer, and the browser's console line about it, as problems. Earlier walks hit the same moment both ways (the replay ended "completed" or "stopped"); this run's replays ended later than usual (15.5 s at desktop width, 22.0 s at phone width, against 12.1 to 13.6 s in every earlier walk), so the click met an ended session |
| Fixed in commit | 7bf6de1 (`feature/0.9`): the walk sets that refusal aside once the page shows the replay completed, as it already does for Start's "Try again shortly" (DEF-33). A live capture's refusal, which cannot end on its own, and any other answer stay problems |
| Re-test | `tests/test_ui_walk_driver.py`: 4 new tests failed before the fix and pass after it (7 in all); Ruff clean; Pyright 0. The walk on 7bf6de1, in the whole integration lane: 83 pages, 0 problems (Test Log row 12) |

**Expected:** the walk records no problem for a replay that ends on its own.

**Actual:** 2 problems at phone width: HTTP 409 on `/monitor/stop` and the browser's console
line about it (`test-results/release_0_9/ui_walk_43cac60_stop_409.json`). The same walk alone
on the same build passed (83 pages, 0 problems), with replays ending at 12.2 to 12.5 s.
