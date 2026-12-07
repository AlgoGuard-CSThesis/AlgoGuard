# AlgoGuard test cycle 6: Defect Reports (2026-12-06 onwards)

Numbering continues from cycle 5 (DEF-52). Each defect also has a card on the Testing Kanban.
DEF-52 itself is reported in `docs/testing/cycle-5/defects.md`; this cycle tests its fix
(release 0.9) and records its re-test in the Test Log. DEF-52 was closed on 2026-12-07 by
TC6-06, the phone's port scan of PC A on live traffic with release 0.9 (Test Log row 20).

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

## DEF-55 Two replay tests of release 0.9 give their replay too little time and cannot tell a slow replay from a failed one

| Field | Value |
|---|---|
| Found by | TC6-04, CI run 47739936686 on main aa1961a, Python 3.14.10 (C6-REG-01, Cel Hendrix N. San Miguel); the same kind of failure had come once before, in row 13 |
| Date found | 2026-12-07 |
| Severity / Priority | Low (test only; AlgoGuard is unchanged) / High (it stops CI and the offline lanes now and then) |
| Build | main 548bb2e onwards (the tests came with release 0.9; aa1961a changed records only) |
| Environment | GitHub's Windows machine for CI, Python 3.14.10; before that PC A in a slow spell (row 13) |
| Status | **Closed** 2026-12-07: the fix 7a8458a pushed; CI run 47747473133 passed on Python 3.14.6 and 3.14.10 (Test Log row 21) |
| Cause | Both tests replay traffic and store every flow. `test_monitor_flags_a_replayed_port_scan_in_local_mode` (`tests/test_traffic_sources.py`) waited 10 s for the state "completed"; `test_a_sample_replay_never_reports_a_scan` (`tests/test_release_0_9.py`) waited 15 s for 40 flows. The suite's older storing replays wait 30 s for "completed" or "error" and then show the error message (`tests/test_live_monitor.py`), and the 0.9 scan replays beside the second test wait 60 s. Waiting for success alone, the two tests treat a replay stopped by an error like a slow one: both wait out the limit and report only "assert False" or "condition not reached in time". On a quiet PC A the replays take 1.1 s and 2.5 to 4.7 s. What held up CI's replay was not established: that job's unit tests took 6 min 16 s, within the 5 min 10 s to 8 min 55 s of the day's passing runs, and the same job passed when run again (row 18) |
| Fixed in commit | 7a8458a (main): the port-scan replay test waits up to 30 s for "completed" or "error" and shows the error message; the sample-replay test waits up to 60 s, stops waiting on "error" and shows its message, then checks it reached 40 flows. AlgoGuard's own code is unchanged |
| Re-test | Both tests pass (1.20 s and 4.72 s). With a replay error forced by a temporary test plugin (deleted afterwards), both now fail in 0.32 s and 0.90 s and show the error; before the fix the same forced error made them wait 10.07 s and 15.73 s and report no reason. Ruff clean; Pyright 0 errors; the offline lanes (row 19). CI on fd94206: 1,076 passed, 0 failed on Python 3.14.6 and 3.14.10 (row 21) |

**Expected:** a replay test passes whenever AlgoGuard is right, and when the replay fails it
says why.

**Actual:** CI run 47739936686, Python 3.14.10: 1 failed, 1,075 passed. The port-scan replay
was not "completed" within 10 s, and the test could not say whether it was slow or had stopped
with an error. Run again unchanged, the same job passed (1,076 passed).
