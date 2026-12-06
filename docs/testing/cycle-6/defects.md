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
| Status | Fixed on the branch (eb95869); closes when release 0.9 is merged and CI passes |
| Cause | `test_a_port_scan_is_stored_with_its_alert` passed `receipt.alert_id`, which may be `None` for a flow without an alert, straight to `int()`; the commit had been checked with Pyright on the other changed files only |
| Fixed in commit | eb95869 (`feature/0.9`): the test asserts the receipt has an alert before reading it |
| Re-test | Pyright: 0 errors (2 before, at `tests/integration/test_port_scan_policy.py` line 76); Ruff clean |

**Expected:** Pyright reports 0 errors, as CI requires.

**Actual:** 2 errors, an argument of type "int | None" given to `int()`, in the new test.
