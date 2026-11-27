# AlgoGuard test cycle 3: test plan (release 0.7, attack types)

Version 1.0 · 2026-11-27 · Board: Testing Kanban, cards C3-* · Design:
`docs/superpowers/specs/2026-11-27-attack-types-design.md` · Plans:
`docs/superpowers/plans/2026-11-27-attack-types-model.md` (A) and `...-attack-types-app.md` (B)

## 1. Purpose

Test release 0.7 before it is switched on: the attack-type model, the type step in scoring, the
cloud columns, the pages, the response guide and compatibility with release 0.6.1. Cycle 2's
records stay as they are (test-cycle-2-v1.0).

## 2. Scope

**In:** the attack-type model's protocol and one-time test; the type step on the Live Monitor and
Manual Prediction; the six cloud columns and the client probe; the Live Monitor, Manual
Prediction, Alerts, Dashboard and report pages; the response guide and its firewall-command
rules; the bundle tool; compatibility (0.6.1 with the bundle, 0.7 with an unmigrated cloud);
regression of the offline, integration, clean-install and browser lanes.

**Out until the evaluation of 0.6.1 ends:** the hosted pilot (migration, publication), PC B, and
PC A's running copy. Attacks on live traffic stay untested, as in cycles 1 and 2.

## 3. Build and environment

- Build: branch `feature/attack-types` (release 0.7.0), in its own folder
  (`C:\Users\sanmi\AlgoGuard-attack-types`), so PC A's evaluation copy stays on 0.6.1. Each Test
  Log row names its commit.
- The folder has no hosted-pilot settings; cloud tests use the fake cloud (offline) or the local
  Supabase stack in Docker with the 0.7 migration applied.
- Model files: `saved_models/run_13/stacking.joblib` and
  `saved_models/attack_types_v1/type_model.joblib` (read-only).

## 4. Test cases

| ID | Card | Test case | How |
|---|---|---|---|
| TC3-01 | C3-ENV-01 | Worktree on feature/attack-types with no hosted-pilot settings | Inspection |
| TC3-02 | C3-ENV-01 | Local stack running with the attack-type migration applied | `supabase migration up --local` |
| TC3-03 | C3-UNT-01 | Offline suite passes | `pytest -q` |
| TC3-04 | C3-UNT-01 | Ruff clean | `ruff check .` |
| TC3-05 | C3-UNT-01 | Pyright 0 errors | `npm run typecheck` |
| TC3-06 | C3-UNT-01 | Node polling tests pass | `node --test tests/monitor_poll.test.cjs` |
| TC3-07 | C3-INT-01 | Integration lane: typed upload stored, invalid types refused, older payload untyped | `pytest -m integration` |
| TC3-08 | C3-INT-01 | Unmigrated cloud: uploads stay untyped and are accepted | offline test |
| TC3-09 | C3-SYS-01 | Protocol committed before training | git history |
| TC3-10 | C3-SYS-01 | One-time test meets the ship rule | `test-results/attack_types_v1/final.json` |
| TC3-11 | C3-SYS-01 | Types given to run 13's false alarms recorded | `final.json` |
| TC3-12 | C3-SYS-02 | Live Monitor shows the type of each Attack | offline test, browser walk |
| TC3-13 | C3-SYS-02 | Manual Prediction shows the type and the guide | offline tests |
| TC3-14 | C3-SYS-02 | Alerts: Type column, filter and guide | offline tests, integration filter |
| TC3-15 | C3-SYS-02 | Reports count by type with a guide per type | offline test, browser walk |
| TC3-16 | C3-SYS-02 | Dashboard shows the type of recent alerts | offline test |
| TC3-17 | C3-SYS-02 | A model without types: the pages say so | offline tests |
| TC3-18 | C3-SEC-01 | AlgoGuard never runs a network or firewall command | code inspection, tests |
| TC3-19 | C3-SEC-01 | No command for private, replay, manual or cloud addresses, for level 3, or when the cloud is unknown | unit tests |
| TC3-20 | C3-SEC-01 | Type unclear never gives level 3 advice | unit tests |
| TC3-21 | C3-PRF-01 | Type step time well inside 500 ms | `test-results/release_0_7/check_bundle.py` |
| TC3-22 | C3-USE-01 | Browser walk at 1366 and 390 px with the 0.7 bundle: no errors, no overflow, every column readable | `RUN_UI_WALK=1`, screenshots |
| TC3-23 | C3-REG-01 | Run 13 alone and the bundle give identical scores | `check_bundle.py` |
| TC3-24 | C3-REG-01 | The 0.6.1 code loads the 0.7 bundle and detects | temporary worktree at 498d7f0 |
| TC3-25 | C3-REG-01 | Clean install of the 0.7 analyst package with the bundle | `RUN_CLEAN_INSTALL=1` |
| TC3-26 | C3-REG-01 | The bundle tool refuses an untested, failed or oversized type model | unit tests |
| TC3-27 | (deferred) | Live browsing capture on PC A with 0.7: types given to false alarms | Alec, administrator terminal |
| TC3-28 | (deferred) | Switch-on smoke on the hosted pilot | after the evaluation |

## 5. Entry and exit

- **Entry:** Plan A's ship rule met (commit 2158dc5); the app work committed on the branch.
- **Exit:** every TC3-01 to TC3-26 passed or its defect fixed and re-tested; the offline,
  integration, clean-install and browser lanes pass on the final commit; TC3-27 and TC3-28
  recorded as deferred.

## 6. Records

Test Log: `docs/testing/cycle-3/test-log.md`. Defects: `docs/testing/cycle-3/defects.md` (DEF-34
onwards) and a DEF card each. Board change logs: `test-results/board_updates_*.json`.

## 7. Completion

`docs/testing/cycle-3/completion-report.md`, accepted by the Lead Architect; the records are
tagged `test-cycle-3-v1.0`.
