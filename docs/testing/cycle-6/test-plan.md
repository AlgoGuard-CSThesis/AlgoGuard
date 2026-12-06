# AlgoGuard test cycle 6: test plan (release 0.9, port-scan check)

Version 1.0 · 2026-12-06 · Board: Testing Kanban, cards C6-* · Defect under test: DEF-52
(`docs/testing/cycle-5/defects.md`)

## 1. Purpose

Test release 0.9, which adds AlgoGuard's port-scan check: one device trying at least 20 distinct
ports of another within 60 seconds is an Attack of type Reconnaissance (port scan). It answers
DEF-52, found in cycle 5: on PC A's live traffic a phone's port scan was flagged no more often
than harmless traffic, and never as Reconnaissance. Cycle 5's records stay as they are.

## 2. Scope

**In:** the check itself (`services/scan_detector.py`); both Live Monitors (cloud mode and local
mode) with packet-file replays; what is uploaded, including to a cloud without the 0.9 update;
the database migration `20261206010000_port_scan_check.sql` on the local stack; the pages that
show a type; every regression lane; the live re-test of DEF-52 with the Lead Architect's phone
after the release is switched on.

**Out:** host sweeps (one device to many hosts on one port: a rule for them would fire on
ordinary browsing and needs its own evidence first); false-alarm reduction and CIC-IDS2017
training data (later parts of the same design); the hosted pilot before the Lead Architect's
word.

## 3. Build and environment

- Build: branch `feature/0.9` in its own work folder (`C:\Users\sanmi\AlgoGuard-0.9`), from main
  at 55b8eeb, so PC A's running copy stays on main. Each Test Log row names its commit.
- Lanes: the offline suite, Ruff, Pyright, the browser-script tests (Node), the integration lane
  on the local Supabase stack (Docker), the browser walk, a clean install.
- Evidence of normal traffic: PC A's recorded captures from DEF-19 and run 13 (not in the
  repository; the test reads them from `SCAN_CHECK_RECORDINGS`, else skips them).
- Evidence of a scan: the 235 probes of cycle 5's session 101 as the hosted pilot stored them
  (`tests/data/phone_scan_session101.csv`, ports and seconds only).

## 4. Test cases

| ID | Card | Test case | Expected | How |
|---|---|---|---|---|
| TC6-01 | C6-UNT-01 | The check on its own | A scan is caught at exactly the 20th distinct port within 60 s; repeats, older ports, group and broadcast addresses, missing ports or times are not counted; TCP and UDP count apart; memory bounded; the cycle 5 phone scan caught at its 20th probe; PC A's 8 recordings of normal use give no hit | `tests/test_scan_detector.py` |
| TC6-02 | C6-SYS-01 | A packet-file replay of a scan, cloud and local mode | From the 20th port: Attack, confidence 100%, Reconnaissance (port scan), alert severity Medium with the check's description; the model's attack score unchanged; ordinary sessions keep the model's verdict; a sample (CSV) replay never reports a scan; a cloud without the 0.9 update takes every flow, with the model's own type | `tests/test_release_0_9.py`, `tests/test_traffic_sources.py` |
| TC6-03 | C6-INT-01 | The migration on the local stack | Port-scan rows stored with and without the type model's guesses; every invalid combination still refused; 0.7 and 0.8 uploads still taken; the support function answers signed-in callers only | `tests/integration/test_port_scan_policy.py` |
| TC6-04 | C6-REG-01 | Regression | Offline suite, Ruff, Pyright, Node tests and the integration lane pass | The lanes on the branch's last commit |
| TC6-05 | C6-SYS-01 | The pages | The Live Monitor feed, Alerts, the Dashboard and reports read "Reconnaissance (port scan)" with no percentage; model types unchanged; the browser walk passes | `tests/scan_feed.test.cjs`, `tests/test_release_0_9.py`, `tests/integration/test_ui_walk.py` |
| TC6-06 | C6-SYS-02 | DEF-52 re-test on live traffic | The phone's port scan of PC A (cycle 5's TC5-03 steps) raises Reconnaissance (port scan) alerts for the phone, from its 20th port | After the merge, the hosted pilot's migration and switch-on, with the Lead Architect |
| TC6-07 | C6-DOC-02 | Completion | Results, DEF-52's outcome and what is left | Completion report |

## 5. Entry and exit

- **Entry:** cycle 5's DEF-52 recorded; the design (part 1) agreed in outline by the Lead
  Architect ("All three, in order").
- **Exit:** TC6-01 to TC6-05 pass on the branch; TC6-06 run after switch-on (or recorded as Not
  run, with the reason); the completion report accepted by the Lead Architect.

## 6. Records

Test Log: `docs/testing/cycle-6/test-log.md`. New defects, if any: `docs/testing/cycle-6/defects.md`
(from DEF-53) and a DEF card each. Board change logs: `test-results/board_updates_*.json`.

## 7. Completion

`docs/testing/cycle-6/completion-report.md`, accepted by the Lead Architect; the records are
tagged `test-cycle-6-v1.0`.
