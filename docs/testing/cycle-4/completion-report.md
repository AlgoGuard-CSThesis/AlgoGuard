# AlgoGuard test cycle 4: Test Completion Report (release 0.8)

Version 1.0 · 2026-11-30 · Status: **accepted by the Lead Architect** · Plan: `test-plan.md` ·
Log: `test-log.md` · Defects: `defects.md` · Board: Testing Kanban, cards C4-*, DEF-39 to DEF-41

## 1. Verdict

Release 0.8 (who is connecting: directions, grouped alerts, addresses and Block, in a left-menu
layout) passed its cycle and is on main. It was merged as 6b0b7d3 on 2026-11-30 at the Lead
Architect's word ("accept"), pushed, and passed CI on Python 3.14.6 and 3.14.10. Every lane ran
again on main: offline, integration, browser walk, clean install, and a new check that captures
PC A's own live traffic (TC4-27).

Three defects were found. DEF-39 (the new menu narrowed the alert tables at 1366 px) and DEF-40
(an older test read the address pair as one piece of HTML) were found on the branch and fixed.
DEF-41 was found on main by the live capture check: this PC's own connections count as incoming
when a record starts with the server's packet, about one live flow in five. DEF-41 is open: its
fix changes what the detector reads, so it waits for the Lead Architect's decision (section 3).

Two test cases are not done yet (section 4). The switch-on on the hosted pilot (TC4-26) is
prepared and checked read-only, but applying it is left to the Lead Architect, because it changes
the live pilot. A real Block and Unblock on PC A (TC4-25) needs a person to answer Windows'
permission prompt.

The analyst package is 0.8.0+6b0b7d3 (`C:\Users\Public\Downloads\AlgoGuard-analyst-0.8.0+6b0b7d3.zip`,
90 files, SHA-256 404A817DDF2EFE2564330B65AC016A0EA0E99CD749977A95F4352B876AC66992). Its files are
those of 0.8.0+fb33aca, tested on the branch, except BUILD. Respondents should get it after the
switch-on: before it, 0.8 works but uploads no directions, and its pages say so.

**What it changes for a person (TC4-11).** On four recordings of PC A's own browsing (9.6 minutes,
2,326 flows) the active model raised 115 alerts, all false alarms. 0.7 showed all 115; 0.8's default
Incoming tab shows 12, about 90% fewer, because browsing is outgoing. Outgoing alerts are kept and
one click away. Grouping by address barely helps on browsing (106 groups, one per site); it is for
one address acting many times, such as a scan. DEF-41 matters here: 8 of those 12 are this PC's own
connections that 0.8 counts as incoming, so 4 alerts are really incoming. On live traffic (TC4-27)
1 alert of 27, and 1 of 26 in the second run, was incoming.

## 2. Results by card

| Card | Test cases | Result |
|---|---|---|
| C4-DOC-01 Test plan | plan v1.0 | Done |
| C4-ENV-01 Environment | TC4-01, TC4-02 | Pass |
| C4-UNT-01 Unit, lint, type check | TC4-03 to TC4-06 | Pass on main (6b0b7d3): 1,009 passed, 1 skipped (the launcher window test skips itself when Tk does not start; on its own 87 of 87 passed), ruff clean, pyright 0, node 11; CI on Python 3.14.6 and 3.14.10. DEF-40 found by the first final run on fb33aca and fixed |
| C4-INT-01 Integration | TC4-07, TC4-08 | Pass on main: 123 passed, 7 skipped (opt-in and administrator-only tests, and the sustained-load test, which skipped itself because the PC was busy; it passed on 44a6a48) |
| C4-SYS-01 Directions | TC4-09 to TC4-11, TC4-27 | TC4-09 to TC4-11 Pass: 115 alerts to 12 on the Incoming tab (8 of them DEF-41). TC4-27 on main: every live flow gets a direction and this PC's new connections come out outgoing, but **DEF-41** (open) |
| C4-SYS-02 The 0.8 pages | TC4-12 to TC4-16 | Pass |
| C4-SEC-01 Block safety | TC4-17 to TC4-20 | Pass (fake PowerShell; no test changed a firewall) |
| C4-USE-01 Usability | TC4-21 | Pass after DEF-39: 81 pages, 0 problems, 0 overflow on fb33aca and again on main; screenshots checked at 1366 px |
| C4-REG-01 Regression and compatibility | TC4-22 to TC4-24 | Pass: 0.7 uploads accepted by the 0.8 database; clean installs of 0.8.0+fb33aca and of the package for respondents, 0.8.0+6b0b7d3, with the real bundle; the guide without a direction unchanged |
| (deferred) | TC4-25, TC4-26 | TC4-26 prepared and checked read-only (Test Log row 32); applying it, and TC4-25, not executed |

## 3. Defects

| Defect | Severity | Found by | Fixed in | Status |
|---|---|---|---|---|
| DEF-39 The left menu leaves the alert tables too narrow at 1366 px | Medium | Inspection before TC4-21 | fa2d1ed (icon strip from 992 to 1439 px), fb33aca (names, address pairs and type lists wrap) | Closed |
| DEF-40 A test reads the address pair as one piece of HTML | Low (test only) | TC4-03 | ba15183 | Closed |
| DEF-41 This PC's own connections count as incoming when a record starts with the server's packet | Medium | TC4-27 | - | Open |

Found and fixed before their commits, so not counted as defects: Python counts multicast addresses
as global (AlgoGuard counts them as your network; TC4-09), and the Incoming tab left out alerts
without a direction without saying so (it now announces them and links to them; TC4-13).

**DEF-41, the decision it needs.** The flow tracker gives each record the direction of its first
packet. After 15 quiet seconds a connection's next record starts fresh, often with the server's
packet, and a connection already open when the capture starts begins the same way. The candidate
fix, measured on the four recordings and not applied, orients every record from the side that
started the connection and turns the record round, byte and packet counts included, before the
model reads it: the Incoming tab falls from 12 alerts to 4 and none of this PC's own connections
stay incoming, but the model reads 233 records the other way round and the alerts rise from 115 to
129, all outgoing. The choices are (a) apply the fix as 0.8.1 and measure again, (b) fix only the
label, which needs a database change, or (c) keep 0.8 as it is and say so in the guide.

## 4. Switching 0.8 on

1. **Done.** `feature/0.8` merged into main as 6b0b7d3 and pushed (3f1aa6e..6b0b7d3); CI run
   46345681219 passed on Python 3.14.6 and 3.14.10. PC A runs the repository folder, so AlgoGuard
   is 0.8 the next time it starts there.
2. **Prepared, waiting for the Lead Architect.** On the hosted pilot, `--status` and `--dry-run`
   show only `20261130010000_network_sides.sql` pending (Test Log row 32). In the repository
   folder: `venv\Scripts\python.exe cloud_migrate.py --yes`. It adds a column and three functions;
   0.7 and 0.6.1 computers keep uploading (TC4-22). Then, read-only:
   `venv\Scripts\python.exe test-results\release_0_8\pilot_switchon_check.py . <out.json>` and
   `venv\Scripts\python.exe test-results\release_0_8\pilot_api_probe.py . <out.json>`. Expected:
   the column and its check, the five new view columns, the three functions running as the
   caller for signed-in users only, and the API answering an anonymous call with "permission
   denied" instead of "does not exist".
3. Respondents get the 0.8.0+6b0b7d3 package after step 2 (or 0.8.1, if DEF-41 is fixed first).
   Until a computer runs 0.8 its flows have no direction, so its alerts appear under All, and the
   Incoming tab says so.
4. TC4-25: on PC A, open an address seen in live capture and press Block, answer Yes to Windows,
   check the Blocked page and Windows Defender Firewall (group AlgoGuard), then Unblock.
5. The same session on PC A's own installation, after step 2, shows the directions arriving in
   the hosted pilot and the types on live false alarms (cycle 3's TC3-27 and TC3-28's in-app
   part).

## 5. Limits and risks

- **Not switched on yet.** Until step 2 runs, 0.8 computers upload without directions; nothing
  breaks.
- **DEF-41 (open).** A record that starts with the other side's packet, after 15 quiet seconds or
  because the connection was open before the capture, counts the wrong way round: about one live
  flow in five on PC A, and 8 of the 12 Incoming alerts on the recordings.
- **Same model, same false-alarm rate.** 0.8 changes what is shown first, not how often normal
  browsing is flagged (about 4 in 100 flows). About 1.25 incoming alerts a minute remained on the
  recordings (0.4 a minute without DEF-41).
- **Names are kept on each PC.** An administrator looking at another computer's addresses sees no
  names.
- **Block acts on this PC only** and stays until unblocked, even after AlgoGuard is removed (the
  guide says so). It needs Windows' permission prompt; it was tested with a fake PowerShell and the
  read-only commands on PC A, and Block was offered for a live address on main (TC4-27); a real
  block waits for TC4-25.
- **Wide screens and long names.** With the walk's 30-character test computer names, Each alert
  still scrolls its Description column sideways at 1366 px, as before 0.7.
- **The sustained-load test was not run on main:** the PC was in use both times (it skips itself
  above half the CPU, DEF-25). The upload path it measures is unchanged since 44a6a48, where it
  passed.

## 6. Evidence

- Test Log rows 1 to 39; defects DEF-39 to DEF-41.
- `test-results/release_0_8/measure_directions.md` and `.json` (TC4-11).
- `test-results/release_0_8/ui/` (walk report and screenshots on fb33aca, TC4-21) and
  `ui_walk_main_6b0b7d3.json` (the walk on main).
- `test-results/release_0_8/clean_install.json` (fb33aca) and `clean_install_6b0b7d3.json`
  (main), with their app logs (TC4-23).
- `test-results/release_0_8/live_directions_1.json` and `live_directions_2.json` (TC4-27; counts
  only) and `tests/integration/test_live_directions.py` (the opt-in check, `RUN_LIVE_DIRECTIONS=1`).
- DEF-41: `test-results/release_0_8/def41_orientation_check.py` and `.json`.
- Switch-on: `pilot_dry_run_20261130.txt`, `pilot_before_switchon.json`,
  `pilot_api_before_switchon.json`, `pilot_switchon_check.py`, `pilot_api_probe.py`.
- Board change logs `test-results/board_updates_20261130_*.json`.

## 7. Acceptance

Accepted by the Lead Architect on 2026-11-30 ("make everything run on the latest patch accept and
do testings"), for the results as drafted then. DEF-41 was found afterwards by TC4-27 and is open.
Its decision and fix go into version 1.1 of these records, with TC4-26's apply step and the
read-only checks after it, TC4-25 (a real Block and Unblock on PC A), the live check on PC A's own
installation against the hosted pilot, and the sustained-load test on an idle PC. The records are
tagged `test-cycle-4-v1.0`.
