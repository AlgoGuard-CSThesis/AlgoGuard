# AlgoGuard test cycle 4: Test Completion Report (release 0.8 and 0.8.1)

Version 1.1 · 2026-12-01 · Status: **draft, for the Lead Architect** · Plan: `test-plan.md` ·
Log: `test-log-v1.1.md` · Defects: `defects.md` · Board: Testing Kanban, cards C4-*, DEF-39 to DEF-43

Version 1.0, accepted on 2026-11-30 and tagged `test-cycle-4-v1.0`, stays unchanged in
`completion-report.md`.

## Revision history

| Version | Date | Change |
|---|---|---|
| 1.0 | 2026-11-30 | The cycle on the branch and on main, up to DEF-41 (Test Log rows 1-39); accepted |
| 1.1 | 2026-12-01 | The switch-on applied on the hosted pilot and checked; the sustained-load test on an idle PC; DEF-41 fixed as release 0.8.1, merged into main as 73bb830 at the Lead Architect's decision and re-tested on main; DEF-42 and DEF-43 found and fixed; the 0.8.1 package for respondents (Test Log v1.1 rows 40 on) |

## 1. Verdict

Release 0.8.1 is on main and is the release for respondents. Release 0.8 (who is connecting:
directions, grouped alerts, addresses and Block, in a left-menu layout) passed its cycle and was
merged as 6b0b7d3 on 2026-11-30. The Lead Architect switched it on in the hosted pilot the same
day (TC4-26), and the read-only checks after it passed: the pilot has 0.8's database and lost no
rows.

DEF-41, found on main by the live capture check, made this PC's own connections count as incoming
when a record starts with the server's packet. Release 0.8.1 fixes it: every flow record is read
from the side that started its connection, and a record in which that side sent nothing (the
server's last packets after a quiet spell) is read by the detector from the side that sent, the
way the detector was trained (variant C). The Lead Architect chose this fix on 2026-12-01 ("merge
and push"). It was merged as 73bb830 and pushed, CI passed on Python 3.14.6 and 3.14.10, and every
lane passed again on main. The live re-tests on the branch found DEF-42 (on Windows, this PC's
broadcast addresses were unknown, already in 0.8.0) and DEF-43 (the live check's own matching).
Both are fixed. All five defects of the cycle are closed.

One test case is not done (section 4): a real Block and Unblock on PC A (TC4-25) needs a person to
answer Windows' permission prompt.

The analyst package is 0.8.1+73bb830 (`C:\Users\Public\Downloads\AlgoGuard-analyst-0.8.1+73bb830.zip`,
90 files, SHA-256 3AEF9A839436A5CF827A080ABF8AF2E460B4E272AA030676DAFF704154185C1F). It replaces
0.8.0+6b0b7d3 for respondents; against it, only BUILD, the version, the analyst guide and the three
changed services differ. 0.8.1 needs no cloud change: the hosted pilot already has 0.8's database.

**What it changes for a person (TC4-11 and TC4-27).** On four recordings of PC A's own browsing
(9.6 minutes, 2,326 flows) the active model raised 115 alerts with 0.8.0 and 119 with 0.8.1, all
false alarms. 0.7 showed all of them in one list. 0.8.0's default Incoming tab showed 12, but 8 of
those were this PC's own connections (DEF-41). 0.8.1's shows 4, and none of this PC's own
connections count as incoming (232 records did with 0.8.0). The other alerts are on the Outgoing
tab, one click away. On live traffic on main (TC4-27), 2 of 10 alerts were incoming, both from the
home network, and no flow at all counted as incoming from the internet (62 of 323 with 0.8.0).

## 2. Results by card

| Card | Test cases | Result |
|---|---|---|
| C4-DOC-01 Test plan | plan v1.0 | Done |
| C4-ENV-01 Environment | TC4-01, TC4-02 | Pass |
| C4-UNT-01 Unit, lint, type check | TC4-03 to TC4-06 | Pass on main (73bb830, release 0.8.1): 1,027 passed, ruff clean, pyright 0, node 11; CI on Python 3.14.6 and 3.14.10. Before: on main 6b0b7d3 (0.8.0) and on the branch (fe9f0c6, 06d9067). DEF-40 found and fixed |
| C4-INT-01 Integration | TC4-07, TC4-08 | Pass on main (73bb830): 124 passed, 6 skipped (opt-in and capture tests). The sustained-load test, which skipped itself on 6b0b7d3 because the PC was busy, passed on an idle PC on 6b0b7d3, on the branch and on 73bb830 |
| C4-SYS-01 Directions | TC4-09 to TC4-11, TC4-27 | Pass. TC4-11 with 0.8.1, on the branch and again on main: 119 alerts, 4 on the Incoming tab, none of this PC's own connections incoming. TC4-27 on main (73bb830): 268 live flows, every one with a direction, none incoming from the internet (62 of 323 with 0.8.0) and none between other devices; all 57 records of the test's own connections outgoing. DEF-41, DEF-42 and DEF-43 found here, all closed |
| C4-SYS-02 The 0.8 pages | TC4-12 to TC4-16 | Pass |
| C4-SEC-01 Block safety | TC4-17 to TC4-20 | Pass (fake PowerShell; no test changed a firewall) |
| C4-USE-01 Usability | TC4-21 | Pass on main (73bb830): 81 pages at 1366 and 390 px, 0 problems, 0 overflow. DEF-39 found and fixed |
| C4-REG-01 Regression and compatibility | TC4-22 to TC4-24, TC4-26 | Pass: 0.7 uploads accepted by the 0.8 database; the switch-on applied and checked (TC4-26); clean install of the package for respondents, 0.8.1+73bb830, with the real bundle; the guide without a direction unchanged |
| (deferred) | TC4-25 | Not executed: needs the Lead Architect |

## 3. Defects

| Defect | Severity | Found by | Fixed in | Status |
|---|---|---|---|---|
| DEF-39 The left menu leaves the alert tables too narrow at 1366 px | Medium | Inspection before TC4-21 | fa2d1ed (icon strip from 992 to 1439 px), fb33aca (names, address pairs and type lists wrap) | Closed |
| DEF-40 A test reads the address pair as one piece of HTML | Low (test only) | TC4-03 | ba15183 | Closed |
| DEF-41 This PC's own connections count as incoming when a record starts with the server's packet | Medium | TC4-27 | 2651970, fe9f0c6, 06d9067 (release 0.8.1), merged as 73bb830 | Closed |
| DEF-42 On Windows this PC's broadcast addresses are unknown, so a device's broadcast to the network counts as between other devices | Low | TC4-27 (DEF-41's re-test) | 06d9067, merged as 73bb830 | Closed |
| DEF-43 The live check matches the test's connections by the local port alone | Low (test only) | TC4-27 (DEF-41's re-test) | 5160f7d, merged as 73bb830 | Closed |

Found and fixed before their commits, so not counted as defects: Python counts multicast addresses
as global (AlgoGuard counts them as your network; TC4-09), and the Incoming tab left out alerts
without a direction without saying so (it now announces them and links to them; TC4-13). A flaw
of the unmerged branch itself (fe9f0c6 could make a multicast or broadcast address the side that
started a flow) was found with DEF-42 and fixed in 06d9067, before the merge; `defects.md`
describes it under DEF-42.

**DEF-41, the decision and the fix.** Version 1.0's candidate fix turned 233 records round and
raised the alerts from 115 to 129. It made 71 records with no packet from the side that started
the connection, a shape found in none of the 167,082 rows of the active model's training file, and
the model flagged 21% of them against 5% of the rest. Variant C keeps the candidate's addresses and
directions, but the detector reads such a record from the side that sent: 119 alerts, 4 on the
Incoming tab. Variant B (turning those records round entirely) also gave 119 alerts but left 71
records of this PC's own connections incoming. The Lead Architect chose variant C, as release
0.8.1, on 2026-12-01.

## 4. Switching 0.8.1 on

1. **Done.** `feature/0.8` merged into main as 6b0b7d3 and pushed; CI run 46345681219 passed.
2. **Done.** The Lead Architect applied 0.8's migration on the hosted pilot (2026-11-30 15:53).
   The read-only checks after it passed (Test Log v1.1 rows 40 and 41).
3. **Done.** `fix/def-41` merged into main as 73bb830 (release 0.8.1) and pushed
   (83d3276..73bb830); CI run 46473469685 passed on Python 3.14.6 and 3.14.10. 0.8.1 needs no
   cloud change. PC A runs the repository folder, so AlgoGuard is 0.8.1 the next time it starts
   there.
4. Respondents get the 0.8.1+73bb830 package. Until a computer runs 0.8 or later, its flows have
   no direction, so its alerts appear under All, and the Incoming tab says so.
5. TC4-25: on PC A, open an address seen in live capture and press Block, answer Yes to Windows,
   check the Blocked page and Windows Defender Firewall (group AlgoGuard), then Unblock.
6. The same session on PC A's own installation shows the directions arriving in the hosted pilot
   and the types on live false alarms (cycle 3's TC3-27 and TC3-28's in-app part).

## 5. Limits and risks

- **Same model, the same false-alarm level.** 0.8.1 changes which side of a record the detector
  reads, not the model. On the recordings 119 of 2,326 flows were flagged (5%; 115 with 0.8.0), 4
  of them on the Incoming tab: about 0.4 incoming alerts a minute of browsing (1.25 with 0.8.0).
- **A connection whose start was not seen.** When the capture missed the packet that started a
  connection, the ports decide: a side on a service port, such as a web or mail port, counts as
  the server. When both ports are of the same kind (for example both temporary, as with some
  peer-to-peer programs and games), the side that sent first counts as the one that started it.
- **Directions already uploaded.** Flows a 0.8.0 computer uploaded keep the direction it gave
  them.
- **Names are kept on each PC.** An administrator looking at another computer's addresses sees no
  names.
- **Block acts on this PC only** and stays until unblocked, even after AlgoGuard is removed (the
  guide says so). It needs Windows' permission prompt; it was tested with a fake PowerShell and the
  read-only commands on PC A, and Block was offered for a live address in every live run; a real
  block waits for TC4-25.
- **Wide screens and long names.** With the walk's 30-character test computer names, Each alert
  still scrolls its Description column sideways at 1366 px, as before 0.7.

## 6. Evidence

- Test Log v1.1 rows 1 to 62 (rows 1 to 39 are also version 1.0, `test-log.md`); defects
  DEF-39 to DEF-43.
- `test-results/release_0_8/measure_directions.md` and `.json` (TC4-11 with 0.8.0).
- `test-results/release_0_8/ui/` (walk report and screenshots on fb33aca, TC4-21) and
  `ui_walk_main_6b0b7d3.json` (the walk on main with 0.8.0).
- `test-results/release_0_8/clean_install.json` (fb33aca) and `clean_install_6b0b7d3.json`, with
  their app logs (TC4-23).
- `test-results/release_0_8/live_directions_1.json` and `live_directions_2.json` (TC4-27 with
  0.8.0; counts only) and `tests/integration/test_live_directions.py` (the opt-in check,
  `RUN_LIVE_DIRECTIONS=1`).
- DEF-41 with 0.8.0: `test-results/release_0_8/def41_orientation_check.py` and `.json`.
- Switch-on: `pilot_dry_run_20261130.txt`, `pilot_before_switchon.json`,
  `pilot_api_before_switchon.json`, `pilot_after_switchon.json`, `pilot_api_after_switchon.json`,
  `pilot_switchon_check.py`, `pilot_api_probe.py`; sustained load on an idle PC:
  `sustained_load_6b0b7d3.json`.
- Release 0.8.1, `test-results/release_0_8_1/`: `def41_fix_check`, `def41_variants` and
  `def41_verdict_changes` (`.py` and `.json`); the live checks `live_directions_fe9f0c6.json`,
  `live_directions_06d9067.json`, `live_directions_06d9067_2.json` and
  `live_directions_73bb830.json`; the sustained-load reports on fe9f0c6, 06d9067 and 73bb830; the
  walks `ui_walk_5160f7d.json` and `ui_walk_73bb830.json`; the clean installs
  `clean_install_5160f7d.json` and `clean_install_73bb830.json`, with their app logs.
- Board change logs `test-results/board_updates_20261130_*.json` and
  `board_updates_20261201_*.json`.

## 7. Acceptance

Draft for the Lead Architect. Accepting it closes cycle 4's records as version 1.1, tagged
`test-cycle-4-v1.1`. TC4-25 can be added before acceptance, or stay deferred with its steps in
section 4.
