# AlgoGuard test cycle 4: Test Completion Report (release 0.8 to 0.8.4)

Version 1.2 · 2026-12-03 · Status: **accepted by the Lead Architect** · Plan: `test-plan.md` ·
Log: `test-log-v1.2.md` · Defects: `defects.md` · Board: Testing Kanban, cards C4-*, DEF-39 to
DEF-51

Version 1.1, accepted on 2026-12-01 and tagged `test-cycle-4-v1.1`, stays unchanged in
`completion-report-v1.1.md`; version 1.0, tagged `test-cycle-4-v1.0`, in `completion-report.md`.

## Revision history

| Version | Date | Change |
|---|---|---|
| 1.0 | 2026-11-30 | The cycle on the branch and on main, up to DEF-41 (Test Log rows 1-39); accepted |
| 1.1 | 2026-12-01 | The switch-on applied on the hosted pilot and checked; the sustained-load test on an idle PC; DEF-41 fixed as release 0.8.1, merged into main as 73bb830 at the Lead Architect's decision and re-tested on main; DEF-42 and DEF-43 found and fixed; the 0.8.1 package for respondents (Test Log v1.1 rows 40 on); on PC A's own installation the live session in the hosted pilot and a real Block and Unblock (TC4-25), which found DEF-44; release 0.8.2 (DEF-44's fix and the Lead Architect's request that success messages fade) on branch `fix/0.8.2`, DEF-45 found and fixed there, merged into main as 8790741 and pushed, DEF-46 found and fixed on main; the review of the pages at the Lead Architect's request found DEF-47 and DEF-48, fixed on main as release 0.8.3, pushed; DEF-44 checked on PC A; all defects closed (rows 63 to 85); accepted |
| 1.2 | 2026-12-03 | Release 0.8.4 (Test Log v1.2 rows 86 to 100): the attack-type model's estimate for all nine types, and the closest two with their estimates for "Type unclear", at the Lead Architect's request; respondents download AlgoGuard from GitHub instead of an analyst zip; the clean install now of the GitHub download; the review of 0.8.4's pages found DEF-49 and DEF-50, and the type check DEF-51 in one of their tests, all fixed on the branch; every lane passed again; merged into main and pushed, CI passed; GitHub's Download ZIP checked; accepted |

## 1. Verdict

Release 0.8.4 is on main, pushed, with CI passed, and is the release for respondents, who from
now on download it from the repository's GitHub page (Code, then Download ZIP) instead of an
analyst zip (section 4).

**Release 0.8.4** (Test Log v1.2 rows 86 to 100). At the Lead Architect's request AlgoGuard
shows the attack-type model's estimate for all nine types where this computer shows its own
results: on Manual Prediction as a list with bars and a caption saying it is an estimate, not a
certainty, and on the Live Monitor's feed, closed, as "All 9 types" under each attack. "Type
unclear" now names its two closest types with their estimates (for example "DoS 41% or Exploits
38%") on Alerts, an address's page and the What to do guide. The nine estimates stay on this
computer; the cloud keeps the two closest, as since 0.7, so 0.8.4 needs no cloud or database
change. The new tests fail on 0.8.3's code and pass on 0.8.4's. The review of 0.8.4's pages found
two layout faults of its own, DEF-49 and DEF-50, and the type check then found a fault in one of
their new tests, DEF-51; all three were fixed on the branch before the merge. On 484200d, with
DEF-49 and DEF-50 fixed, the integration lane, the browser walk (with a new check of the feed's
lists) and the clean install of the GitHub download passed; on c03379f, DEF-51's fix (one test),
the offline suite, lint, type check and Node tests passed (rows 94 to 98). It was merged into main
as 1797e70 and pushed (5e47374..1797e70); CI run 47013283145 passed on Python 3.14.6 and 3.14.10
(row 99). GitHub's own Download ZIP of main was then downloaded and checked: it is that commit,
file for file, and it sets up (row 100).

Release 0.8.3 was the release for respondents until 0.8.4. Release 0.8 (who is connecting:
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
Both are fixed. DEF-39 to DEF-43 are closed.

Every test case is now executed. On 2026-12-01, PC A's own installation (main, 0.8.1) ran live
capture signed in to the hosted pilot: every stored flow arrived with its direction, none incoming
from the internet, and the live false alarms carry attack types (TC4-27 in the pilot, row 63).
TC4-25, a real Block and Unblock on PC A, passed with AlgoGuard running as administrator: the two
Windows Firewall rules (inbound and outbound) appeared, the Blocked page listed them, Unblock
removed them, and the pilot's audit log recorded both (row 64). It found **DEF-44**: the question
before Block and Unblock, and the address page, said Windows would ask for administrator
permission, but Windows does not ask when AlgoGuard already runs as administrator (wording only).
After it the Lead Architect asked that success messages fade instead of staying until closed (a
change, not a defect, row 66).

**Release 0.8.2**, on branch `fix/0.8.2`, fixes DEF-44 (the question and the page mention Windows'
permission only when Windows will ask) and makes a message that something worked fade after eight
seconds, held while pointed at; warnings and errors stay until closed. Its lanes passed on the
branch (rows 67 to 72); the browser walk now also checks the fading in a real browser, and its
first run found a flaw in that new check (DEF-45, test only), fixed on the branch. With AlgoGuard
closed on PC A, the Lead Architect chose "Merge and push": 0.8.2 was merged as 8790741 and pushed.
Its first CI run stopped at the lint step on three long lines in two evidence scripts of that
day's records (DEF-46, records only), fixed in 25e0e3a; CI then passed on both Pythons, and the
offline suite passed on main (a first run lost the launcher window's logo once, a passing fault
of this PC's test environment; rows 73 to 76).

**Release 0.8.3.** Asked to check the UI, the review of the pages found two layout faults, both
older than 0.8.2: in the grouped Alerts view the Act column's cell did not fill its row (DEF-47),
and at 1366 px the Live Monitor's feed hid its Saved column, and for the sample replay also
Actual, behind a sideways scroll (DEF-48). The Lead Architect chose to fix them before the package
goes to respondents. The browser walk was given two checks first (every table cell laid out as a
cell, and no sideways scroll in the feed at 1366 px); both failed on 0.8.2 and pass on 0.8.3,
committed on main as 3afb525 (rows 77 to 83), pushed, with CI passed (row 84). Last, DEF-44 was
checked on PC A with 0.8.3 running as administrator (row 85). All ten defects of the cycle,
DEF-39 to DEF-48, are closed.

Until 0.8.4 the analyst package for respondents was 0.8.3+3afb525, passed by a clean install
from the same commit (row 83). At the Lead Architect's request (row 87) respondents now download
AlgoGuard from GitHub, and the five analyst zips kept in `C:\Users\Public\Downloads` were
deleted. The clean install now installs exactly that download (`CLEAN_INSTALL_SOURCE=github`). No
0.8 release needs a cloud change beyond 0.8's migration, which the hosted pilot already has.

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
| C4-UNT-01 Unit, lint, type check | TC4-03 to TC4-06 | Pass on main (73bb830, release 0.8.1): 1,027 passed, ruff clean, pyright 0, node 11; CI on Python 3.14.6 and 3.14.10. Before: on main 6b0b7d3 (0.8.0) and on the branch (fe9f0c6, 06d9067). DEF-40 found and fixed. Release 0.8.2 on branch `fix/0.8.2` (4cd784a): 1,030 passed, ruff clean, pyright 0, node 16 (5 new for the fading messages); on main 25e0e3a 1,030 passed and CI passed on both Pythons, after DEF-46 (lint on records) was found and fixed. Release 0.8.3 (3afb525): 1,030 passed, ruff clean, pyright 0, node 16. Release 0.8.4 on its branch (015808b, 24716df): 1,036 passed, ruff clean, pyright 0, node 18 (2 new); the new tests fail on 0.8.3's code; on 484200d DEF-51 found (pyright, test only), fixed in c03379f: 1,038 passed, pyright 0; CI run 47013283145 on main passed on both Pythons |
| C4-INT-01 Integration | TC4-07, TC4-08 | Pass on main (73bb830): 124 passed, 6 skipped (opt-in and capture tests). The sustained-load test, which skipped itself on 6b0b7d3 because the PC was busy, passed on an idle PC on 6b0b7d3, on the branch and on 73bb830. Release 0.8.2 on its branch and 0.8.3 on main: 124 passed, 6 skipped, the sustained-load test among the passed. Release 0.8.4 on its branch (24716df and 484200d): 124 passed, 6 skipped |
| C4-SYS-01 Directions | TC4-09 to TC4-11, TC4-27 | Pass. TC4-11 with 0.8.1, on the branch and again on main: 119 alerts, 4 on the Incoming tab, none of this PC's own connections incoming. TC4-27 on main (73bb830): 268 live flows, every one with a direction, none incoming from the internet (62 of 323 with 0.8.0) and none between other devices; all 57 records of the test's own connections outgoing. On PC A's own installation in the hosted pilot (main cdcadaa, 0.8.1): the 300 stored live flows all with a direction, none incoming from the internet, the 4 live false alarms all typed. DEF-41, DEF-42 and DEF-43 found here, all closed |
| C4-SYS-02 The 0.8 pages | TC4-12 to TC4-16 | Pass |
| C4-SEC-01 Block safety | TC4-17 to TC4-20, TC4-25 | Pass. TC4-17 to TC4-20 with a fake PowerShell; TC4-25 a real Block and Unblock on PC A (2026-12-01): two rules added and removed, both recorded in the pilot's audit log. DEF-44 found (wording), fixed in 0.8.2 and checked on PC A with 0.8.3: closed |
| C4-USE-01 Usability | TC4-21 | Pass on main (73bb830): 81 pages at 1366 and 390 px, 0 problems, 0 overflow. DEF-39 found and fixed. Release 0.8.2 on its branch (e868f49): 83 pages, 0 problems, 0 overflow, and the new check that a success message stays while pointed at and then fades, at both widths; DEF-45 (the check's own flaw) found and fixed. The Lead Architect's request that success messages fade is in 0.8.2. The review of the pages on main found DEF-47 and DEF-48 (layout, since 0.8.0); the walk was given checks for both, which failed on 0.8.2 and pass on 0.8.3 (3afb525): 83 pages, 0 problems, 0 overflow, no cell out of the table layout, the Live Monitor's feed without a sideways scroll at 1366 px. Release 0.8.4: the walk's new check (as many closed "All 9 types" lists as typed attack rows in the feed, 9 types each) passed; the review of 0.8.4's pages found DEF-49 and DEF-50, fixed on the branch |
| C4-REG-01 Regression and compatibility | TC4-22 to TC4-24, TC4-26 | Pass: 0.7 uploads accepted by the 0.8 database; the switch-on applied and checked (TC4-26); clean install of the package for respondents, 0.8.1+73bb830, with the real bundle; the guide without a direction unchanged. Clean install of 0.8.2+4cd784a from its branch, and of 0.8.3+3afb525, the package for respondents, on main. Release 0.8.4: clean install of the GitHub download (the whole repository, 1,283 files) on 24716df and 484200d; after the push, GitHub's own Download ZIP of main checked against 1797e70 and set up |

## 3. Defects

| Defect | Severity | Found by | Fixed in | Status |
|---|---|---|---|---|
| DEF-39 The left menu leaves the alert tables too narrow at 1366 px | Medium | Inspection before TC4-21 | fa2d1ed (icon strip from 992 to 1439 px), fb33aca (names, address pairs and type lists wrap) | Closed |
| DEF-40 A test reads the address pair as one piece of HTML | Low (test only) | TC4-03 | ba15183 | Closed |
| DEF-41 This PC's own connections count as incoming when a record starts with the server's packet | Medium | TC4-27 | 2651970, fe9f0c6, 06d9067 (release 0.8.1), merged as 73bb830 | Closed |
| DEF-42 On Windows this PC's broadcast addresses are unknown, so a device's broadcast to the network counts as between other devices | Low | TC4-27 (DEF-41's re-test) | 06d9067, merged as 73bb830 | Closed |
| DEF-43 The live check matches the test's connections by the local port alone | Low (test only) | TC4-27 (DEF-41's re-test) | 5160f7d, merged as 73bb830 | Closed |
| DEF-44 The question before Block and Unblock says Windows will ask for permission when AlgoGuard runs as administrator | Low (wording only) | TC4-25 | 4cd784a (release 0.8.2), merged as 8790741 | Closed |
| DEF-45 The walk's new fade check leaves a page while the browser still fetches its icon | Low (test only) | TC4-21 on 4cd784a | e868f49, merged as 8790741 | Closed |
| DEF-46 Two evidence scripts in the records have lines longer than the lint allows | Low (records only) | TC4-04 on main after 0.8.2's merge, and CI | 25e0e3a | Closed |
| DEF-47 In the grouped Alerts view the Act column does not fill its row | Low (layout) | Review of the pages on main | 3afb525 (release 0.8.3) | Closed |
| DEF-48 At 1366 px the Live Monitor's feed hides its Saved column behind a sideways scroll | Low (layout) | Review of the pages on main | 3afb525 (release 0.8.3) | Closed |
| DEF-49 Manual Prediction's "Type estimates" heading is drawn at the browser's default size | Low (layout) | Review of 0.8.4's pages on its branch | 484200d (release 0.8.4), merged as 1797e70 | Closed |
| DEF-50 A "Type unclear" alert's closest guesses wrap between a type and its estimate | Low (layout) | Review of 0.8.4's pages on its branch | 484200d (release 0.8.4), merged as 1797e70 | Closed |
| DEF-51 DEF-49's test reads a regular-expression match without checking that one was found | Low (test only) | TC4-05 on 484200d | c03379f, merged as 1797e70 | Closed |

Not defects: at the Lead Architect's request 0.8.4 shows every attack type's estimate and
respondents download AlgoGuard from GitHub (Test Log v1.2 rows 86 and 87). After TC4-25 the Lead
Architect asked that the messages at the top of a page
disappear after a while (Test Log v1.1 row 66). Release 0.8.2 makes a message that something
worked fade after eight seconds, held while pointed at or while the keyboard is in it; warnings
and errors stay until closed.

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

## 4. Switching 0.8.1 to 0.8.4 on

1. **Done.** `feature/0.8` merged into main as 6b0b7d3 and pushed; CI run 46345681219 passed.
2. **Done.** The Lead Architect applied 0.8's migration on the hosted pilot (2026-11-30 15:53).
   The read-only checks after it passed (Test Log v1.1 rows 40 and 41).
3. **Done.** `fix/def-41` merged into main as 73bb830 (release 0.8.1) and pushed
   (83d3276..73bb830); CI run 46473469685 passed on Python 3.14.6 and 3.14.10. 0.8.1 needs no
   cloud change. PC A runs the repository folder, so AlgoGuard is 0.8.1 the next time it starts
   there.
4. The 0.8.1+73bb830 package was built but not sent; 0.8.3's replaces it (step 8). Until a
   computer runs 0.8 or later, its flows have no direction, so its alerts appear under All, and
   the Incoming tab says so.
5. **Done (2026-12-01).** TC4-25 on PC A: Block and Unblock of an address seen in live capture,
   with AlgoGuard running as administrator, so without Windows' prompt; the rules checked in
   Windows Firewall and in the pilot's audit log (Test Log v1.1 row 64). DEF-44 found (row 65).
6. **Done (2026-12-01).** PC A's own installation in the hosted pilot: every stored live flow with
   its direction, the live false alarms typed (row 63; cycle 3's TC3-27 and TC3-28's in-app part).
7. **Done (2026-12-01).** Release 0.8.2: with AlgoGuard closed on PC A, `fix/0.8.2` merged into
   main as 8790741 and pushed; DEF-46 fixed in 25e0e3a, pushed; CI run 46541964855 passed on both
   Pythons; the offline suite passed on main (rows 73 to 76).
8. **Done (2026-12-01).** Release 0.8.3, committed on main as 3afb525, every lane passed (rows
   77 to 83); pushed with the records at the Lead Architect's "Push now" (25e0e3a..3383af8), CI
   run 46552171393 passed on both Pythons (row 84). Respondents get
   `AlgoGuard-analyst-0.8.3+3afb525.zip`. No cloud change.
9. **Done (2026-12-01).** On PC A, AlgoGuard 0.8.3 started as administrator: the page of an
   address seen in live capture says "It is running as administrator, so Windows will not ask for
   permission." DEF-44 closed (row 85).
10. **Done (2026-12-03).** Release 0.8.4: `feature/0.8.4` merged into main as 1797e70 and pushed
    (5e47374..1797e70); CI run 47013283145 passed on both Pythons (row 99). No cloud change.
    Respondents download AlgoGuard from the repository's GitHub page (Code, then Download ZIP),
    which was checked to be 1797e70, file for file, and to set up (row 100); the analyst guide's
    section 11 tells an installed computer how to update in place, keeping its approval. PC A
    runs the repository folder, so AlgoGuard is 0.8.4 the next time it starts there.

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
  guide says so). It needs administrator rights: Windows asks for permission unless AlgoGuard
  already runs as administrator. The real Block and Unblock on PC A (TC4-25) ran with AlgoGuard as
  administrator, so without the prompt; the prompt itself (a person answering Yes or No) was
  tested with a fake PowerShell only.
- **Messages that fade** (0.8.2). A success message stays for eight seconds unless pointed at; a
  person who looks away may miss it. Warnings and errors, which matter more, stay until closed.
- **Wide screens and long names.** With the walk's 30-character test computer names, Each alert
  still scrolls its Description column sideways at 1366 px, as before 0.7.
- **The Live Monitor at other widths** (0.8.3). The walk measures the feed at 1366 px only. From
  1440 px the menu stays open and the content is narrower, so the sample replay's widest rows may
  still need a short sideways scroll there; and a long IPv6 address can widen the feed at any
  width. Beside the feed, the chart panel is narrower than before, and its cards wrap their text.
- **Type estimates are the model's, not certainties** (0.8.4). They are the type model's
  probabilities and, like the attack score, not calibrated: on traffic unlike its training data
  they can be confidently wrong. Backdoor, Shellcode and Worms are listed but never named, because
  the model cannot tell them apart reliably; the caption says so. The nine estimates stay on the
  computer that made them: an administrator looking at another computer's alerts sees the two
  closest only.
- **Manual Prediction's list in the walk** (0.8.4). The walk's own manual flow gives Normal, so
  its screenshots show no Type estimates; the list is checked by unit tests and by the one-off
  render of row 92, and the feed's list by the walk.
- **The GitHub download is the whole repository** (0.8.4): with the maintainer's tools, tests and
  records, which an analyst never runs. It holds no model, no database and no privileged key
  (row 91 and its rerun on the final commit). Respondents need the repository to stay public, and
  a person who downloads it again gets main as it is that day.

## 6. Evidence

- Test Log v1.2 rows 1 to 100 (rows 1 to 85 are also version 1.1, `test-log-v1.1.md`, and rows
  1 to 39 version 1.0, `test-log.md`); defects DEF-39 to DEF-51.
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
- PC A's own installation (2026-12-01), also in `test-results/release_0_8_1/`:
  `pilot_live_pc_a.py` and `.json` (the live session in the hosted pilot, counts only);
  `tc4_25_firewall_watch.ps1` and `.log` (Windows Firewall during TC4-25, address and account
  replaced), `tc4_25_firewall_audit.py` and `.txt` (the pilot's audit entries).
- Release 0.8.2, `test-results/release_0_8_2/` (on main since the merge): the walks
  `ui_walk_4cd784a.json` (DEF-45) and `ui_walk_e868f49.json`, and the clean install
  `clean_install_4cd784a.json`, with its app log.
- Release 0.8.3, `test-results/release_0_8_3/`: the walks `ui_walk_before_fix_25e0e3a.json`
  (the new checks failing on 0.8.2), `ui_walk_with_fix_before_commit.json` and
  `ui_walk_3afb525.json`, and the clean install `clean_install_3afb525.json`, with its app log.
- Release 0.8.4, `test-results/release_0_8_4/`: `red_check_015808b.txt` (the new tests on 0.8.3's
  code); the walks `ui_walk_24716df.json` and `ui_walk_484200d.json`; the clean installs of the
  GitHub download `clean_install_24716df.json` and `clean_install_484200d.json`, with their app
  logs; DEF-49 and DEF-50: `test_render_pages_084.py`, `shoot_pages_084.py` and the screenshots
  before and after; GitHub's Download ZIP: `verify_github_zip.py` and
  `github_zip_check_1797e70.txt`, `setup_smoke_github.ps1` and `setup_smoke_github_1797e70.txt`.
- Board change logs `test-results/board_updates_20261130_*.json`,
  `board_updates_20261201_*.json` and `board_updates_20261203_*.json`.

## 7. Acceptance

Accepted by the Lead Architect on 2026-12-03 ("accept"). Cycle 4's records close as version 1.2,
tagged `test-cycle-4-v1.2`: every test case of release 0.8.4 executed, 0.8.4 merged and pushed
with CI passed, GitHub's Download ZIP checked, and every defect of the cycle, DEF-39 to DEF-51,
closed. Respondents download AlgoGuard 0.8.4 from GitHub.

Version 1.1:

Accepted by the Lead Architect on 2026-12-01 ("accept"). Cycle 4's records close as version 1.1,
tagged `test-cycle-4-v1.1`: every test case executed (TC4-25 in rows 64 and 65), releases 0.8.1,
0.8.2 and 0.8.3 merged and pushed with CI passed, and every defect of the cycle, DEF-39 to DEF-48,
closed. The analyst package for respondents is 0.8.3+3afb525.
