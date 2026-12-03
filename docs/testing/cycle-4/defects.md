# AlgoGuard test cycle 4: Defect Reports (2026-11-30 onwards)

Numbering continues from cycle 3 (DEF-34 to DEF-38). Each defect also has a card on the Testing
Kanban. DEF-41 is in version 1.0 of the records, open; its fix, DEF-42 and DEF-43 belong to
version 1.1 (`test-log-v1.1.md`), in which all three are closed. DEF-44, found by TC4-25,
DEF-45, found by the walk of release 0.8.2, DEF-46, found by the lint on main after 0.8.2's
merge, and DEF-47 and DEF-48, found by the review of the pages on main, also belong to version
1.1. DEF-49 and DEF-50, found by the review of release 0.8.4's pages on its branch, and DEF-51,
found by the type check there, belong to version 1.2 (`test-log-v1.2.md`).

## DEF-39 The left menu leaves the one-by-one Alerts table too narrow at 1366 px

| Field | Value |
|---|---|
| Found by | Inspection while preparing TC4-21 (C4-USE-01, Brynt M. Timtiman), before the walk ran |
| Date found | 2026-11-30 |
| Severity / Priority | Medium / High |
| Build | 1e26a1d (feature/0.8, release 0.8.0) |
| Environment | PC A, Windows 11, layout at 1366 px (the screen width of the walk and of most respondents' laptops) |
| Status | Closed |
| Fixed in commit | fa2d1ed: between 992 and 1439 px the menu is a strip of icons (4.25 rem) that opens over the page on hover or keyboard focus; from 1440 px it stays open. fb33aca: computer names, address pairs and type lists wrap inside a capped width instead of widening the tables (every table cell is kept on one line by the base styles) |
| Re-test | TC4-21, 2026-11-30: the first walk on fa2d1ed (05:33) passed its own checks but its screenshot showed the Each alert table still cut off after Confidence, one column earlier than 0.6.x with the same long test names, because the 0.8 address column is wider; the walk on fb33aca (05:46) shows every column of the grouped view and of Addresses, and Each alert in full up to Status and the start of Review. Description still scrolls sideways with the walk's 30-character test computer names, as it did before 0.7 (DEF-34) |

**Expected:** the Each alert table keeps the width it had in 0.7 at 1366 px, so every column is
readable without sideways scrolling (DEF-34).

**Actual:** the open menu takes 14 rem (224 px) of the 1366 px screen. The Each alert table, which
in 0.7 used nearly the whole width, would need sideways scrolling inside its panel again; the
walk's own check would still pass, because the page itself stays 1366 px wide (as with DEF-34).
The first re-test also showed the grouped view's last column (Show alerts, Block) and Addresses'
first and last seen cut off by one-line type lists and long computer names.

## DEF-40 A test reads an alert's address pair as one piece of HTML, which DEF-39's fix split

| Field | Value |
|---|---|
| Found by | TC4-03 (C4-UNT-01, Cel Hendrix N. San Miguel): the final offline run |
| Date found | 2026-11-30 |
| Severity / Priority | Low / Medium (test only: the page shows the same text) |
| Build | fb33aca (feature/0.8, release 0.8.0) |
| Environment | PC A, Windows 11, Python 3.14.6, offline suite |
| Status | Closed |
| Fixed in commit | ba15183: the test reads the page's text without its tags |
| Re-test | `tests/test_alert_review.py` 16 passed; the offline suite on ba15183, 2026-11-30 09:02: 1,009 passed (Test Log row 13): Pass |

**Expected:** the offline suite passes on the final build.

**Actual:** 1 failed, 1,009 passed. `test_alerts_show_flow_endpoints_and_move_through_review`
(written for 0.6) looked for `10.0.0.5:4444 &rarr; 192.168.1.9:80` as one piece of HTML. DEF-39's
fix puts the source and the destination in two pieces so the pair can wrap at the arrow; a person
still reads the same text.

## DEF-41 This PC's own connections count as incoming when a record starts with the server's packet

| Field | Value |
|---|---|
| Found by | TC4-27 (C4-SYS-01, Victor Alexander A. Ong): live capture on PC A, the second run, which breaks the incoming flows down |
| Date found | 2026-11-30 |
| Severity / Priority | Medium / High |
| Build | 6b0b7d3 (main, release 0.8.0) |
| Environment | PC A, Windows 11, Python 3.14.6, Npcap 1.10.6, Wi-Fi behind a home router; local Supabase stack; deployment 5's bundle |
| Status | Closed (2026-12-01): release 0.8.1, merged into main as 73bb830 at the Lead Architect's decision |
| Fixed in commit | 2651970 (variant A: every record read from the side that started its connection), fe9f0c6 (variant C: the detector reads a record in which the starter sent nothing from the side that sent; version 0.8.1), 06d9067 (a multicast or broadcast address never starts a flow; DEF-42), on branch `fix/def-41`; merged into main as 73bb830 |
| Re-test | On branch `fix/def-41`: TC4-11's recordings, the branch gives exactly variant A at 2651970 and variant C at fe9f0c6 (Test Log v1.1 rows 43 and 44): Pass. Live capture: on fe9f0c6 none incoming from the internet (62 in row 38), but 10 flows between other devices (rows 47 and 48, DEF-42); on 06d9067 the first run failed on the check's own matching (row 51, DEF-43) and the second passed: none incoming from the internet, none between other devices, all 56 records of the test's connections outgoing to the internet (row 52). On main (73bb830), 2026-12-01, live capture (row 59): 268 flows, none incoming from the internet, none between other devices, all 57 records of the test's connections outgoing to the internet: Pass |

**Expected:** *Incoming* means another device started the connection towards this computer
(`docs/ANALYST_GUIDE.md` section 8). This PC's own connections to websites are outgoing.

**Actual:** in five minutes of live traffic (Test Log row 38), 62 of 323 flows (19%) counted as
incoming from the internet, and all 62 were this PC's own connections: from a web server's port
(80 or 443) to a temporary port on this PC, none to a service port here. 54 of them began after
the connection had been quiet for 15 seconds; the rest were connections already open when the
capture began, the limit the completion report already named. On PC A's four browsing recordings
(TC4-11, Test Log row 39), 232 of the 289 incoming records are such connections, and 8 of the 12
alerts on the Incoming tab come from them: 4 alerts are really incoming. An alert like that shows
a website the person visited as *Incoming · internet*, with the guide's advice for an attacker on
the internet, and the Addresses page shows connections in from websites.

**Cause:** `services/flow_tracker_service.py` orients each record by its first packet. A record
cut by the active timeout (120 s) keeps its connection's orientation; a record cut by the idle
timeout (15 s quiet) does not, and neither does the first record of a connection that was open
before the capture.

**Candidate fix, measured and not applied** (`test-results/release_0_8/def41_orientation_check.py`
and `.json`): orient every record of a connection from the side that started it (the sender of its
SYN, else the side on a temporary port), turning the record round, its byte and packet counts
included, before the model reads it. On the four recordings 233 of 2,326 records turn round; the
incoming records fall from 289 to 56, none of them this PC's own connections, and the alerts on
the Incoming tab from 12 to 4. The model then reads those 233 records the other way round: 18
verdicts change from Normal to Attack and 4 from Attack to Normal, so the alerts rise from 115 to
129, all on the Outgoing tab. Because it changes what the detector reads and the false-alarm
figures measured so far, the choice is the Lead Architect's: (a) apply the fix as 0.8.1 and
measure again; (b) fix only the label, which needs a database change, because the cloud works out
the other side of a flow from its direction; or (c) keep 0.8 as it is and say so in the guide.

**Why the candidate raised the alerts, and variant C** (2026-11-30, after the records were
accepted; Test Log v1.1 rows 43 and 44, `test-results/release_0_8_1/`). The active model (run 13)
learned PC A's own normal traffic from 2,460 flows made by 0.8.0's tracker, weighted ten times.
Neither those rows nor UNSW-NB15's have a record without a packet from its source (0 of the
167,082 rows of run 13's training file), and Argus, which made UNSW-NB15, put the client first in
all 140 of PC A's TCP and UDP records in Stage 6A.1. The candidate (variant A, now in the tracker
as 2651970, record for record the same) makes 71 such records: the server's last packets after a
quiet spell. The model flags 15 of them, 21% against 5% of the rest, and that is most of the 14
extra alerts (`def41_verdict_changes.json`). Variant C keeps variant A's addresses, and so its
directions, but the detector reads a record in which the starter sent nothing from the side that
sent, as in its training data. On the recordings it gives 119 alerts (115 in 0.8.0, 129 with A),
4 on the Incoming tab (12 in 0.8.0), none of this PC's own connections incoming (232 in 0.8.0),
and no record without a packet from its source reaches the detector (`def41_fix_check.json`,
`def41_variants.json`). Variant B, which turns those records round entirely, also gives 119
alerts but leaves 71 records of this PC's own connections incoming and 9 alerts on the Incoming
tab. What the cloud stores is what the detector read, with the connection's addresses, so variant
C needs no database change. The branch holds variant C as release 0.8.1; without fe9f0c6 it is
variant A. The live re-test on fe9f0c6 found DEF-42 and a flaw of the branch (a multicast or
broadcast address could be made the side that started a flow), both fixed in 06d9067. The
choices were to merge 0.8.1 (recommended), merge variant A only, or keep 0.8.0 and say so in the
guide. **Decision (2026-12-01):** the Lead Architect chose 0.8.1 ("merge and push"). It was
merged as 73bb830, pushed, and every lane passed again on main (Test Log v1.1 rows 55 on).

## DEF-42 On Windows this PC's broadcast addresses are unknown, so a device's broadcast to the network counts as between other devices

| Field | Value |
|---|---|
| Found by | TC4-27 (C4-SYS-01, Victor Alexander A. Ong): the live re-test of DEF-41 on branch `fix/def-41` (fe9f0c6) |
| Date found | 2026-11-30 |
| Severity / Priority | Low / Medium |
| Build | 6b0b7d3 (main, release 0.8.0); also fe9f0c6 (branch `fix/def-41`) |
| Environment | PC A, Windows 11, Python 3.14.6, psutil, Npcap 1.10.6, Wi-Fi behind a home router |
| Status | Closed (2026-12-01): merged into main as 73bb830 with DEF-41 |
| Fixed in commit | 06d9067 (branch `fix/def-41`), merged into main as 73bb830: each IPv4 network's broadcast address is worked out from its netmask when psutil gives none, and a flow sent to a multicast or broadcast address is always its sender's |
| Re-test | On 06d9067 (branch `fix/def-41`): unit tests (broadcast addresses from the netmask; flows to a multicast group, the limited broadcast and the network's broadcast read from their sender; a replayed broadcast keeps its sender) in the offline suite (Test Log v1.1 row 49), and the second live run (row 52): this PC's 5 broadcast addresses known, no flow between other devices, none from a group address: Pass. On main (73bb830): the same unit tests (row 57) and live capture (row 59), again 5 broadcast addresses known, no flow between other devices, none from a group address: Pass |

**Expected:** a broadcast to this PC's network reaches this PC, so another device's broadcast
counts as incoming (`docs/ANALYST_GUIDE.md` section 8), and Block refuses the network's broadcast
address as this PC's own (TC4-18).

**Actual:** on Windows, `psutil.net_if_addrs()` gives every IPv4 address a netmask but no
broadcast address (7 of 7 adapters on PC A), so `services/network_side.this_pc_addresses()` lacks
the network's broadcast address. Another device's broadcast to the network counts as between
other devices, and Block does not refuse the broadcast address. TC4-18 passed with a stand-in
adapter list that names the broadcast address. Found while explaining 10 flows between other
devices in the live re-test on fe9f0c6 (Test Log v1.1 row 47), which no 0.8.0 run had shown; the
branch's own flaw was the other possible cause, and both are fixed.

## DEF-43 The live check matches the test's connections by the local port alone

| Field | Value |
|---|---|
| Found by | TC4-27 (C4-SYS-01, Victor Alexander A. Ong): the first live run on 06d9067 |
| Date found | 2026-11-30 |
| Severity / Priority | Low / Medium (test only: the app was right) |
| Build | 06d9067 (branch `fix/def-41`); the check came with 83d3276 (main) |
| Environment | PC A, Windows 11, Python 3.14.6, Npcap 1.10.6, Wi-Fi behind a home router; local Supabase stack; deployment 5's bundle |
| Status | Closed (2026-12-01): merged into main as 73bb830 |
| Fixed in commit | 5160f7d (branch `fix/def-41`), merged into main as 73bb830: a flow belongs to a test connection only when it is TCP between the noted local end and its site's port 443; the report counts the other flows on a test connection's port |
| Re-test | The second live run on 06d9067 (Test Log v1.1 row 52): 56 of 56 records outgoing to the internet, no other flow on a test connection's port: Pass. On main (73bb830, row 59): 57 of 57, none on a test connection's port: Pass |

**Expected:** `tests/integration/test_live_directions.py` judges only the connections the test
opened.

**Actual:** the first live run on 06d9067 failed: 58 of the 59 records the check matched to the
53 connections it opened were outgoing to the internet. The check matched a record by the local
address and port alone, whatever its protocol and other side. That run had no flow incoming from
the internet, so every record of the test's own connections was outgoing to the internet, and the
odd one out was another flow that reused a port number, such as one of the test's own DNS
lookups. This is deduced from the counts: the report keeps no addresses.

## DEF-44 The question before Block and Unblock says Windows will ask for permission when AlgoGuard runs as administrator

| Field | Value |
|---|---|
| Found by | TC4-25 (C4-SEC-01, Arella Biacea B. Mirasol): a real Block and Unblock on PC A |
| Date found | 2026-12-01 |
| Severity / Priority | Low / Medium (wording only: nothing changes without the person's OK) |
| Build | cdcadaa (main, the code of release 0.8.1, 73bb830) |
| Environment | PC A, Windows 11, AlgoGuard from the repository folder started as administrator (the launcher's Restart as administrator) with live capture, signed in to the hosted pilot |
| Status | Closed (2026-12-01): release 0.8.2, merged into main as 8790741 and pushed; the check on PC A passed (Test Log v1.1 row 85) |
| Fixed in commit | 4cd784a (branch `fix/0.8.2`), merged as 8790741: the question and the address page mention Windows' permission only when Windows will ask (`Firewall.asks_permission()`, given to the pages as `windows_asks`); otherwise the page says AlgoGuard is running as administrator, so Windows will not ask |
| Re-test | On the branch: `tests/test_release_0_8_2.py`, both ways (written first; the runs-as-administrator case failed on the old wording, then passed). On PC A after the merge (0.8.3+3383af8, row 85): the page of a live address says "It is running as administrator, so Windows will not ask for permission." with AlgoGuard running as administrator: Pass |

**Steps to reproduce:** start AlgoGuard as administrator (the launcher's Restart as administrator),
run live capture, open the page of an address seen in it, press Block.

**Expected:** the question before Block says what will happen: when AlgoGuard runs as
administrator, the block happens without Windows' prompt, so the question does not announce one.

**Actual:** the question said "Block ... on this PC, both ways? ... Windows will ask for
administrator permission.", and the address page "Windows asks for administrator permission", but
Windows asked nothing (correctly: `services/firewall.py` changes the firewall directly when
AlgoGuard already runs as administrator). Unblock's question said the same. The two rules were
added and removed as designed (Test Log v1.1 row 64).

## DEF-45 The walk's new fade check leaves a page while the browser still fetches its icon

| Field | Value |
|---|---|
| Found by | TC4-21 (C4-USE-01, Brynt M. Timtiman): the browser walk on 4cd784a, branch `fix/0.8.2` |
| Date found | 2026-12-01 |
| Severity / Priority | Low / Medium (test only: the app was right) |
| Build | 4cd784a (branch `fix/0.8.2`, release 0.8.2) |
| Environment | PC A, Windows 11, Python 3.14.6, headless Microsoft Edge through Playwright 1.65.2; local Supabase stack; deployment 5's bundle |
| Status | Closed (2026-12-01): merged into main as 8790741 with release 0.8.2 |
| Fixed in commit | e868f49 (branch `fix/0.8.2`), merged as 8790741: like the walk's other steps, the check waits 0.8 s after each page loads, and it moves the pointer to the far corner of the screen instead of over the menu, which opens on hover |
| Re-test | The walk on e868f49 (Test Log v1.1 row 72): 83 pages, 0 problems, 0 overflow, the fade check passed at both widths: Pass. Again on main's code (rows 78 and 79): no failed request |

**Expected:** the walk records only problems of the pages it visits.

**Actual:** the walk on 4cd784a visited its 83 pages with no console or page error and no page
wider than the screen, and the new fade check passed at both widths, but it recorded one failed
request at 1366 px as the analyst: the tab icon (`/static/Algoguard_Logo.png`, net::ERR_ABORTED).
A browser fetches a page's tab icon just after the page has loaded. The walk's other steps wait
0.8 s after each page; the new check left the address page at once after its last form, so the
icon's request was cut off. At 390 px the timing happened not to catch it.

## DEF-46 Two evidence scripts in the records have lines longer than the lint allows

| Field | Value |
|---|---|
| Found by | TC4-04 (C4-UNT-01, Cel Hendrix N. San Miguel): Ruff on main after 0.8.2's merge, on PC A and in CI run 46541756703 |
| Date found | 2026-12-01 |
| Severity / Priority | Low / High (records only, but it stopped CI on main before its tests) |
| Build | 8790741 (main); the scripts came with the records commit a9514a7 |
| Environment | PC A, and GitHub Actions on Windows with Python 3.14.6 and 3.14.10 |
| Status | Closed (2026-12-01): CI run 46541964855 on 25e0e3a passed on both Pythons (Test Log v1.1 row 76) |
| Fixed in commit | 25e0e3a (main): the three lines wrapped; the audit script's note names its Test Log row correctly (64). The scripts' commands and output are unchanged |
| Re-test | Ruff on main 25e0e3a: all checks passed (row 74) |

**Expected:** every Python file in the repository passes the lint (Ruff, at most 100 characters a
line), which CI checks on every push.

**Actual:** Ruff found three lines of 101 and 102 characters, two in
`test-results/release_0_8_1/pilot_live_pc_a.py` and one in `tc4_25_firewall_audit.py`. Both were
written for the records commit a9514a7, which was not linted before it was committed. CI run
46541756703 on 8790741 stopped at its lint step on both Pythons, so its tests did not run.

## DEF-47 In the grouped Alerts view the Act column does not fill its row

| Field | Value |
|---|---|
| Found by | Review of the pages of release 0.8.2 on main, from the walk's screenshots (C4-USE-01, Brynt M. Timtiman) |
| Date found | 2026-12-01 |
| Severity / Priority | Low / Low (layout only: the buttons work) |
| Build | e868f49 and 8790741 (0.8.2); in every 0.8 release, since 1e26a1d |
| Environment | Headless Microsoft Edge at 1366 px (the browser walk) |
| Status | Closed (2026-12-01): release 0.8.3 (3afb525), made at the Lead Architect's decision ("Fix now as 0.8.3"), pushed; CI run 46552171393 passed (Test Log v1.1 row 84) |
| Cause | `static/css/style.css` makes the Act column's table cell itself a flex box (`.incident-actions { display: flex }`), so it is no longer laid out as a table cell: it does not stretch to its row's height or sit in its middle |
| Fixed in commit | 3afb525 (main): the buttons share a box inside a plain cell (`templates/_incidents.html`) |
| Re-test | The browser walk's new check (every table cell laid out as a cell at 1366 px) failed on 0.8.2 on the Act cells of the three Alerts pages (Test Log v1.1 row 78) and passes with the fix (row 79); screenshot: Show alerts in the middle of its row |

**Expected:** every cell of a grouped row lines up, with Show alerts and Block in the middle of
the row like the other columns.

**Actual:** at 1366 px Show alerts (and Block, for a live address) sit at the top of each row, and
the cell's lower border runs above the row's, one short line under the buttons in every row.

## DEF-48 At 1366 px the Live Monitor's feed hides its Saved column behind a sideways scroll

| Field | Value |
|---|---|
| Found by | Review of the pages of release 0.8.2 on main, from the walk's screenshots (C4-USE-01, Brynt M. Timtiman) |
| Date found | 2026-12-01 |
| Severity / Priority | Low / Low (the column is one sideways scroll away) |
| Build | e868f49 and 8790741 (0.8.2); the Live Monitor and its styles are unchanged since 0.8.1 |
| Environment | Headless Microsoft Edge at 1366 px (the browser walk) |
| Status | Closed (2026-12-01): release 0.8.3 (3afb525), made at the Lead Architect's decision ("Fix now as 0.8.3"), pushed; CI run 46552171393 passed (Test Log v1.1 row 84) |
| Fixed in commit | 3afb525 (main): from 1101 px the chart beside the feed takes 26% of the row (at least 280 px) instead of 1.35 to 1, and in the cloud feed the direction under an address may wrap (`static/css/style.css`) |
| Re-test | The browser walk's new check (the feed needs no sideways scroll at 1366 px) failed on 0.8.2 by 30 px with no rows, 58 px with live capture, 89 px with the packet file and 142 px with the sample replay (Test Log v1.1 row 78), and passes with the fix: 0 px on all 8 Live Monitor pages (row 79); screenshot: Actual and Saved visible |

**Expected:** at 1366 px the feed shows all its columns, as 0.7 did after DEF-34.

**Actual:** the feed shows Time, Source → Destination (with the direction), Proto, Service,
Verdict, Confidence, Attack score and Actual; the last column, Saved, is cut off at the panel's edge
and needs a sideways scroll inside the feed. The walk's own check passes, because the page itself
is not wider than the screen.

## DEF-49 Manual Prediction's "Type estimates" heading is drawn at the browser's default size

| Field | Value |
|---|---|
| Found by | Review of release 0.8.4's pages on branch `feature/0.8.4`: Manual Prediction with an Attack, rendered in Microsoft Edge, because the walk's own Manual Prediction gives Normal (C4-USE-01, Brynt M. Timtiman) |
| Date found | 2026-12-03 |
| Severity / Priority | Low / Low (layout only: the list and its caption are right) |
| Build | 015808b and 24716df (`feature/0.8.4`); never on main |
| Environment | Microsoft Edge (Playwright) at 1366 and 390 px |
| Status | Closed (2026-12-03): release 0.8.4 merged into main as 1797e70 and pushed; CI run 47013283145 passed (Test Log v1.2 row 99) |
| Cause | The heading uses the guide's title class (`guide-title`), which `static/css/style.css` sizes only inside the What to do guide (`.response-guide .guide-title`); outside it the heading kept the browser's h3 size |
| Fixed in commit | 484200d (`feature/0.8.4`): `.type-estimates-panel .guide-title` is sized like the guide's title (1rem) |
| Re-test | Test Log v1.2 rows 93 and 94: `test_the_type_estimates_heading_is_sized_like_the_guide_title` failed before the fix (no rule sized it) and passes; the panel's screenshot shows the heading at the size of the panel's other headings (`test-results/release_0_8_4/def49_before_24716df.png`, `def49_after_484200d.png`) |

**Expected:** the Type estimates heading is the size of the panel's other headings, such as
Detection Result and the guide's title.

**Actual:** it is drawn at Bootstrap's h3 size (1.75rem on a 1366 px screen, against the guide
title's 1rem), larger than the page's panel titles: the largest text in the result panel after the
confidence.

## DEF-50 A "Type unclear" alert's closest guesses wrap between a type and its estimate

| Field | Value |
|---|---|
| Found by | Review of release 0.8.4's pages on branch `feature/0.8.4`: Alerts with a Type unclear alert, rendered in Microsoft Edge (C4-USE-01, Brynt M. Timtiman) |
| Date found | 2026-12-03 |
| Severity / Priority | Low / Low (layout only: the text is right) |
| Build | 015808b and 24716df (`feature/0.8.4`); never on main |
| Environment | Microsoft Edge (Playwright) at 1366 px |
| Status | Closed (2026-12-03): release 0.8.4 merged into main as 1797e70 and pushed; CI run 47013283145 passed (Test Log v1.2 row 99) |
| Cause | The guesses wrap inside a capped width (12rem, so the table keeps its width), and a line could break anywhere, also between a type and its estimate |
| Fixed in commit | 484200d (`feature/0.8.4`): each guess, a type with its estimate, is kept on one line (`templates/_attack_type.html`, `.type-guess` in `static/css/style.css`), so the guesses wrap only at "or" |
| Re-test | Test Log v1.2 rows 93 and 94: `test_a_guess_keeps_its_percentage_on_its_line` failed before the fix and passes; screenshot: "DoS 41% or" over "Exploits 38%" (`test-results/release_0_8_4/def50_before_24716df.png`, `def50_after_484200d.png`) |

**Expected:** each closest guess reads as one piece, a type with its estimate, as on the address
page, where the line is wide enough: "DoS 41% or Exploits 38%".

**Actual:** in the Alerts table at 1366 px the cell shows "DoS 41% or Exploits" and, alone on the
next line, "38%".

## DEF-51 DEF-49's test reads a regular-expression match without checking that one was found

| Field | Value |
|---|---|
| Found by | TC4-05, Pyright on 484200d, in the final run on the branch (C4-UNT-01, Cel Hendrix N. San Miguel) |
| Date found | 2026-12-03 |
| Severity / Priority | Low (test only; it would have stopped CI at the type check) / High |
| Build | 484200d (`feature/0.8.4`); never on main |
| Environment | PC A, Pyright 1.1.414 as `npm run typecheck` runs it |
| Status | Closed (2026-12-03): release 0.8.4 merged into main as 1797e70 and pushed; CI run 47013283145 passed (Test Log v1.2 row 99) |
| Cause | `test_the_type_estimates_heading_is_sized_like_the_guide_title` called `.group(1)` on the result of `re.search`, which is `None` when nothing matches; only Ruff had been run on the fix commit, not Pyright |
| Fixed in commit | c03379f (`feature/0.8.4`): the test asserts both matches before reading them |
| Re-test | Pyright: 0 errors (2 before, `reportOptionalMemberAccess` at `tests/test_release_0_8_4.py` line 110); the test passes; the offline suite, Ruff and Node on c03379f passed (Test Log v1.2 row 98) |

**Expected:** Pyright reports 0 errors, as CI requires.

**Actual:** 2 errors, "group" is not a known attribute of "None", in the new test.
