# AlgoGuard test cycle 4: Defect Reports (2026-11-30 onwards)

Numbering continues from cycle 3 (DEF-34 to DEF-38). Each defect also has a card on the Testing
Kanban.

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
| Status | Open: the fix waits for the Lead Architect's decision |
| Fixed in commit | - |
| Re-test | - |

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
