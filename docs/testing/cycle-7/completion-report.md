# AlgoGuard test cycle 7: Test Completion Report (release 0.10, home-network chatter)

Version 1.0 · 2026-12-08 · Status: **accepted by the Lead Architect** (2026-12-08) · Plan:
`test-plan.md` (v1.0, accepted 2026-12-08) · Log: `test-log.md` · Board: Testing Kanban, cards C7-*

## 1. Verdict

Cycle 7 tested release 0.10, which marks ordinary home-network discovery and lookups that the model
flags as **home network chatter**. Such an alert is kept, at severity Low with a description
naming the reason, and the Alerts page folds these alerts after the others. Nothing is hidden, and
a port scan always stays a port scan. The Lead Architect chose this option ("mark Low and group",
with the hosted pilot's update) on 2026-12-07.

The results:

- **The rule marks the chatter it was built for, and nothing else.** On the hosted pilot's stored
  alerts of cycles 5 and 6 it marks 9 of the 33 alerts that were not port scans, 239 of 300 in
  the session one device's broadcasts filled, and none of the 106 port-scan alerts (TC7-06).
- **It works on PC A's live traffic.** In a live session after switch-on, two of the four alerts
  were chatter (SSDP and mDNS). Both were stored Low with the chatter description, the verdicts
  kept as the model gave them, and the Alerts page folded them into one row after the other
  alerts. The other two alerts kept their usual description and severity (TC7-07).
- **Older installations keep working.** A cloud without the 0.10 update shows 0.9's page, and
  after the hosted pilot's update a 0.9 client gets the same incidents as before (TC7-03, TC7-04,
  row 11).
- **Every regression lane passes** on the branch's last commit and on main: the offline suite,
  Ruff, Pyright, the browser-script tests, the integration lane with the browser walk, a clean
  install, sustained load, and CI on Python 3.14.6 and 3.14.10. GitHub's Download ZIP was
  checked after the release.

No defect was raised in this cycle. One lane run failed on work that was not yet committed (row
4); it was fixed before the commit and is not counted as a defect.

## 2. Results by card

| Card | Test cases | Result |
|---|---|---|
| C7-DOC-01 Test plan | plan v1.0 | Done; accepted by the Lead Architect on 2026-12-08 |
| C7-UNT-01 Unit tests of the home-network chatter rule | TC7-01 | Pass (row 1): 36 tests of the rule (group addresses over IPv4 and IPv6, broadcasts, DNS to the router; 13 kinds of traffic that are not chatter; the marking keeps the verdict, confidence, score and type, never applies to a Normal verdict or over a port scan), 2 of this PC's networks |
| C7-INT-01 Integration: chatter in the cloud | TC7-03 | Pass (rows 5, 11): the migration on the local stack (7 tests with the 0.8 and 0.9 integration tests); the hosted pilot's migration at the Lead Architect's word, with stored predictions and alerts unchanged and a 0.9 client's incidents the same before and after |
| C7-SYS-01 Home-network chatter on replays and pages | TC7-02, TC7-04 | Pass (rows 2, 6): packet-file replays in cloud and local mode (chatter Low with the description, DNS to the internet and web sessions unchanged, a port scan stays a port scan, a sample replay never asks the rule); the folded row on the grouped Alerts page with its own reviews, 0.9's page without the cloud's update, local mode, the feed line; the browser walk, 83 pages, 0 problems |
| C7-SYS-02 Home-network chatter on the pilot's alerts and a live session | TC7-06, TC7-07 | Pass (rows 3, 12): the measurement on the stored alerts; the live session on PC A |
| C7-REG-01 Regression and compatibility | TC7-05 | Pass: every lane on 2a0537e (row 7) after one failed run on uncommitted work (row 4); on main 95513d8 the offline lanes (row 8), GitHub's ZIP (row 9) and CI (row 10) |
| C7-LOG-01 Test Log and Defect Reports | - | Rows 1 to 12; no defect raised |
| C7-DOC-02 This report | TC7-08 | This report, accepted by the Lead Architect on 2026-12-08 |

## 3. Chatter in numbers

| Where | Alerts | Port-scan alerts | Chatter | Of which |
|---|---|---|---|---|
| Stored sessions 98, 99, 101, 102 (cycles 5 and 6, row 3) | 139 | 106 | **9 of the other 33** | 6 mDNS or SSDP, 3 DNS to the router |
| Stored session 100, "Save attacks" (cycle 5, row 3) | 300 | 0 | **239 of 300** | 208 broadcasts (197 one device's to 255.255.255.255:10008), 28 group, 3 DNS to the router |
| **Live session on PC A after switch-on (row 12)** | **4** | 0 | **2 of 4** | 1 SSDP (239.255.255.250:1900), 1 mDNS (224.0.0.251:5353) |

Before 0.10 the 248 chatter alerts of the stored sessions were High (76), Medium (100) or Low
(72), by the model's confidence. With 0.10 such alerts are all Low, labelled and folded. In the
live session the two chatter flows had confidences of 78.25% and 89.48% (attack score band High):
without the rule both alerts would have been Medium (Medium from 75%, High from 90%). The other
two alerts followed that usual rule: 68.85% Low, 98.19% High.

## 4. Defects

None. The first lane run (row 4) found small faults in work that was not yet committed: a test
that matched the wrong number on the page (test only), a line over 100 characters and three
type-check errors. All were fixed before the commit (cdfe390) and every lane passed on the branch's last
commit (row 7). As in earlier cycles, faults found and fixed before their code is committed are
not counted as defects. The next defect number, DEF-56, was used in cycle 8.

## 5. What is left

- **Other false alarms stay as they are.** The rule covers group and broadcast addresses and DNS
  to the router. In the live session the High alert was a flow from PC A to one device on the
  network, and one Low alert an outgoing connection to the internet; neither is chatter.
- **Alerts stored before 0.10 were not rewritten**, as planned: the 248 chatter alerts counted in
  TC7-06 keep their old severity and description.
- **One live session on one home network.** It stored the first 300 flows (a live session stores
  at most 300) and held two chatter alerts. Other homes have other devices.
- **CIC-IDS2017 training data (part 3 of the 2026-12-06 design) was dropped by the Lead
  Architect on 2026-12-08** and the conversion stopped. The code stays on branch
  `feature/cic-data` on PC A (not on GitHub); its work folder was removed.
- **TC7-07 ran later than planned**, after releases 0.11 to 0.11.2 (cycle 8). Those releases did
  not change the rule, the pages or the cloud's functions of release 0.10, so the session tests
  release 0.10's behaviour.

## 6. Limits

- **One PC.** The live session ran on PC A only, with the Lead Architect.
- **The hosted pilot was read, and changed once**: the 0.10 migration at the Lead Architect's word
  (row 11). Everything else in this cycle only read it.
- **The rule depends on this PC's own networks.** DNS to the router is chatter only when the
  router's address is inside one of the PC's networks; group and broadcast addresses are chatter
  on any network.

## 7. Evidence

- Test Log rows 1 to 12.
- `test-results/release_0_10/`: the measurement (`measure_chatter.py`,
  `pilot_chatter_measure.md`, `.json`), the clean install and sustained load on 2a0537e, the
  browser walk (`ui/`), the GitHub ZIP check and set-up on 95513d8, the pilot's migration
  (`pilot_migration_20261208.json`), the live session (`tc7_07_pilot.json`,
  `tc7_07_alerts_grouped_folded.png`, `tc7_07_alerts_grouped_opened.png`).
- Test runs: `test-results/suites_20261208_023231/`, `suites_20261208_024729/`,
  `suites_20261208_124509/`; CI run 47992007339.
- Board change logs `test-results/board_updates_20261208_cycle7_*.json`.

## 8. Acceptance

Accepted by the Lead Architect on 2026-12-08. Cycle 7's records close as version 1.0, tagged
`test-cycle-7-v1.0`: the plan (v1.0, accepted the same day), the Test Log (rows 1 to 12) and this
report; no defect was raised. Release 0.10 is on main (95513d8) and switched on (the hosted pilot migrated,
row 11).
