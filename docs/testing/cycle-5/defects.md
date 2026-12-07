# AlgoGuard test cycle 5: Defect Reports (2026-12-06 onwards)

Numbering continues from cycle 4 (DEF-39 to DEF-51). Each defect also has a card on the Testing
Kanban. Cycle 5 measures only (test plan, section 1), so a defect found here is reported and
left for the Lead Architect's decision after the completion report; no fix is made in the cycle.

## DEF-52 A port scan from a phone on live traffic is flagged no more than harmless traffic, and never as Reconnaissance

| Field | Value |
|---|---|
| Found by | TC5-03 (C5-SYS-02, John Brian A. Tiopes): port scan from the Lead Architect's phone |
| Date found | 2026-12-06 |
| Severity / Priority | High / Medium (the first step of most attacks goes unnoticed; no fix in this cycle, the decision follows the completion report) |
| Build | 9c5ccf7 (main; release 0.8.4's code, 1797e70), deployment 5 (Stacking Ensemble) |
| Environment | PC A, Windows 11, home Wi-Fi at 192.168.1.217, live capture on the Wi-Fi adapter, "Save every flow", signed in to the hosted pilot; the phone at 192.168.1.206 on the same Wi-Fi, Fing's "Find open ports" |
| Status | Open. Decided by the Lead Architect on 2026-12-06: fix it with a port-scan check in release 0.9, tested in cycle 6 |
| Fixed in commit | Built on branch `feature/0.9` (c7f814a to 7bf6de1); merged into main as 548bb2e and pushed on 2026-12-07, CI passed (cycle 6 Test Log rows 13 to 16) |
| Re-test | TC6-06 (cycle 6): TC5-03's steps repeated on live traffic, after the merge and the pilot's migration |

**Steps:** start a live capture on PC A with "Save every flow"; from a phone on the same Wi-Fi,
run Fing's "Find open ports" against PC A; stop the capture a minute after the scan ends; read
the stored flows and the stop message in the hosted pilot.

**Expected (test plan, TC5-03):** at least one alert for the phone's address, and
Reconnaissance among the two closest types.

**Actual:** session 101 (22:00:57 to 22:04:22): 1,279 flows, 11 alerts. Of the phone's 235
probes in the stored flows, each to a different port of PC A, 5 were flagged (2.1%: the same
share as harmless traffic, 2.05% idle and 2.69% in normal use) and 230 scored Low. The first
alert for the phone came within a second of the scan reaching PC A (port 139, typed Exploits
64%), so an alert does appear; but none of the 5 had Reconnaissance among its two closest types
(Exploits, or Unclear: Exploits or DoS). The model judges each connection on its own: one probe
of a closed port looks like a short harmless connection, and a scan shows only in many probes
from one address together.

**Evidence:** Test Log row 5; `test-results/live_deployment_20261203/step3_scan_results.md`,
`baseline_attack.txt`; the Lead Architect's screenshot of Fing's result (3 open ports: 135, 139,
445).

No e-mail addresses, passwords or tokens are included in this report or its evidence.
