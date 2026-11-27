# AlgoGuard test cycle 3: Defect Reports (2026-11-27 onwards)

Numbering continues from cycle 2 (DEF-20 to DEF-33). Each defect also has a card on the Testing
Kanban.

## DEF-34 New Type column makes the Live Monitor feed and the Alerts table too wide at 1366 px

| Field | Value |
|---|---|
| Found by | TC3-22 (C3-USE-01, Brynt M. Timtiman) |
| Date found | 2026-11-27 |
| Severity / Priority | Medium / High |
| Build | cb125d9 (feature/attack-types, release 0.7.0) |
| Environment | PC A, Windows 11, Microsoft Edge (Playwright 1.65.2), 1366 px; local Supabase stack with the 0.7 migration; the 0.7 bundle published locally |
| Status | Open |

**Steps:** `set RUN_UI_WALK=1`, `UI_WALK_PYTHON` to a Playwright environment and
`CLEAN_INSTALL_MODEL` to the 0.7 bundle; run `pytest -m integration tests/integration/test_ui_walk.py`;
open `desktop-analyst-alerts.jpg` and `desktop-analyst-monitor-csv-running.jpg`.

**Expected:** every column of the feed and the Alerts table readable at 1366 px without sideways
scrolling, as in 0.6.1.

**Actual:** the added Type column makes both tables wider than their panels. The type is cut off
("Reconna", "Expl"), and the Actual and Saved columns (feed) and Status, Review and Description
(Alerts, with the Acknowledge and Resolve buttons) are only reachable by scrolling the table
sideways. The Type filter shows "All typ". The walk's own check passed because the tables scroll
inside their panels and the page itself stays 1366 px wide.

## DEF-35 The response guide says "with the command below" when no command is shown

| Field | Value |
|---|---|
| Found by | TC3-15 (C3-SYS-02, John Brian A. Tiopes) |
| Date found | 2026-11-27 |
| Severity / Priority | Low / Medium |
| Build | cb125d9 |
| Environment | as DEF-34 |
| Status | Open |

**Steps:** create a report from two alerts; open it; read "What to do" (also on Manual Prediction
for an Attack, and on any alert whose outside address is unknown).

**Expected:** the first step offers the command only when the guide shows one.

**Actual:** every level 1 and 2 guide starts "Block the outside address on your router or
firewall, or on this PC with the command below.", but reports never show a command, and neither
do manual entries or flows without a single public address.
