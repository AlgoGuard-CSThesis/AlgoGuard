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
| Status | Fixed; re-test is TC4-21 |
| Fixed in commit | see the Test Log: between 992 and 1439 px the menu is a strip of icons (4.25 rem) that opens over the page on hover or keyboard focus; from 1440 px it stays open |

**Expected:** the Each alert table keeps the width it had in 0.7 at 1366 px, so every column is
readable without sideways scrolling (DEF-34).

**Actual:** the open menu takes 14 rem (224 px) of the 1366 px screen. The Each alert table, which
in 0.7 used nearly the whole width, would need sideways scrolling inside its panel again; the
walk's own check would still pass, because the page itself stays 1366 px wide (as with DEF-34).
