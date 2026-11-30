# AlgoGuard test cycle 4: test plan (release 0.8, who is connecting)

Version 1.0 · 2026-11-30 · Board: Testing Kanban, cards C4-* · Release notes: README
("Directions, Addresses and Block") and `docs/ANALYST_GUIDE.md` section 8

## 1. Purpose

Test release 0.8 before it is switched on: each flow's direction, the cloud column and functions,
the Addresses and Blocked pages, grouped alerts, names and trusted marks, the Block button and its
refusals, the left menu, and compatibility with release 0.7. Cycle 3's records stay as they are
(test-cycle-3-v1.0).

## 2. Scope

**In:** the direction rules and the sample replay's made-up network; the migration
20261130010000 (column, flow upload, alert view, address_summary, alert_incidents,
set_incident_status) and the client probe; the Alerts (tabs, grouped view, Resolve all, Each
alert), Addresses, address, Blocked, Live Monitor and Dashboard pages; the response guide v2;
the address book; the firewall service and its refusals; the left menu and the tidy-up;
compatibility (0.7 uploads into a 0.8 database, 0.8 with a database without the update);
regression of the offline, integration, clean-install and browser lanes; a before-and-after
measurement on PC A's recorded browsing.

**Out until Alec's OK:** the hosted pilot (migration), pushing and merging, a real Block on PC A
(Windows' permission prompt needs a person). Attacks on live traffic stay untested, as in cycles
1 to 3.

## 3. Build and environment

- Build: branch `feature/0.8` (release 0.8.0) in its own folder (`C:\Users\sanmi\AlgoGuard-0.8`),
  so PC A's running copy (the repository folder, main) stays on 0.7. Each Test Log row names its
  commit.
- The folder has no hosted-pilot settings; cloud tests use the fake cloud (offline) or the local
  Supabase stack in Docker with the 0.8 migration applied.
- Firewall tests use a fake PowerShell; no test changes this PC's firewall. Read-only firewall
  reads were checked once on PC A.
- Recordings for the measurement: `research/dataset/processed/run13/fresh_*.pcap` and
  `def19/final_*.pcap` (PC A's own browsing), read-only; model bundle
  `saved_models/attack_types_v1/bundle_model_72.joblib` (deployment 5).

## 4. Test cases

| ID | Card | Test case | How |
|---|---|---|---|
| TC4-01 | C4-ENV-01 | Worktree on feature/0.8 with no hosted-pilot settings; PC A stays on 0.7 | Inspection |
| TC4-02 | C4-ENV-01 | Local stack running with the 0.8 migration applied | `supabase migration up --local` |
| TC4-03 | C4-UNT-01 | Offline suite passes | `pytest -q` |
| TC4-04 | C4-UNT-01 | Ruff clean | `ruff check .` |
| TC4-05 | C4-UNT-01 | Pyright 0 errors | `npm run typecheck` |
| TC4-06 | C4-UNT-01 | Node polling tests pass (the feed's script changed) | `node --test tests/monitor_poll.test.cjs` |
| TC4-07 | C4-INT-01 | Integration lane: directions stored, invalid ones refused, address summary and incidents right, row-level security holds | `pytest -m integration` |
| TC4-08 | C4-INT-01 | A cloud without the 0.8 update: uploads accepted without a direction, the pages say so | offline tests |
| TC4-09 | C4-SYS-01 | Direction rules: incoming, outgoing, between other devices, network or internet | unit tests |
| TC4-10 | C4-SYS-01 | Sample replay: twelve made-up devices to a simulated PC, chosen independently of the label | unit tests |
| TC4-11 | C4-SYS-01 | Alerts a person first sees on PC A's recorded browsing, before and after | `test-results/release_0_8/measure_directions.py` |
| TC4-12 | C4-SYS-02 | Left menu grouped by task; administrator items only for administrators | offline tests, browser walk |
| TC4-13 | C4-SYS-02 | Alerts: Incoming first, Outgoing and All; grouped view; Resolve all; Each alert with an address filter | offline tests |
| TC4-14 | C4-SYS-02 | Addresses: what each address did, by period and order | offline tests |
| TC4-15 | C4-SYS-02 | Address page: name and trusted mark kept on this PC; trusted never hides an alert | offline tests |
| TC4-16 | C4-SYS-02 | Live Monitor feed and Dashboard show the direction and names | offline tests |
| TC4-17 | C4-SEC-01 | Block runs only when a person presses it, through Windows' permission prompt | unit and offline tests |
| TC4-18 | C4-SEC-01 | Block refuses this PC, the router, DNS servers, the cloud, broadcast, multicast, made-up and never-live addresses | unit and offline tests |
| TC4-19 | C4-SEC-01 | Names and user names cannot break out of the firewall command | unit tests |
| TC4-20 | C4-SEC-01 | An incident can be reviewed only on a computer the account may write | integration test |
| TC4-21 | C4-USE-01 | Browser walk at 1366 and 390 px with the new menu and pages: no errors, no page wider than the screen | `RUN_UI_WALK=1` |
| TC4-22 | C4-REG-01 | 0.7-shaped uploads are still accepted by the 0.8 database | integration tests |
| TC4-23 | C4-REG-01 | Clean install of the 0.8 analyst package | `RUN_CLEAN_INSTALL=1` |
| TC4-24 | C4-REG-01 | Without a direction the guide is 0.7's | unit tests |
| TC4-25 | (deferred) | A real Block and Unblock on PC A | Alec presses Yes on Windows' prompt |
| TC4-26 | (deferred) | Switch-on: the 0.8 migration on the hosted pilot | Alec's OK |
| TC4-27 | (deferred) | Live capture on PC A with 0.8: directions on real traffic | Alec, administrator terminal |

## 5. Entry and exit

- **Entry:** the 0.8 app work committed on the branch.
- **Exit:** every TC4-01 to TC4-24 passed or its defect fixed and re-tested; the offline,
  integration, clean-install and browser lanes pass on the final commit; TC4-25 to TC4-27
  recorded as deferred.

## 6. Records

Test Log: `docs/testing/cycle-4/test-log.md`. Defects: `docs/testing/cycle-4/defects.md` (DEF-39
onwards) and a DEF card each. Board change logs: `test-results/board_updates_*.json`.

## 7. Completion

`docs/testing/cycle-4/completion-report.md`, accepted by the Lead Architect; the records are
tagged `test-cycle-4-v1.0`.
