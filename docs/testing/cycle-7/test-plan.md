# AlgoGuard test cycle 7: test plan (release 0.10, home-network chatter)

Version 1.0 · 2026-12-07 · Board: Testing Kanban, cards C7-*

## 1. Purpose

Test release 0.10, which marks ordinary home-network discovery and lookups that the model flags
as **home network chatter**: the alert stays, at severity Low with a description naming the
reason, and the Alerts page folds these alerts after the others. In cycles 5 and 6, 9 of the 33
stored false alarms were such traffic, and in one session a single device's broadcasts made 239 of
300 alerts. The Lead Architect chose this option ("mark Low and group") on 2026-12-07, with the
hosted pilot's update ("Full B, with a pilot update").

## 2. Scope

**In:** the rule (`services/home_chatter.py`) and this PC's networks (`services/network_side.py`);
both Live Monitors (cloud mode and local mode) with packet-file replays, after the port-scan check;
the Live Monitor feed line; the Alerts page in cloud mode (the folded group and its reviews, also
against a cloud without the 0.10 update) and in local mode; the database migration
`20261207010000_home_network_chatter.sql` on the local stack; every regression lane; how many of
the hosted pilot's stored alerts the rule would mark (read-only); a live session on PC A after the
release is switched on.

**Out:** hiding or deleting any alert (the option chosen keeps every one); rewriting alerts stored
before 0.10; other kinds of false alarm and CIC-IDS2017 training data (part 3 of the same design);
the hosted pilot's migration before the Lead Architect's word.

## 3. Build and environment

- Build: branch `feature/0.10` in its own work folder (`C:\Users\sanmi\AlgoGuard-0.10`), from main
  at e04c530, so PC A's running copy stays on main. Each Test Log row names its commit.
- Lanes: the offline suite, Ruff, Pyright, the browser-script tests (Node), the integration lane
  on the local Supabase stack (Docker), the browser walk, a clean install.
- Evidence of real chatter: the hosted pilot's stored alerts of live sessions 98 to 102 (cycles 5
  and 6), read-only, with PC A's own networks.

## 4. Test cases

| ID | Card | Test case | Expected | How |
|---|---|---|---|---|
| TC7-01 | C7-UNT-01 | The rule on its own | Group addresses (IPv4 and IPv6), 255.255.255.255 and this PC's broadcast addresses, and DNS (TCP or UDP, port 53) to a private address inside this PC's networks are chatter, each with its reason; DNS to a public or another network's address, other ports and protocols, a source equal to its destination and non-addresses are not; the marking sets Low and the description, keeps the verdict, confidence, score and type, and never applies to a Normal verdict or over a port scan; this PC's networks read from its adapters | `tests/test_home_chatter.py`, `tests/test_network_side.py` |
| TC7-02 | C7-SYS-01 | Packet-file replays, cloud and local mode | With the model made to flag every flow, mDNS, SSDP, broadcasts and DNS to the router are stored Attack with a Low alert and the chatter description, the reason on the event; DNS to a public server and a web session keep their usual alert; with the model passing every flow nothing is marked; a port scan that reaches the router's DNS port stays a port scan (Medium); a sample (CSV) replay is never asked | `tests/test_release_0_10.py`, `tests/test_traffic_sources.py`, `tests/test_live_monitor.py` |
| TC7-03 | C7-INT-01 | The migration on the local stack | `p_chatter` null, false and true for incidents and reviews; a Low alert without the description, or the description at another severity, is not chatter; the old signatures gone, the new ones and the support function callable by signed-in users only; a 0.9-shaped call still answered | `tests/integration/test_home_chatter.py` with the 0.8 and 0.9 integration tests |
| TC7-04 | C7-SYS-01 | The pages | Grouped Alerts: the chatter incidents folded into one row after the others on the first page, with their own review buttons; a review changes only its own side; each alert lists chatter in place; a cloud without the 0.10 update shows 0.9's page; local mode folds too; the feed shows "Home network chatter" with the reason on hover; the browser walk passes | `tests/test_release_0_10.py`, `tests/chatter_feed.test.cjs`, `tests/integration/test_ui_walk.py` |
| TC7-05 | C7-REG-01 | Regression | Offline suite, Ruff, Pyright, Node tests, the integration lane, the clean install | The lanes on the branch's last commit |
| TC7-06 | C7-SYS-02 | Measured on the hosted pilot's stored alerts | How many stored alerts of sessions 98 to 102 the rule marks, by reason and session; port-scan alerts never marked | `test-results/release_0_10/measure_chatter.py`, read-only |
| TC7-07 | C7-SYS-02 | A live session on PC A after switch-on | Chatter alerts stored Low with the description and folded on the Alerts page; other alerts unchanged | After the merge, the hosted pilot's migration and PC A's restart, with the Lead Architect |
| TC7-08 | C7-DOC-02 | Completion | Results and what is left | Completion report |

## 5. Entry and exit

- **Entry:** the design (part 2, option B) chosen by the Lead Architect on 2026-12-07.
- **Exit:** TC7-01 to TC7-06 pass on the branch; TC7-07 run after switch-on (or recorded as Not
  run, with the reason); the completion report accepted by the Lead Architect.

## 6. Records

Test Log: `docs/testing/cycle-7/test-log.md`. New defects, if any: `docs/testing/cycle-7/defects.md`
(from DEF-56) and a DEF card each. Board change logs: `test-results/board_updates_*.json`.
