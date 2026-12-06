# AlgoGuard test cycle 6: Test Log (release 0.9, port-scan check)

Version 1.0, in progress · Plan: `test-plan.md`

Times are Asia/Manila. "Build" is the commit on branch `feature/0.9` (work folder
`C:\Users\sanmi\AlgoGuard-0.9`) unless a row says main. PC A's running copy stays on main until
the Lead Architect's word.

## Revision history

| Version | Date | Rows | Change |
|---|---|---|---|
| 1.0 (in progress) | 2026-12-06 to | 1- | The check, the replays, the migration, the pages and the regression lanes on the branch |

## Rows

| Row | Test case | Card | Build | Time | Result | Evidence and notes |
|---|---|---|---|---|---|---|
| 1 | TC6-01 The check on its own | C6-UNT-01 | c7f814a | 6 Dec 22:41 | Pass | `tests/test_scan_detector.py`, 39 tests, written before the code (they failed: no module; then passed). A scan is caught at exactly the 20th distinct port; a port 60.5 s old is forgotten, one 60.0 s old still counts; repeats count once; a flow that finishes late never makes newer ports look old; TCP and UDP count apart; pairs are separate; ten kinds of input ignored (mDNS, SSDP and IPv6 group addresses, 255.255.255.255, the network's broadcast address, ICMP, no protocol, a source equal to its destination, a non-address, no destination); ports that are not whole numbers from 1 to 65535 and flows without a time ignored; the oldest pair dropped at the cap and quiet pairs after 60 s. **The cycle 5 phone scan** (session 101's 235 stored probes, ports and seconds from the hosted pilot, read-only): caught at its 20th probe, 18 s after the first, and every later probe a hit. **PC A's 8 recordings of normal use** (DEF-19 and run 13, 110 to 2,050 flows each, read through the flow tracker): no hit; measured first, no pair went above 3 distinct ports in a minute |
| 2 | TC6-02 Replays of a scan, cloud and local mode | C6-SYS-01 | 7d68b88, 37bb39c | 6 Dec 22:47 to 22:51 | Pass | `tests/test_release_0_9.py`: a packet file with a 30-port scan (each SYN answered by a reset) and two web sessions, replayed by the cloud Live Monitor (fake cloud): probes 1 to 19 keep the model's verdict; 20 to 30 are Attack at 100%, Reconnaissance, counting 20 to 30 ports; 11 uploads with policy port-scan-v1, each with a Medium alert "Port scan: 192.168.1.206 tried *n* ports of 192.168.1.217 within 60 s (AlgoGuard's port-scan check)."; the web sessions untouched; nothing refused. A cloud without the 0.9 update: all 32 flows taken, none with the new policy, the same 11 Medium alerts. A sample (CSV) replay: no scan. What is uploaded: the model's attack score kept, the type model's guesses kept only on the model's own Attacks, nothing else of the check sent. Local mode (`tests/test_traffic_sources.py`): the same 11 stored as Attack 100% with Medium alerts and the description, the model's probability as it gave it |
| 3 | TC6-05 The pages | C6-SYS-01 | 37bb39c, 1d2692e | 6 Dec 22:51 to 22:52 | Pass | A saved scan reads "Reconnaissance (port scan)" with no percentage, with or without the type model's guesses; model types unchanged ("Exploits · 64%", "Reconnaissance · 81%"); the Alerts list shows it with its description (`tests/test_release_0_9.py`). The Live Monitor feed's own code, run by `tests/scan_feed.test.cjs` (new, added to CI and the suite runner): "Reconnaissance (port scan)" with the port count on hover, no estimates list. The browser walk: row 7 |
| 4 | TC6-03 The migration on the local stack | C6-INT-01 | fb83e0b | 6 Dec 22:56 | Pass | `tests/integration/test_port_scan_policy.py` before the migration: the 3 tests that need it failed and the 10 refusals and older uploads passed, as expected. After `supabase migration up --local` (20261206010000_port_scan_check.sql only): 13 passed: the support function answers a signed-in caller and refuses an anonymous one; port-scan rows stored with and without guesses, with their Medium alerts; 8 invalid combinations refused (another type, on a Normal, a partial guess, the same guess twice, second above first, an unknown guess, an unknown policy, v1 without guesses); 0.7 and 0.8 uploads taken. With `test_cloud_schema.py` and `test_network_sides.py`: 42 passed |
| 5 | TC6-04 Regression: offline, Ruff, Pyright, Node | C6-REG-01 | fb83e0b | 6 Dec 22:58 to 23:07 | Fail | Offline suite 1,096 passed (the recordings included), 0 failed, in 9 min 34 s (main before the release: 1,037 passed, 1 skipped); Ruff clean; Node 20 passed (4 files). Pyright: 2 errors in the new integration test. **DEF-53** |
| 6 | TC6-04 Pyright (re-test of DEF-53) | C6-REG-01 | eb95869 | 6 Dec 23:07 | Pass | 0 errors, 0 warnings; Ruff clean. DEF-53 fixed on the branch |
