# TC6-06: the phone's port scan of PC A again, with release 0.9 (DEF-52 re-test)

**Date:** 2026-12-07, 12:16 to 12:20 local (Asia/Manila)
**Machine:** PC A on the home Wi-Fi at 192.168.1.217, live capture on the Wi-Fi adapter, "Save every flow"
**Build:** PC A's own installation, the repository folder on main, restarted at 09:29 after the merge; its health report to the hosted pilot: `0.9.0+bd8b70e` (release 0.9's code, 548bb2e; records and tests only since)
**Pilot:** migrated for 0.9 at 09:09 (Test Log row 17), so it takes the port-scan check's own type
**Model:** Stacking Ensemble, deployment #5 (pinned), unchanged since cycle 5
**Attack:** cycle 5's TC5-03 steps again. Fing's "Find open ports" on the Lead Architect's phone (192.168.1.206, same Wi-Fi) against PC A. Fing found the same 3 open ports as in cycle 5: 135 (msrpc), 139 (netbios-ssn) and 445 (microsoft-ds); its screen showed the scan done at 12:18:35.

Read from the hosted pilot, read-only, after the session.

## What was recorded

| Item | Value |
|---|---|
| Capture session | #102, 12:16:48 to 12:20:03 local (3 min 15 s), status stopped |
| Packets captured / dropped | 13,059 / 0 |
| Flows checked | 1,556 |
| Flows flagged as attacks | 1,023 (cycle 5's scan session: 11 of 1,279) |
| AlgoGuard's own upload packets ignored | 1,189 |
| Flows saved online | 300 (12:16:56 to 12:17:52), all uploaded, 0 refused, 0 waiting: 125 of the phone's probes, 2 other flows from the phone, 173 from other devices and this PC |
| Flows not stored | 1,256 (the pilot's limit of 300 per session), as the health report also says |

Totals come from the Live Monitor's stop message (`system_log` 17402). Per-flow detail comes from the 300 saved flows.

## Was the scan caught?

| Measure | Result |
|---|---|
| Phone's probes in the saved flows | 125, each to a different port of PC A, verdicts from 12:17:32 to 12:17:52 |
| Probes 1 to 19 | the model's own verdict, kept: all Normal, Low band, no type |
| From the 20th port | **all 106** found by the port-scan check: Attack, confidence 100, **Reconnaissance**, policy `port-scan-v1`, each with a **Medium** alert |
| The alerts' counts | "tried 20 ports" to "tried 125 ports", each count exactly once |
| The first scan alert | 12:17:51: "Port scan: 192.168.1.206 tried 20 ports of 192.168.1.217 within 60 s (AlgoGuard's port-scan check)." |
| The model alone on the probes | 4 of 125 (3.2%) would have been Attack (Very high band); for these 4 the type model's guesses are kept with the check's type, as designed; cycle 5: 5 of 235 (2.1%) |
| Marked as a scan, other devices | **none**: no `port-scan-v1` row for any other address (another device's 66 SSDP messages to the group address 239.255.255.250 were rightly not counted) |
| Other devices' false alarms (the model) | 8 of 173 (4.6%): Exploits, Fuzzers and Unclear; cycle 5's normal use: 4.33% of its 300 stored |

Cycle 5 (DEF-52): 5 of 235 probes flagged, none Reconnaissance. Now: every probe from the 20th port is flagged, typed Reconnaissance (port scan) and alerted at Medium. The session's 1,023 attacks against cycle 5's 11 fit the scan's later probes being flagged as well, but they lie among the flows not stored, so they are known only from the session's totals.

## Notes

* The phone's first 19 probes reached a verdict one by one from 12:17:32; the other 106 closed together at 12:17:51, as the probes did in cycle 5 (in batches of over a hundred). So the first scan alert came 19 s after the first probe's verdict: the time is set by when the capture closes the probes' connections, not by the check.
* More of the 300 stored flows went to other traffic this time (173, against 62 in cycle 5), so 125 probes were stored against 235.

## Limits

* One scan, from one phone app, in Fing's own style, as in cycle 5.
* Per-flow detail covers the first 125 probes (about 20 s of the scan); the rest is known only from the session's totals.
* Measurement only. Nothing in the app was changed.
