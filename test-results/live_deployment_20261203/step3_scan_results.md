# Live deployment test, step 3: port scan from the phone

**Date:** 2026-12-06, 22:00 to 22:04 local
**Machine:** PC A on the home Wi-Fi at 192.168.1.217 (Ethernet unplugged, hotspot off), live capture on the Wi-Fi adapter, "Save every flow"
**Build:** PC A's own installation, the repository folder at main 9c5ccf7 (release 0.8.4's code, 1797e70; records commits only since), signed in to the hosted pilot (its health report: `0.8.4+9c5ccf7`)
**Model:** Stacking Ensemble, deployment #5 (pinned)
**Attack:** Fing's "Find open ports" on the Lead Architect's phone (192.168.1.206, same Wi-Fi) against PC A. Fing found 3 open ports: 135 (msrpc), 139 (netbios-ssn) and 445 (microsoft-ds); its screen shows the scan done at 22:02:20.

## What was recorded

| Item | Value |
|---|---|
| Capture session | #101, 22:00:57 to 22:04:22 local (3 min 25 s) |
| Packets captured / dropped | 11,993 / 0 |
| Flows checked by the model | 1,279 |
| Flows flagged as attacks | 11 (0.86%) |
| AlgoGuard's own upload packets ignored | 1,236 |
| Flows saved online | 300 (22:01:13 to 22:02:07): 235 of the phone's probes, 3 mDNS flows from the phone, 62 other flows |

Totals come from the Live Monitor's stop message (`system_log` 17099). Per-flow detail comes from the 300 saved flows. The scan's remaining probes fall among the 979 flows that were not stored (the pilot's limit of 300 per session).

## Was the scan caught?

| Measure | Result |
|---|---|
| Phone's probes in the saved flows | 235, each to a different port of PC A, 22:01:45 to 22:02:07 |
| Probes flagged as attacks | **5 of 235 (2.1%)**: the same share as the false alarms on harmless traffic (2.05% idle, 2.69% normal use) |
| Score bands of the 235 | Low 230, High 1, Very high 4 |
| First alert for the phone's address | 22:01:45, the first probe the capture closed (port 139, one of the open ports): within a second of the scan reaching PC A |
| Types of the 5 alerts | Exploits (64%, port 139); Unclear, Exploits 45% or DoS 23% (ports 161, 110 and 67); Unclear, Exploits 38% or DoS 22% (port 68) |
| Reconnaissance among the two closest types | **None of the 5** |
| Whole session | 11 alerts of 1,279 flows; 7 of them in the saved flows (5 probes, 2 of this PC's own HTTPS connections), so at most 4 among the 979 flows not stored |

AlgoGuard did raise alerts for the phone's address, starting within a second of the scan. But it flagged only about 1 probe in 50, which is no more than it flags harmless traffic, and never named the scan Reconnaissance. The model checks each connection on its own. A single knock on a closed port looks like a short harmless connection. A scan is only obvious when many knocks from one address are looked at together, which a per-flow model does not do. This is recorded as **DEF-52**.

## Laptop cost

Sampled every 30 s (`attack_resources.csv`, `attack_resources_processes.csv`; 7 readings during the session).

| Measure | Value |
|---|---|
| AlgoGuard CPU (share of the whole processor) | **6.1% average**, peak 8.3% |
| AlgoGuard memory, all processes | peak 948 MB (web app 421 MB, model worker 441 MB, capture worker 63 MB, launcher 12 MB, starters 4 to 5 MB each); Windows then trimmed the web app and the model worker to 80 to 140 MB and about 240 MB |
| Time from flow end to verdict (model step) | **200 ms median, 231 ms at the 95th percentile** (the phone's probes alone: 220 ms median, as they closed in batches of over a hundred) |
| Whole PC CPU | 23% average, peak 31% |

The session was too short (3.5 minutes) to compare its halves for memory growth.

## Limits

* Per-flow detail covers the first 22 seconds of the scan (235 probes); the rest is known only from the session's totals.
* One scan, from one phone app, in Fing's own style; other scan tools and styles were not tried.
* Measurement only. Nothing in the app was changed.
