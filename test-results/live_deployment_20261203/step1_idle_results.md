# Live deployment test, step 1: idle PC A

**Date:** 2026-12-03 (analysed 2026-12-05)
**Machine:** PC A, Wi-Fi, live capture, "Save every flow"
**Build:** PC A's own installation, the repository folder at main 2fd4102 (release 0.8.4's code, 1797e70), signed in to the hosted pilot (its health report: `0.8.4+2fd4102`)
**Model:** Stacking Ensemble, deployment #5 (pinned)
**Condition:** all apps closed except VS Code; nobody used the PC. Every alert is therefore a false alarm.

## What was recorded

| Item | Value |
|---|---|
| Capture session | #98, 14:26:17 to 16:15:17 local (1 h 49 min) |
| Packets captured / dropped | 41,904 / 0 |
| Flows checked by the model | 4,827 (about 44 per minute) |
| Flows flagged as attacks | 99 |
| AlgoGuard's own upload packets ignored | 14,425 |
| Flows saved online | 300 (first 5 min 20 s only, see note) |

**Note on the 300 limit.** The pilot uploads at most 300 flows per capture session (`SESSION_LIMIT = 300` in `cloud_outbox.py`). The other 4,527 flows were checked but not stored. The full-session totals above come from the app's own stop message in `system_log` (log 16181). The per-flow detail below comes from the 300 saved flows.

## False alarms

| Measure | Lab (dataset) | Live, idle PC A |
|---|---|---|
| False alarm rate | 2.7% | **2.05%** (99 of 4,827) |
| False alarm rate, saved sample | | 1.67% (5 of 300) |
| False alarms per hour | | **about 54** (about one a minute) |

The idle false alarm rate is close to, and slightly better than, the lab figure. The problem is not the rate but the volume: about 44 flows a minute means about one false alert a minute on a PC doing nothing.

Earlier, 9,784 of the 15,502 flows in the online database (63%) were alerts. That figure mixes in the attack test files replayed during earlier testing, so it does not describe live traffic.

## The 5 saved false alarms

| Time (local) | Where to | What it probably is | Score | Type guessed |
|---|---|---|---|---|
| 14:26:51 | 224.0.0.251:5353 (from 192.168.1.193) | mDNS: another device on the Wi-Fi announcing itself | 0.97 | Unclear (DoS 24% / Fuzzers 23%) |
| 14:27:02 | 142.251.154.120:443 | HTTPS to a Google address | 0.98 | Exploits (84%) |
| 14:28:27 | 107.167.96.31:443 | HTTPS to a background web service | 0.99 | Generic (61%) |
| 14:28:44 | 224.0.0.251:5353 (from 192.168.1.193) | mDNS again, same device | 0.89 | Fuzzers (90%) |
| 14:30:18 | 44.221.159.161:61833 | Cloud server (Amazon address range) on an unusual port | 0.99 | Exploits (78%) |

The false alarms are confident ones (4 of 5 in the "Very high" band), so a higher alert threshold alone would not remove most of them. Two of the five come from local-network discovery (mDNS, port 5353), which is a candidate for an allow-list.

## The 300 saved flows at a glance

* Normal 295, Attack 5. Score bands: Low 295, High 1, Very high 4.
* Outgoing 265, incoming 35. TCP 240, UDP 60.
* Main destination ports: 443 (HTTPS) 250, 5353 (mDNS) 31, 3544 (Teredo) 13.
* 95% of flows scored below 0.10 attack probability.

## Laptop cost

| Measure | Before Start (app closed) | During capture |
|---|---|---|
| AlgoGuard CPU (share of the whole processor) | 0.06% | **6.5% average** (4.8 to 7.6%) |
| AlgoGuard memory | 33 MB (VS Code's formatter only, see below) | **1.17 GB average** (1.12 to 1.19 GB); about **1.14 GB** without the formatter |
| Memory growth, first half to second half | | 1.2% (1,166 to 1,180 MB) |
| Whole PC CPU | | 24% average |
| Whole PC memory in use | | 84% average |
| Time from flow end to verdict (model step) | | **129 ms median, 200 ms at the 95th percentile** |

The CPU and memory were sampled every 30 s for the first 65 minutes of the capture (130 readings, `idle_resources_capture.csv`). The before-Start file is `idle_resources.csv`. The sampler counted every Python process whose command line contained "AlgoGuard". A check on 2026-12-05 showed that this includes VS Code's code formatter, which runs on AlgoGuard's venv: it was the only match before Start (33 MB). The nine processes from the capture had closed by then, so they could not be split further. The sampler now skips VS Code's helpers and writes each process on its own line for the next steps. Limits used in earlier cycles: process CPU peak at most 50% (hosted pilot, `docs/migration/05f-pilot.md`), met at 7.6%. Cycle 2's soak limit of 1 GiB was for the main app process alone under a sample replay, so it is not directly comparable with this sum.

## Limits

* Detail per flow covers only the first 5 min 20 s because of the 300-flow upload limit. The totals cover the whole session.
* The capture ran 1 h 49 min instead of the planned hour because Stop was pressed late. Alec confirmed nobody used the PC for the whole session, so all 1 h 49 min counts as idle and all 99 alerts are false alarms. The minute-by-minute alert spread after 14:31 is not available.
* VS Code stayed open to run the recorder, so a small amount of its traffic is included.
* Measurement only. Nothing in the app was changed.
