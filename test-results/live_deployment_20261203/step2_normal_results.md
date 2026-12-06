# Live deployment test, step 2: PC A in normal use

**Date:** 2026-12-05 (local), analysed the same morning
**Machine:** PC A, Wi-Fi, live capture, "Save every flow"
**Build:** PC A's own installation, the repository folder at main 23e6dcb (release 0.8.4's code, 1797e70; records commits only since), signed in to the hosted pilot (its health report: `0.8.4+23e6dcb`)
**Model:** Stacking Ensemble, deployment #5 (pinned)
**Condition:** the Lead Architect browsed websites and watched YouTube. No attack was run, so every alert is a false alarm.

## What was recorded

| Item | Value |
|---|---|
| Capture session | #99, 04:42:48 to 06:20:05 local (1 h 37 min) |
| Packets captured / dropped | 1,182,133 / 0 |
| Flows checked by the model | 5,659 (about 58 per minute) |
| Flows flagged as attacks | 152 |
| AlgoGuard's own upload packets ignored | 10,650 |
| Flows saved online | 300 (the first 1 min 41 s only, the pilot's limit per session) |

Totals come from the Live Monitor's stop message (`system_log` 16484). Per-flow detail comes from the 300 saved flows.

## False alarms

| Measure | Lab (dataset) | Idle PC A (step 1) | Normal use (step 2) |
|---|---|---|---|
| False alarm rate | 2.7% | 2.05% | **2.69%** (152 of 5,659) |
| False alarms per hour | | about 54 | **about 94** (about 1.6 a minute) |
| Saved sample | | 1.67% (5 of 300) | 4.33% (13 of 300) |

Normal use sits right at the lab's rate. The saved sample is higher because it covers only the first 1 min 41 s, when the browser was opening many new connections at once.

## The 13 saved false alarms

| Kind of traffic | Alerts | Example destinations | Score bands |
|---|---|---|---|
| HTTPS and QUIC (UDP 443) to web and cloud services | 8 | Google and cloud addresses, a web service | Very high 4, High 1, Medium 3 |
| DNS over TCP to the home router (192.168.1.1:53) | 2 | the router | High 1, Medium 1 |
| mDNS from other devices on the Wi-Fi (224.0.0.251:5353) | 2 | 192.168.1.200, 192.168.1.66 | Very high 1, High 1 |
| SSDP device discovery (239.255.255.250:1900), sent by this PC | 1 | the SSDP group address | Very high 1 |

Types guessed: Exploits 7, Fuzzers 3, Unclear 3 (Exploits or Generic, Exploits or Fuzzers, DoS or Exploits).

Unlike the idle session, 4 of the 13 are in the Medium band, so a higher threshold would remove some of them. The other 9 are High or Very high. Three of the 13 are local-network discovery (mDNS and SSDP), and two are DNS to the router: all candidates for an allow-list.

## The 300 saved flows at a glance

* Normal 287, Attack 13. Score bands: Low 287, Medium 4, High 3, Very high 6.
* Outgoing 293, incoming 7. TCP 237, UDP 63.
* Main destination ports: 443 (HTTPS and QUIC) 244, 53 (DNS) 37.
* 95% of flows scored below 0.30 attack probability.

## Laptop cost

Sampled every 30 s from 04:43 to 05:58 (150 readings, the first 75 minutes of the session). This time the sampler left out VS Code's helpers and recorded each process.

| Measure | Value |
|---|---|
| AlgoGuard CPU (share of the whole processor) | **5.8% average**, peak 9.5% |
| AlgoGuard memory, all processes | **1.16 GB average** (1.11 to 1.19 GB) |
| Memory growth, first half to second half | 1.0% (1,156 to 1,168 MB) |
| Time from flow end to verdict (model step) | **131 ms median, 231 ms at the 95th percentile** |
| Whole PC CPU | 23% average, peak 47% |
| Whole PC memory in use | 90% average, peak 98% |

AlgoGuard's memory by process (averages):

| Process | Memory | CPU |
|---|---|---|
| The web app (`app.py`) | 585 MB (peak 610) | 1.9% |
| The model worker (`services.inference_worker`) | 441 MB | 3.0% |
| The capture worker (`services.capture_worker`) | 65 MB | 1.0% |
| The launcher window (`algoguard_launcher.pyw`) | 58 MB | 0.0% |
| Three venv starters (each starts the real process above) | 4 to 5 MB each | 0.0% |

The web app alone stays well under cycle 2's 1 GiB limit for the main process, and the CPU peak is well under the hosted pilot's 50%. The PC itself was short of memory (98% at peak) with the browser and YouTube open. AlgoGuard's share was about 1.2 GB of that.

## Limits

* Per-flow detail covers only the first 1 min 41 s (the 300-flow limit).
* The resource sampler covered the first 75 of the 97 minutes.
* Measurement only. Nothing in the app was changed.
