# Release 0.8: alerts a person sees on normal browsing, before and after

Script: `measure_directions.py` (reads only), output `measure_directions.json`, run 2026-11-30 on
PC A with `venv\Scripts\python.exe test-results\release_0_8\measure_directions.py
C:\Users\sanmi\AlgoGuard` (the folder that holds the recordings and the bundle, which are not in
git).

Model: `saved_models/attack_types_v1/bundle_model_72.joblib` = local model 97, the bundle active in
the hosted pilot as deployment 5 (model 72's detector with its attack-type part). Each flow comes
from the app's own flow tracker and is scored with the app's `score_batch`, as the Live Monitor
does. Directions are seen from PC A, taken as the address in the most flows of each recording.

## Recordings

All four are PC A's ordinary browsing, recorded for earlier checks (training run 13 step 4 and
DEF-19). Every alert in them is a false alarm.

| Recording | Flows | Seconds | Alerts (0.7: all shown) | On 0.8's Incoming tab | Groups, all | Groups, Incoming |
|---|---:|---:|---:|---:|---:|---:|
| run13/fresh_generator.pcap | 482 | 144.8 | 21 | 2 | 17 | 2 |
| run13/fresh_unseen.pcap | 655 | 141.8 | 27 | 2 | 26 | 2 |
| def19/final_browser.pcap | 502 | 142.6 | 17 | 0 | 16 | 0 |
| def19/final_unseen.pcap | 687 | 144.8 | 50 | 8 | 47 | 8 |
| **All four** | **2,326** | **574.0** | **115** | **12** | **106** | **12** |

## What it shows

- **The Incoming tab cuts the false alarms a person first sees by about 90%** (115 to 12 in 9.6
  minutes of browsing). Browsing is outgoing: 103 of the 115 alerts were PC A connecting out,
  most typed Exploits. They are still kept and one click away under Outgoing.
- **Grouping helps little on browsing** (115 alerts make 106 groups), because every site is a
  different address. Grouping is for one address acting many times, such as a scan, where one
  group replaces hundreds of rows.
- Still about 1.25 incoming alerts a minute on browsing alone: the false-alarm rate itself is
  unchanged in 0.8 (the model is the same); 0.8 changes what is shown first.

## Limits

- Recorded browsing, not a live session: the live check TC3-27 is still open and would confirm
  these numbers in the app itself.
- "This PC" is inferred per recording (192.168.1.225 and 192.168.1.93: PC A's address changed
  between recordings); the app uses the PC's actual addresses.
