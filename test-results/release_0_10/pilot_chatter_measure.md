# TC7-06: how many stored alerts the chatter rule marks (hosted pilot, read-only)

Run on 8 Dec 2026, 02:34 (Asia/Manila), on PC A, from the work folder `C:\Users\sanmi\AlgoGuard-0.10`
(branch `feature/0.10`). Script: `measure_chatter.py` (beside this file); full numbers:
`pilot_chatter_measure.json`.

## How

The script opens the hosted pilot's database read-only (the database refuses any change in such
a session) and reads every stored alert of live capture sessions 98 to 102 with its flow. Each flow
is asked the rule exactly as both Live Monitors ask it (`services/home_chatter.py`), with PC A's
networks and broadcast addresses as read at the time of the run: the sessions were recorded on
PC A. Alerts the port-scan check raised (policy `port-scan-v1`) are never marked, as in the
monitors. Nothing was written to the pilot, and alerts stored before 0.10 stay as they are: this
counts what release 0.10 would have done.

PC A's networks at the run: 192.168.1.0/24 (Wi-Fi, PC A at 192.168.1.217, the router at
192.168.1.1) and 26.0.0.0/8 (another adapter, a virtual private network). Neither changes the counts
below: every marked flow is a group or broadcast address, or DNS to 192.168.1.1.

## Results

| Session | Recorded | Stored alerts | Port-scan alerts | Other alerts | Chatter among the other alerts |
|---|---|---|---|---|---|
| 98 (TC5-01, idle) | 5 Dec | 5 | 0 | 5 | 2 (mDNS) |
| 99 (TC5-02, normal use) | 5 Dec | 13 | 0 | 13 | 5 (3 group: mDNS, SSDP; 2 DNS to the router) |
| 100 ("Save attacks") | 5 Dec | 300 | 0 | 300 | **239** (208 broadcast, 28 group, 3 DNS to the router) |
| 101 (TC5-03, phone scan) | 6 Dec | 7 | 0 | 7 | 0 |
| 102 (TC6-06, phone scan) | 7 Dec | 114 | 106 | 8 | 2 (1 mDNS, 1 DNS to the router) |
| **All** | | **439** | **106** | **333** | **248** |

- Sessions 98, 99, 101 and 102: **9 of the 33 alerts that were not port scans** are chatter,
  the number the design was based on.
- Session 100: **239 of 300**, almost all one device's discovery broadcasts (197 to
  255.255.255.255:10008 and 5 to 192.168.1.255:10008).
- The 106 port-scan alerts of session 102 are not marked, as designed.
- Before 0.10 these 248 alerts were stored at High (76), Medium (100) or Low (72), by the model's
  confidence. With 0.10 they would all be Low, labelled, and folded after the other 85 on the
  Alerts page.

**Result: Pass.** The rule marks the chatter the design counted and nothing of the port scans.
