# AlgoGuard test cycle 5: test plan (live deployment evaluation)

Version 1.0 · 2026-12-05 · Board: Testing Kanban, cards C5-* · Evidence:
`test-results/live_deployment_20261203/`

## 1. Purpose

Measure how the deployed model behaves on PC A's real network traffic and compare it with the
lab results on the dataset (Stacking Ensemble: accuracy about 95%, false-positive rate 2.7%).
The Lead Architect asked for it after AlgoGuard raised attack alerts on PC A while nobody was
using the PC. The cycle measures only: it changes nothing in the app, the model or the hosted
pilot. Any tuning (an allow-list, a different threshold) is a separate decision after the
completion report. Cycle 4's records stay as they are (test-cycle-4-v1.2).

## 2. Scope

**In:** live capture on PC A with "Save every flow": an idle session, a session of normal use,
safe attacks from the Lead Architect's own phone on his own Wi-Fi against PC A, and what the
app costs the laptop during those sessions. Read-only queries of the hosted pilot for the
results.

**Out:** any change to the app, the model or the hosted pilot; pushing; attacks on any device
but PC A, or from outside the Lead Architect's own network; the dataset lanes of cycles 1 to 4.

**Known limit:** the hosted pilot stores at most 300 flows per capture session
(`SESSION_LIMIT` in `cloud_outbox.py`, by design). Per-flow detail therefore covers each
session's first 300 flows; whole-session totals come from the Live Monitor's stop message in
the cloud's `system_log` ("N flows analysed, M attacks detected").

## 3. Build and environment

- Build: PC A's own installation, the repository folder at main (release 0.8.4's code, merged
  as 1797e70), signed in to the hosted pilot; deployment 5 (Stacking Ensemble). Each Test Log
  row names its commit, as the installation reports it to the pilot.
- PC A: Windows 11, Wi-Fi, live capture started by the Lead Architect from the Live Monitor.
- Resources: `test-results/live_deployment_20261203/sample_resources.py`, every 30 s.
- Attacks: an app on the Lead Architect's phone on the same Wi-Fi (for example Fing's port
  scan).

## 4. Test cases

| ID | Card | Test case | Expected | How |
|---|---|---|---|---|
| TC5-01 | C5-SYS-01 | Idle PC A: nobody uses it, every alert is a false alarm | False-alarm rate no higher than the lab's 2.7%; alerts per hour, guessed types and destinations recorded | Live capture of at least an hour |
| TC5-02 | C5-SYS-01 | Normal use: browsing and YouTube | False-alarm rate no higher than the lab's 2.7%; alerts per hour recorded | Live capture of about an hour |
| TC5-03 | C5-SYS-02 | Port scan from the phone | At least one alert for the phone's address; time to the first alert recorded; Reconnaissance among the two closest types | Phone app's port scan of PC A during a live capture |
| TC5-04 | C5-SYS-02 | Traffic burst from the phone | At least one alert for the phone's address; DoS among the two closest types. Recorded as Not run if the phone cannot send a burst | Phone app during a live capture |
| TC5-05 | C5-PRF-01 | What live capture costs the laptop, in each session | AlgoGuard's CPU peak at most 50% of the machine (the hosted pilot's limit); memory without steady growth (the session's halves within 10%); the model's step per flow, median under 500 ms | `sample_resources.py`; the stored `latency_ms` |
| TC5-06 | C5-DOC-02 | Dataset against real life | One table: lab figures beside each live session's | Completion report |

## 5. Entry and exit

- **Entry:** release 0.8.4 on main, PC A signed in to the hosted pilot with deployment 5.
- **Exit:** TC5-01 to TC5-05 run (TC5-04 may be Not run, with the reason) and recorded; the
  completion report with TC5-06's table accepted by the Lead Architect.

## 6. Records

Test Log: `docs/testing/cycle-5/test-log.md`. Defects, if any: `docs/testing/cycle-5/defects.md`
(DEF-52 onwards) and a DEF card each. Board change logs: `test-results/board_updates_*.json`.

## 7. Completion

`docs/testing/cycle-5/completion-report.md`, accepted by the Lead Architect; the records are
tagged `test-cycle-5-v1.0`.
