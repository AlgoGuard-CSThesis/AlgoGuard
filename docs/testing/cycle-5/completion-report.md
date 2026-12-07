# AlgoGuard test cycle 5: Test Completion Report (live deployment evaluation)

Version 1.0 · 2026-12-06 · Status: **accepted by the Lead Architect** (2026-12-07) · Plan:
`test-plan.md` · Log: `test-log.md` · Defects: `defects.md` · Board: Testing Kanban, cards C5-*,
DEF-52

## 1. Verdict

Cycle 5 measured the deployed model on PC A's real traffic: deployment 5, training run 13's
Stacking Ensemble with the attack-type model, run by release 0.8.4's code. Nothing in the app,
the model or the hosted pilot was changed during the cycle.

- **False alarms are few as a share, many as a count.** 2.05% of flows on an idle PC and 2.69%
  in normal use, below the plan's 2.7% and below the deployed model's own lab figure (6.9%, see
  section 5). But a PC opens 44 to 58 connections a minute, so that is about 54 alerts an hour
  idle and 94 in normal use, one or more a minute.
- **A port scan was not recognised (DEF-52).** Of 235 probes from a phone, 5 were flagged
  (2.1%, no more than harmless traffic) and none was typed Reconnaissance. In the lab the same
  model catches at least 97.5% of UNSW-NB15's Reconnaissance flows.
- **The laptop cost is small.** AlgoGuard's CPU peaked at 9.5% of the machine (limit 50%), its
  memory stayed level at about 1.16 GB for all its processes, and the model's step per flow had
  a median of 129 to 200 ms (limit 500 ms).
- **TC5-04 (a traffic burst) was not run:** a phone cannot send a real flood.

One defect was found, DEF-52 (High / Medium). The Lead Architect decided on 2026-12-06 ("find a
way to make this system better in detecting", then "All three, in order"): the fix is a
port-scan check in release 0.9, tested in cycle 6 (section 4).

## 2. Results by card

| Card | Test cases | Result |
|---|---|---|
| C5-DOC-01 Test plan | plan v1.0 | Done; one figure corrected by this report (section 5) |
| C5-SYS-01 False alarms on live traffic | TC5-01, TC5-02 | Pass: 2.05% idle (99 of 4,827 flows), 2.69% in normal use (152 of 5,659) |
| C5-SYS-02 Safe attacks from a phone | TC5-03, TC5-04 | TC5-03 Fail: DEF-52. TC5-04 Not run (a phone cannot send a real flood) |
| C5-PRF-01 What live capture costs the laptop | TC5-05 | Pass in all three sessions |
| C5-LOG-01 Test Log and Defect Reports | - | Rows 1 to 7, DEF-52 |
| C5-DOC-02 This report | TC5-06 | Section 3 |

## 3. Dataset against real life (TC5-06)

| Measure | Lab (UNSW-NB15) | Idle PC A (TC5-01) | Normal use (TC5-02) | Phone port scan (TC5-03) |
|---|---|---|---|---|
| Session | Run 13's one-time final test, 32,610 rows no model had read | 98, 1 h 49 min | 99, 1 h 37 min | 101, 3 min 25 s |
| Flows checked | 32,610 | 4,827 | 5,659 | 1,279 |
| Harmless flows flagged | **6.9%** (15.1% on the file-1 hold-out; 4.1% and 4.4% on two earlier recordings of PC A's browsing) | **2.05%** | **2.69%** | - |
| False alarms an hour | - | about 54 | about 94 | - |
| Attacks flagged | **92.8%**; Reconnaissance at least 97.5% | - | - | **5 of 235 probes (2.1%)** |
| Typed Reconnaissance | 70.8% of the caught Reconnaissance attacks named right (the type model's one-time test) | - | - | **0 of 5** |
| Model step per flow, median / 95th percentile | - | 129 / 200 ms | 131 / 231 ms | 200 / 231 ms |
| AlgoGuard's CPU, average / peak (share of the machine) | - | 6.5% / 7.6% | 5.8% / 9.5% | 6.1% / 8.3% |

Lab figures: `docs/MODEL_TRAINING.md`, sections 8 and 11. Live figures: Test Log rows 1 to 6.
Whole-session counts come from the Live Monitor's stop message; per-flow detail from the 300
flows the pilot stores per session.

**What the table shows:**

- **Harmless traffic is flagged less live than in the lab.** PC A's own browsing was part of
  run 13's training (counted ten times), and the dataset's normal traffic comes from a 2015 lab
  network, so a 2026 home PC is closer to what the model learned as normal than the dataset's
  hold-out is. The two earlier recordings of PC A (4.1% and 4.4%) were short browsing bursts,
  whose first connections are the ones most often flagged (row 3: the 300 stored flows of the
  normal-use session, its first 1 min 41 s, had 4.33%).
- **A low rate still makes a long list.** About 40% of the stored false alarms in the idle and
  normal-use sessions (7 of 18) were local discovery or lookups: mDNS and SSDP to group
  addresses, and DNS to the home router. In an unplanned session the same week (session 100,
  "Save attacks", not a test case), one home device's UDP broadcasts to port 10008, 202 in
  8 minutes, made 239 of the 300 stored alerts.
- **A dataset score does not carry over to an attack the dataset does not show.** UNSW-NB15's
  Reconnaissance flows carry the attack tools' own patterns. Fing's probes are single short
  connections to one port each, which look like harmless ones when judged one at a time, and the
  model judges every flow on its own. In the stored flows the phone touched 232 distinct ports of
  PC A in one minute; every other pair of addresses touched at most 2.

## 4. DEF-52 and what follows

The Lead Architect's decision (2026-12-06) has three parts, in order:

1. **Port-scan check, release 0.9.** One address touching at least 20 distinct ports of another
   within 60 seconds is called Attack, type Reconnaissance, alert Medium, with the description
   "Port scan: ... tried N ports of ... within 60 s". The model still scores every flow and its
   score is kept. Built on branch `feature/0.9`; tested in test cycle 6 (cards C6-*). Replaying
   session 101's stored probes, the check catches the scan at its 20th distinct port; on PC A's
   eight recordings of ordinary traffic no pair of addresses goes above 3 ports a minute, so it
   never fires. Waiting for the Lead Architect: the merge into main and the push, the hosted
   pilot's migration, and TC6-06 (TC5-03's steps repeated). DEF-52 stays open until TC6-06
   passes.
2. **Home-network chatter.** Measured on sessions 98 to 101 (section 3); the choice between
   leaving the alerts as they are, marking them Low and grouping them, or not raising them is
   the Lead Architect's (recommended: mark them Low and group them).
3. **CIC-IDS2017 training data**, read by AlgoGuard's own flow tracker and labelled from the
   dataset's attack schedule: the conversion is ready on branch `feature/cic-data`; it needs the
   Friday capture downloaded.

## 5. Correction to the plan

The plan (section 1, and the expected results of TC5-01 and TC5-02) quotes the lab figures as
accuracy about 95% and a false-positive rate of 2.7%. Those are model 60's, deployed until
release 0.6.1. Deployment 5's detector is training run 13 (local model 72, deployed from 0.6.1):
accuracy 92.9%, recall 92.8% and a false-positive rate of 6.9% on its final test.

TC5-01 and TC5-02 were judged against 2.7%, which is stricter than the deployed model's own
figure, and both pass against either; the verdicts do not change. Test Log rows 1 and 3 and the
evidence files `step1_idle_results.md` and `step2_normal_results.md` say "lab 2.7%": read it as
the plan's limit, not as the deployed model's lab result. The plan is kept as written.

## 6. Limits

- **300 stored flows per session** (the pilot's limit, by design): per-flow detail covers each
  session's first minutes (the scan's first 22 seconds); whole-session totals come from the stop
  message.
- **One PC, one home network, one scan app.** Other scan tools and styles, and other networks,
  were not tried.
- **No live DoS test** (TC5-04 Not run), so DoS on live traffic is untested.
- **VS Code stayed open** in every session to run the recorder; its own traffic is included.
- **The idle session ran 1 h 49 min** instead of an hour (Stop was pressed late); nobody used
  the PC, so all of it counts as idle.

## 7. Evidence

- Test Log rows 1 to 7; DEF-52.
- `test-results/live_deployment_20261203/`: `step1_idle_results.md`, `step2_normal_results.md`,
  `step3_scan_results.md`, the resource samples (`*_resources*.csv`), `sample_resources.py` and
  the baselines (`baseline_*.txt`).
- Board change logs `test-results/board_updates_20261205_cycle5_*.json` and
  `board_updates_20261206_cycle5_*.json`.

## 8. Acceptance

Accepted by the Lead Architect on 2026-12-07. Cycle 5's records close as version 1.0, tagged
`test-cycle-5-v1.0`: the plan, the Test Log (rows 1 to 7: TC5-01, TC5-02 and TC5-05 passed,
TC5-03 failed with DEF-52, TC5-04 not run), this report with TC5-06's table, and DEF-52's report.
DEF-52 stays open. By acceptance its fix, release 0.9, had been merged into main as 548bb2e and
pushed, with CI passed (cycle 6 Test Log rows 13 to 16); the hosted pilot's migration and the
re-test, TC6-06, belong to cycle 6.
