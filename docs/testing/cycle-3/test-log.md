# AlgoGuard test cycle 3: Test Log (release 0.7)

Plan: `test-plan.md`. Times are Asia/Manila, 2026-11-27. "Build" is the commit on
`feature/attack-types` (Plan A's model work is on main: 1767c85 to 2158dc5).

| Row | Test case | Card | Build | Time | Result | Evidence and notes |
|---|---|---|---|---|---|---|
| 1 | TC3-01 Worktree with no hosted-pilot settings | C3-ENV-01 | de66b1d | 09:00 | Pass | Worktree `C:\Users\sanmi\AlgoGuard-attack-types` on feature/attack-types; no `.env`; venv and node_modules linked from the repository folder |
| 2 | TC3-02 Local stack with the 0.7 migration | C3-ENV-01 | cb125d9 | 09:50 | Pass | `supabase migration up --local` applied only `20261127010000_attack_types.sql` |
| 3 | TC3-03 Offline suite | C3-UNT-01 | cb125d9 | 09:47 | Pass | 843 passed, 113 deselected (integration) |
| 4 | TC3-04 Ruff | C3-UNT-01 | cb125d9 | 09:47 | Pass | All checks passed |
| 5 | TC3-05 Pyright | C3-UNT-01 | cb125d9 | 09:47 | Pass | 0 errors (13 found and fixed earlier in a4da8ae) |
| 6 | TC3-06 Node polling tests | C3-UNT-01 | cb125d9 | 09:47 | Pass | 11 pass, 0 fail |
| 7 | TC3-07 Integration lane | C3-INT-01 | cb125d9 | 09:53 | Pass | 108 passed, 5 skipped (3 capture tests need an administrator terminal; clean install and browser walk are opt-in). The 11 type and score database tests passed: typed and "Unclear" uploads stored, eight rule-breaking types refused, a Normal with a type refused, an older payload stored untyped |
| 8 | TC3-08 Unmigrated cloud | C3-INT-01 | cb125d9 | 09:47 | Pass | `test_a_cloud_without_type_columns_gets_untyped_uploads`: the analyst sees the type, the upload is stored untyped, and typed once the columns exist |
| 9 | TC3-09 Protocol before training | C3-SYS-01 | 1767c85 | 08:3x | Pass | Protocol and helpers committed before step 1 (efb7945) and the fit (996e1c5) |
| 10 | TC3-10 One-time test ship rule | C3-SYS-01 | 2158dc5 | 08:47 | Pass | Run 13 reproduced its recorded test; caught attacks 16,094: 67.7% named, 87.7% right (rule: 50%, 80%) |
| 11 | TC3-11 False alarms' types | C3-SYS-01 | 2158dc5 | 08:47 | Pass | Test file 1,060: Fuzzers 826, Exploits 155, Unclear 61, others 18. PC A browsing: Exploits 41 of 48 flagged flows |
| 12 | TC3-12 Live Monitor type | C3-SYS-02 | cb125d9 | 09:58 | Pass | Offline test; browser walk with the real bundle shows Generic, Reconnaissance and Exploits in the feed and "Attack types: Named for each Attack". Layout: see row 22 |
| 13 | TC3-13 Manual Prediction type and guide | C3-SYS-02 | cb125d9 | 09:47 | Pass | Offline tests: type, closest guesses, level 2 guide, no command for a manual entry. Guide wording: see DEF-35 |
| 14 | TC3-14 Alerts type, filter, guide | C3-SYS-02 | cb125d9 | 09:47 | Pass | Offline tests; the filter works against the local database too. Layout: see row 22 |
| 15 | TC3-15 Reports by type | C3-SYS-02 | cb125d9 | 09:58 | **Fail** | Counts and guides correct, but every level 1 and 2 guide says "with the command below" and a report never shows a command. **DEF-35** |
| 16 | TC3-16 Dashboard type | C3-SYS-02 | cb125d9 | 09:47 | Pass | Offline test |
| 17 | TC3-17 Model without types | C3-SYS-02 | cb125d9 | 09:47 | Pass | Live Monitor and Manual Prediction show "Attack types are not available with this model." |
| 18 | TC3-18 Never runs a command | C3-SEC-01 | cb125d9 | 10:05 | Pass | `services/response_guide.py` and the templates only build and show text; no process, shell or firewall call anywhere in the change |
| 19 | TC3-19 No command where it must not be | C3-SEC-01 | cb125d9 | 09:47 | Pass | Unit tests: private, documentation-range, manual, IPv6 and cloud addresses; level 3; unknown cloud addresses |
| 20 | TC3-20 Unclear never level 3 | C3-SEC-01 | cb125d9 | 09:47 | Pass | Unit tests, including Backdoor and Worms as guesses (they add "tell your administrator") |
| 21 | TC3-21 Type step time | C3-PRF-01 | cb125d9 | 09:41 | Pass | Median 5.2-6.0 ms, 95th percentile 6.2-8.5 ms for 1, 10 and 50 rows (`test-results/release_0_7/bundle_checks.json`) |
| 22 | TC3-22 Browser walk | C3-USE-01 | cb125d9 | 09:58 | **Fail** | Automated checks passed (65 pages, 0 problems, 0 overflow), but the screenshots at 1366 px show the Live Monitor feed and the Alerts table wider than their panels: the type is cut off and Actual/Saved and Status/Review need sideways scrolling; the Type filter reads "All typ". **DEF-34** |
| 23 | TC3-23 Identical scores | C3-REG-01 | cb125d9 | 09:41 | Pass | predict_proba identical on the hold-out (15,939 rows) and the three samples; bundle 31.9 MiB |
| 24 | TC3-24 0.6.1 loads the bundle | C3-REG-01 | 498d7f0 | 09:43 | Pass | `test-results/release_0_7/old_client_check.txt`: detector checks pass, workflow v4 accepted, verdicts given, type part ignored |
| 25 | TC3-26 Bundle tool refusals | C3-REG-01 | 863dce9 | 10:24 | Pass | Untested (SHA-256 differs), failed (ship false) and oversized bundles refused; nothing written or recorded (`tests/test_bundle_attack_types.py`) |
| 26 | DEF-34 re-test: TC3-22 browser walk | C3-USE-01 | d77f4d3 | 10:17 | Pass | The type sits under the attack score; the feed shows Actual again; the filter reads "All types". The Alerts table keeps its 0.6.1 width. A baseline walk on 0.6.1 (498d7f0) at 10:20 shows the same sideways scroll for Status, Review and Description with the walk's very long test computer names, so that part is not caused by 0.7 (`ui_walk_baseline_498d7f0.json`) |
| 27 | DEF-35 re-test: TC3-15 reports | C3-SYS-02 | 863dce9 | 10:43 | Pass | The report's guides say "Block the outside address on your router or firewall." with no command mentioned; the command line appears only with a command (`test_the_first_step_mentions_a_command_only_when_one_is_shown`) |
| 28 | TC3-03 to TC3-06 on the final commit | C3-UNT-01 | 863dce9 | 10:28 | Pass | Offline suite 846 passed; ruff clean; pyright 0 errors; node 11 pass |
| 29 | TC3-07 on the final commit | C3-INT-01 | 863dce9 | 10:32 | Pass | Integration lane 108 passed, 5 skipped (capture tests need an administrator terminal; walk and clean install run separately) |
| 30 | TC3-22 on the final commit | C3-USE-01 | 863dce9 | 10:35 | Pass | 65 pages, 0 problems, 0 overflow; screenshots checked (`ui_walk_863dce9.json`) |
| 31 | TC3-25 Clean install | C3-REG-01 | 863dce9 | 10:40 | Pass | Package 0.7.0+863dce9 (82 files, no maintainer tools); the 0.7 bundle (33,486,381 bytes) downloaded and verified; replay, recorded packets and live capture synced with 0 rejected; outage recovery, isolation and secrets checks passed (`clean_install_863dce9.json`) |
| 32 | TC3-27 Live browsing capture with 0.7 | - | - | - | Not executed | Deferred: needs Alec in an administrator terminal on PC A |
| 33 | TC3-28 Switch-on smoke on the hosted pilot | - | - | - | Not executed | Deferred until the last respondent has finished |
