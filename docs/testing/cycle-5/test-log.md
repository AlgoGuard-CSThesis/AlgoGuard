# AlgoGuard test cycle 5: Test Log (live deployment evaluation)

Version 1.0, in progress · Plan: `test-plan.md`

Times are Asia/Manila. "Build" is PC A's own installation, the repository folder at the commit
it reports to the hosted pilot. TC5-01 was run on 2026-12-03 as agreed with the Lead Architect
that day; this Test Log and the plan were written on 2026-12-05 from its evidence in
`test-results/live_deployment_20261203/`.

## Revision history

| Version | Date | Rows | Change |
|---|---|---|---|
| 1.0 (in progress) | 2026-12-03 to | 1- | The idle session (TC5-01) and its laptop cost (TC5-05) |

## Rows

| Row | Test case | Card | Build | Time | Result | Evidence and notes |
|---|---|---|---|---|---|---|
| 1 | TC5-01 Idle PC A | C5-SYS-01 | 2fd4102 (main; 0.8.4's code, 1797e70) | 3 Dec 14:26 to 16:15 | Pass | Live capture session 98 on Wi-Fi, "Save every flow", deployment 5; every app closed but VS Code, nobody used the PC for the whole 1 h 49 min (the Lead Architect pressed Stop late, so the session ran past the planned hour). 41,904 packets, none dropped; AlgoGuard's own 14,425 cloud packets ignored. The Live Monitor's stop message: 4,827 flows analysed, **99 attacks detected: a false-alarm rate of 2.05%** (lab 2.7%), about 54 an hour, about one a minute. 300 flows stored (the first 5 min 20 s, the pilot's limit per session) and 4,527 not stored, as the pilot's health report also says. In the 300: 5 false alarms (1.67%), 4 in the Very high band, so a higher threshold alone would not remove most of them; two were mDNS from another device on the Wi-Fi (224.0.0.251:5353), three were this PC's HTTPS or cloud connections (a Google address, a web service, an Amazon-range address on port 61833); typed Exploits (2), Generic, Fuzzers and Unclear (DoS 24% or Fuzzers 23%). `step1_idle_results.md` |
| 2 | TC5-05 Laptop cost, idle session | C5-PRF-01 | 2fd4102 (main) | 3 Dec 14:26 to 15:31 | Pass | `idle_resources_capture.csv`, 130 readings every 30 s: AlgoGuard's CPU 6.5% of the machine on average, peak 7.6% (limit 50%); memory 1.17 GB on average for every AlgoGuard Python process, about 1.14 GB without VS Code's code formatter (it runs on AlgoGuard's venv and was the sampler's only match before Start, 33 MB; `idle_resources.csv`), the halves 1,166 and 1,180 MB (1.2%, no steady growth); the model's step per flow, from the 300 stored flows, median 129 ms, 95th percentile 200 ms (limit: median under 500 ms). The whole PC: CPU 24%, memory in use 84% on average. The sampler now leaves out VS Code's helpers and writes each process on its own line, for the next sessions |
