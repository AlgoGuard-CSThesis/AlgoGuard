# Attack-type model: the one-time test

Protocol: `protocol.md`.

Run 13 reproduced its recorded test: True ({'true_normal': 14211, 'false_alarms': 1060, 'missed': 1245, 'caught': 16094}).

## Attacks run 13 catches

16,094 rows: 67.7% named, 87.7% right when named.

| Type | Rows | Named right | Named wrong | Unclear |
|---|---|---|---|---|
| Analysis | 219 | 4.1% | 10.5% | 85.4% |
| Backdoor | 268 | 0.0% | 7.5% | 92.5% |
| DoS | 2,119 | 1.9% | 26.1% | 72.0% |
| Exploits | 7,859 | 67.3% | 3.9% | 28.8% |
| Fuzzers | 3,287 | 88.0% | 2.8% | 9.1% |
| Generic | 228 | 20.6% | 44.3% | 35.1% |
| Reconnaissance | 1,807 | 70.8% | 8.4% | 20.8% |
| Shellcode | 271 | 0.0% | 26.2% | 73.8% |
| Worms | 36 | 0.0% | 58.3% | 41.7% |

All 17,339 attack rows: 69.4% named, 88.4% right when named.

## Types given to run 13's false alarms

- Test file (1,060 normal rows flagged): Fuzzers 826, Exploits 155, Unclear 61, Reconnaissance 16, Generic 1, Analysis 1
- fresh_generator.pcap (21 of 482 flows flagged): Exploits 15, Fuzzers 3, Unclear 3
- fresh_unseen.pcap (27 of 655 flows flagged): Exploits 26, Unclear 1

## Ship rule

On the attacks run 13 catches: right when named at least 80% and at least 50% named. **met: the app work follows**.
