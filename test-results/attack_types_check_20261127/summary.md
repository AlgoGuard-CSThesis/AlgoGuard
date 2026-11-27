# Attack-type check, 2026-11-27 (throwaway scripts kept as evidence)

Question (DICT feedback): can the 16 flow features tell UNSW-NB15's nine attack types apart well
enough for AlgoGuard to name them? Design: `docs/superpowers/specs/2026-11-27-attack-types-design.md`.
No script reads `research/dataset/processed/run11/final_test.csv` or the hold-out.

Method: attack rows only, out of fold (5-fold StratifiedGroupKFold, groups = run 13's 13-feature
key, seed 13), with run 13's Gradient Boosting member (`services/model_registry.py`) and the app's
preprocessing. "Named" = the most likely type is shown; otherwise "Type unclear".

## 1. One shared line (`check_types.py`, `results.json`, `check_types.log`)

Run 13's 79,616 attack rows. Rule: lowest line at which named types are right at least 85% of the
time, after dropping any type that is right less than 80% of the time when named.

| Weighting | Accuracy (most likely type) | Macro F1 | Line | Named | Right when named | Types named |
|---|---|---|---|---|---|---|
| balanced | 74.3% | 0.593 | 0.30 | 62.3% | 94.0% | Exploits, Fuzzers, Generic |
| none | 79.0% | 0.535 | 0.30 | 47.6% | 95.6% | Fuzzers, Generic, Reconnaissance |

Full fit (balanced) on all rows: 9.5 s, 37 iterations, 1.05 MiB with joblib compress 3, median
6.1-6.9 ms per call for 1 to 100 rows.

## 2. Twins, a line per type, response levels (`follow_up.py`, `follow_up.json`, `follow_up.log`)

- **Twins:** 22.0% of attack rows have an identical twin (the same 16 measurements) labelled with
  another type. A perfect model could name at most 87.7% correctly. Share of each type's rows with
  such a twin: Backdoor 77.3%, DoS 69.0%, Analysis 67.8%, Exploits 27.2%, Reconnaissance 13.5%,
  Fuzzers 10.5%, Worms 8.6%, Shellcode 1.1%, Generic 0.8%.
- **A line per type** (each type's lowest line, 0.30 to 0.99, at which it is right at the target
  with at least 30 rows named; balanced weighting):

| Target per type | Named | Right when named | Never named |
|---|---|---|---|
| 80% | 72.2% | 92.1% | Worms |
| 85% | 70.3% | 93.0% | Shellcode, Worms |

  At 85%, named correctly: Generic 96.0%, Fuzzers 85.8%, Reconnaissance 71.5%, Exploits 58.5%,
  Backdoor 10.9%, Analysis 7.3%, DoS 1.6%, Shellcode 0%, Worms 0%.
- **Response levels** (1 block: Reconnaissance, Analysis, Fuzzers, DoS, Generic; 2 block and check:
  Exploits, Shellcode; 3 isolate: Backdoor, Worms), from summed type probabilities: 81.3% right.
  Of 1,194 level-3 rows, 839 (70%) look like level 1. At an 85% line, level 3 is never named.

## 3. More columns (`full_row.py`, `full_row.json`, `full_row.log`)

The 39,158 attack rows of `research/dataset/raw/UNSW_NB15_training-set.csv` outside the hold-out
(file 2 is not read, so the final test stays untouched). A line per type at 85%.

| Columns | Twins | Best possible | Accuracy | Named | Right when named |
|---|---|---|---|---|---|
| our 16 | 19.5% | 88.4% | 80.5% | 77.1% | 94.6% |
| + 9 header extras (25) | 19.5% | 88.4% | 80.7% | 77.3% | 94.7% |
| + 4 source counts (29) | 19.5% | 88.5% | 81.0% | 77.8% | 94.7% |
| + 5 packet-content fields (34) | 19.5% | 88.5% | 81.1% | 77.9% | 94.8% |
| + handshake timing, sequence numbers (39) | 19.5% | 88.5% | 81.1% | 77.2% | 95.0% |
| + TTL = the full row (42) | 19.5% | 88.5% | 81.3% | 78.3% | 94.8% |

The twins are identical in every column. DoS, Backdoor and Worms stay at 0-2% named correctly.

## 4. Readable training set (`make_training_set_view.py`, `make_training_set_view.log`)

Writes `datasets/training_set/run13_training_set.csv` and its README (local only, ignored by git):
every row of run 13's training file with `row`, `source`, `attack_cat` and `used_for` added. The
`used_for` split is `train.py`'s own (25% kept back, seed 42). Reproducing it gives the Stacking
Ensemble's recorded accuracy on the 41,771 check rows exactly (94.795432%).

Note: PC A's 2,460 flows appear 10 times, and the split does not keep copies together, so most PC A
check rows have a copy among the training rows. The comparison table is a same-file check; run 13's
unseen figures come from its one-time final test.

## Conclusion

- Naming types works for the common attacks: Generic, Fuzzers, Reconnaissance and Exploits, which
  make up 85% of attack rows. About 70% of attacks get a type, right about 93% of the time.
- DoS, Analysis and Backdoor cannot be told apart from flow measurements: most of their rows have
  identical twins of another type. Shellcode and Worms have too few rows.
- More columns do not help, so the design keeps the 16 measurements.
- These are out-of-fold figures on training rows; the type model's one-time test decides.

Re-run from the repository root, for example
`venv\Scripts\python.exe test-results\attack_types_check_20261127\follow_up.py`. Each script
writes its results next to itself; `follow_up.py` also saves its probabilities to
`oof_balanced.npy` (5.7 MB, not kept).
