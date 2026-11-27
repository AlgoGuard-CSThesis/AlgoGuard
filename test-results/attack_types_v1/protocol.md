# Attack-type model v1: protocol (written before the type model is trained)

Written 2026-11-27 and committed before `choose.py` runs. Design:
`docs/superpowers/specs/2026-11-27-attack-types-design.md` (sections 6.2 and 6.3). Evidence for the
choices: `test-results/attack_types_check_20261127/summary.md`. The rules are of the same kind as
run 13's (`../model_run13/protocol_run13.md`):
- every choice below is fixed now;
- the test is scored once;
- results that miss a target are reported as they are.

## Why

A DICT respondent asked AlgoGuard to say what kind of attack it found. The type model names the
UNSW-NB15 attack type of flows that run 13 calls Attack, or says "Type unclear". Run 13 itself is
not changed.

## Data roles

| Role | Data |
|---|---|
| Training and choices | The 79,616 attack rows of `research/dataset/processed/run13/training.csv` (SHA-256 in `../model_run13/run13_data_manifest.json`), with their types from `research/dataset/processed/run11/training_categories.csv` |
| One-time test | The 17,339 attack rows of `research/dataset/processed/run11/final_test.csv` (SHA-256 in `../model_run11/run11_data_manifest.json`). No type model has read it. Run 13 scored it once for the detector on 2026-11-18; its verdicts are recomputed here and must reproduce 14,211 / 1,060 / 1,245 / 16,094 (true normal / false alarms / missed / caught). |
| False alarms | Run 13's false alarms on the test file (1,060) and on PC A's two fresh browsing recordings (`research/dataset/processed/run13/fresh_generator.pcap` and `fresh_unseen.pcap`: 4.36% of 482 and 4.12% of 655 flows, as `../model_run13/fresh_run13.json` records). Reported, not gated. |

## Steps

1. **Choices** (`choose.py`). 5-fold StratifiedGroupKFold over the 79,616 rows: groups = the
   13-feature key, strata = attack type, seed 13. For each class weighting, balanced (run 13's
   member setting) and none:
   - each type's line is the lowest of 0.30, 0.31, ... 0.99 at which, out of fold, at least 30
     rows are named with that type and at least 85% of them are that type. With no such line, the
     type is never named;
   - the share of attacks named and how often a named type is right, out of fold.

   The weighting that names the larger share is chosen (balanced on a tie). If it names fewer than
   50% of the attacks, the protocol stops: no type model is trained and the test stays unread.
2. **Type model** (`train.py`). Run 13's Gradient Boosting member settings
   (`services/model_registry.py`) with the chosen weighting and the app's preprocessing, fitted once
   on all 79,616 rows and saved to `saved_models/attack_types_v1/type_model.joblib`, with its
   SHA-256 in `train.json`. One candidate: no tuning and no second try. If the process is
   interrupted, the same command is run again unchanged.
3. **Test, once** (`final_test.py`). It refuses to run twice, checks both files' SHA-256 and
   reproduces run 13's recorded verdicts first. Reported:
   - for the attacks run 13 catches and for all attacks: named right, named wrong and unclear for
     each type, the share named and how often a named type is right;
   - the types, with their response levels, given to run 13's false alarms on the test file and on
     the two fresh recordings.
4. **Ship rule.** On the attacks run 13 catches: a named type is right at least 80% of the time and
   at least 50% are named. If met, the app work of the design follows (release 0.7). If not,
   nothing ships, the results are recorded as they are, and attack types go to Chapter 5 with these
   figures.

## Expected (stated in advance)

From the check's out-of-fold rates and the test file's mix (its manifest), about 60% of the caught
attacks named and about 90% right when named. The mix differs from the training rows: Generic is
1.3% of the test's attacks (231 rows) against 24% in training, and Exploits (7,926), Fuzzers
(4,319) and DoS (2,129) dominate. DoS, Analysis and Backdoor are expected to be mostly unclear, and
Shellcode and Worms never named.

## Limits stated in advance

- **Same-file test.** The test rows come from the official training partition (file 2), and the
  type model trains on other rows of that file.
- **Twins.** 22% of the attack rows have an identical twin of another type; no model names those
  correctly.
- **The test file was used once before**, for run 13's detector. The type model has never read it.
- **Live traffic.** Types on real attacks in live traffic are untested; the only live evidence is
  benign browsing (the false alarms).
- **Lines.** They are chosen out of fold and applied to a model fitted on all rows, which can be a
  little more confident than the fold models.
