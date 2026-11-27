# Attack types and response guidance (release 0.7): design

Date: 2026-11-27 · Status: approved by Alec on 2026-11-27 · Build target: release 0.7.0, switched
on after the evaluation of 0.6.1

## 1. Intent

A DICT respondent's notes (2026-11-27) asked AlgoGuard to say what kind of attack it found, to
respond differently to different attacks ("different attacks = different isolations"), and to offer
some prevention "even for small common attacks". The notes also suggested a honeypot and a newer,
bigger dataset.

Release 0.7 answers the first three. A second model names the type of each Attack flow when it is
confident enough, and each alert gets a "What to do" guide for its response level. Run 13's
Normal/Attack detector is untouched. The honeypot, the dataset and automatic blocking become
Chapter 5 recommendations.

## 2. Goals, non-goals, anti-goals

Goals
- Attack flows show one of UNSW-NB15's nine attack types, or "Type unclear", with the two closest
  guesses.
- Alerts, Manual Prediction and reports show a response guide: block the address, block and check
  this PC, or isolate this PC.
- Run 13's verdicts and attack scores stay identical, so Chapter 4's run 13 figures stay true.
- Installations on 0.6.1 and 0.7, and a cloud with or without the new fields, all keep working.

Non-goals
- Automatic blocking, or a button that changes the firewall.
- A honeypot; a newer or bigger dataset; more UNSW-NB15 columns (section 4: about 1 point).
- Retraining the detector.
- Types in legacy local (SQLite) mode, or true types in the bundled replay samples.
- A notes box for what the analyst did: the alert statuses and logs already record it.

Anti-goals (failures even if everything else works)
- Any change to what the hosted pilot, PC A's AlgoGuard or PC B runs before the last respondent has
  finished.
- A type shown less reliably than the protocol states, or the one-time test used more than once.
- Advice to isolate a PC based on an unclear type.
- AlgoGuard running a network or firewall command itself.
- A 0.7 installation whose uploads an older cloud rejects, or a type problem that stops detection.
- A claim that types were tested on real attacks in live traffic.

## 3. Facts the design relies on (checked 2026-11-27)

- **Detector:** training run 13, the Stacking Ensemble on 16 flow features with decision line 0.30
  inside the model; local model 72 (run 13, `stacking-five-v4`); published to the hosted pilot as
  deployment #4 on 2026-11-19 (cycle 2 records; the pilot was not queried for this spec).
  `saved_models/run_13/stacking.joblib` is 31.5 MiB; the storage
  file limit is 50 MiB (`supabase/config.toml`).
- **Training data:** `research/dataset/processed/run13/training.csv`, 167,082 rows (SHA-256 in
  `test-results/model_run13/run13_data_manifest.json`), 79,616 of them attacks. Types per row:
  `research/dataset/processed/run11/training_categories.csv` (the PC A repeats at the end are
  normal). A readable copy with source, type and `train.py`'s 75/25 split is in
  `datasets/training_set/` (local only, ignored by git).
- **Final test:** `research/dataset/processed/run11/final_test.csv`, 32,610 rows, 17,339 attacks. No
  row matches a training row on the 13-feature key (checked when it was built). Run 13 scored it
  once. Per-row verdicts were not saved, only the confusion matrix: 14,211 true normal, 1,060 false
  alarms, 1,245 missed attacks, 16,094 caught attacks.
- **Model loading** (`model_delivery.ModelCache.load_active`) checks the manifest, the detector
  (`_validate_stacking_artifact`), the runtime lock and the 16 features (`verify_artifact_contract`),
  and that the artifact's workflow version matches the manifest. Other keys in the artifact are
  ignored. A 0.6.1 installation therefore loads a bundle with an extra part, as long as that part
  unpickles with the locked packages and the workflow version stays `stacking-five-v4`.
- **Scoring paths:** two. The monitors use `services/scoring_service.score_rows`, and live capture
  runs it in a child process (`services/inference_worker.py` sends it
  `(pipeline, feature_columns)` only). Manual Prediction calls the pipeline itself in
  `services/simulation_service.predict_with_artifact`.
- **Publishing:** `publish_model.py --model-id` reads the maintainer's local training store
  (`detection_model`: artifact path, workflow version, metrics for the quality gate). Each
  publication creates its own cloud training-run, model, deployment and manifest rows, so one local
  model can be published again under a new publication ID. One model is active at a time. The local
  store's model numbers keep growing (84 on 2026-11-27), because training demos add rows.
- **Cloud uploads:** `private.normalize_flow` refuses any prediction field it does not list. The
  attack-score migration (`supabase/migrations/20261025010000_attack_score_bands.sql`) is the
  pattern: nullable columns with a check, `normalize_flow` and `store_flow_batch` extended, the
  `alert_detail` view extended, and a client probe (`attack_scores_supported`, cached per cloud
  project), so a client never sends fields the cloud lacks.
- **Packaging:** the Live Monitor's samples are a fixed list. The analyst package takes every CSV
  under `datasets/` that git tracks or does not ignore (its `datasets/*.csv` pattern also matches
  subfolders), so `datasets/training_set/` must stay in `.gitignore`.

## 4. Evidence: feasibility checks (2026-11-27)

Training rows only, out of fold: 5-fold StratifiedGroupKFold, groups = run 13's 13-feature key,
seed 13. The final test was not read. Scripts and results: `test-results/attack_types_check_20261127/`.

- **Model:** run 13's Gradient Boosting member (histogram-based, balanced class weights). About
  1 MB compressed; about 6 ms per call for 1 to 100 rows. Balanced weighting named more attacks than
  no weighting (62.3% against 47.6% with one shared line).
- **A line per type** (a type is named only where it is right at least 85% of the time): 70.3% of
  attacks named, 93.0% right when named.

| Type | Attack rows | Named correctly | Rows with an identical twin of another type |
|---|---|---|---|
| Generic | 19,159 | 96.0% | 0.8% |
| Fuzzers | 14,620 | 85.8% | 10.5% |
| Reconnaissance | 7,153 | 71.5% | 13.5% |
| Exploits | 26,833 | 58.5% | 27.2% |
| Backdoor | 1,077 | 10.9% | 77.3% |
| Analysis | 1,341 | 7.3% | 67.8% |
| DoS | 8,406 | 1.6% | 69.0% |
| Shellcode | 910 | 0.0% | 1.1% (too few rows) |
| Worms | 117 | 0.0% | 8.6% (too few rows) |

- **Twins:** 22.0% of attack rows have an identical twin (the same 16 measurements) labelled with
  another type, so even a perfect model could name at most 87.7% correctly.
- **More columns:** all 42 UNSW-NB15 columns instead of the 16 (file 1 rows only): twins 19.5% either
  way, 78.3% named against 77.1%, and DoS, Backdoor and Worms still 0-2% named correctly. The twins
  are identical in every column.
- **Response levels:** naming the level instead of the type does not help; 70% of Backdoor and Worms
  rows look like level-1 flows.

## 5. Approaches considered

- **Where the type model lives.** (A) **In the model bundle, beside run 13's unchanged detector**
  (chosen): the existing publish, download and hash check carry it. (B) A separately published
  package: needs a second active-model mechanism in the cloud and on every PC. (C) Retrain the
  detector to output types: replaces run 13 and every Chapter 4 figure.
- **Which algorithm.** **Gradient Boosting** (chosen by Alec): one of the thesis's five algorithms,
  with the best accuracy and F1 of the five in run 13, small and fast. A second Stacking Ensemble
  would risk the 50 MiB limit (its KNN keeps every training row), add a whole ensemble's cost to
  every Attack flow, and need its own comparison.
- **Which measurements.** **The same 16** (chosen): computed live, no packet contents, lightweight.
  The full row adds about 1 point and needs packet contents, TTL, handshake timing and sequence
  numbers, which AlgoGuard cannot or must not use live.
- **Naming rule.** One shared line names only Generic, Fuzzers and Exploits. **A line per type**
  (chosen) adds Reconnaissance.
- **Response.** **Advice plus a copyable firewall command that the analyst runs** (chosen). A block
  button needs administrator rights and could block AlgoGuard's own cloud. Automatic blocking would
  cut off ordinary sites: run 13 flags 4.1-4.4% of normal browsing.

## 6. Design

### 6.1 Two stages

1. The detector scores every flow exactly as now.
2. For flows it calls Attack, the type model gives the nine types' probabilities. The flow is
   **named** with its most likely type if that probability reaches the type's own line; otherwise
   it is **"Type unclear"**. The two most likely types and their probabilities are kept either way.

The type step never changes or delays a verdict. If it fails, the flow keeps its verdict without a
type, and the failure is logged (once per monitoring session).

### 6.2 The type model

- **Data:** the 79,616 attack rows of run 13's training file, with their UNSW-NB15 types and all 16
  features.
- **Model:** `HistGradientBoostingClassifier` with run 13's member settings
  (`services/model_registry.py`), in a pipeline with the app's own preprocessing
  (`build_feature_preprocessor`).
- **Chosen on training data only, out of fold** (as in section 4):
  - class weighting, balanced or none: whichever names more attacks under the line rule (balanced,
    the member's own setting, on a tie);
  - each type's line: the lowest line from 0.30 to 0.99 (step 0.01) at which that type is right at
    least 85% of the time with at least 30 rows named. A type with no such line is never named.
- **Stop before the test** if, out of fold, fewer than half of the attacks are named.
- The final model is fitted once on all 79,616 rows and saved in `saved_models/attack_types_v1/`
  (ignored by git). Its SHA-256 is recorded with the evidence, and the bundle tool checks it.

### 6.3 Protocol and one-time test

- `test-results/attack_types_v1/protocol.md` holds every choice above. It is committed before the
  type model is trained.
- **Test rows:** the 17,339 attack rows of `final_test.csv`, which no model trained on. Run 13 used
  this file once for the detector; the type model has never seen it and uses it once.
- First, run 13's verdicts on the file are recomputed. They must reproduce the recorded confusion
  matrix exactly. No new detector figures are reported.
- **Reported:**
  - for each type: named right, named wrong and unclear;
  - for the attacks run 13 catches: the share named, and how often a named type is right;
  - the types given to run 13's 1,060 false alarms on this file, and to its false alarms on PC A's
    two fresh browsing recordings from run 13's step 4.
- **Ship rule:** on the attacks run 13 catches, a named type is right at least 80% of the time
  **and** at least half of them get a named type. Otherwise nothing from this design ships, the
  results are recorded as they are, and attack types go to Chapter 5 with the measured figures.

### 6.4 The bundle

- Run 13's artifact dictionary, unchanged, plus one key `attack_types` holding:
  - `version`: `attack-types-v1`;
  - `pipeline`: the fitted scikit-learn pipeline;
  - `classes`: the nine type names, in the pipeline's order;
  - `lines`: each nameable type's line;
  - the protocol's out-of-fold and test figures.
- Only scikit-learn objects and plain Python values, so 0.6.1 can load the bundle and ignore the
  part. `workflow_version` stays `stacking-five-v4`, and `requirements-model.lock` does not change.
- A 0.7 installation checks the part when it loads the model: a known version, the nine names, and
  lines between 0 and 1. If the part is missing or invalid, the detector runs without types, and
  the Live Monitor and Manual Prediction (which load the model) say that attack types are not
  available with this model.
- A maintainer tool builds the bundle from run 13's file and the type model, refuses a bundle over
  50 MiB, and adds a `detection_model` row for it to the local training store: run 13's run ID,
  workflow version and metrics (the detector is identical), and the new file's path.
  `publish_model.py` then publishes it unchanged.

### 6.5 Scoring in the app

- One function names the types of a batch of Attack rows. Both scoring paths call it:
  `scoring_service.score_rows` (sample replay, PCAP replay and live capture) and
  `simulation_service.predict_with_artifact` (Manual Prediction).
- The inference worker receives the type part along with the pipeline.

### 6.6 What analysts see

| Page | Addition |
|---|---|
| Live Monitor feed | A Type column after the attack score: "Reconnaissance · 88%" or "Type unclear" |
| Manual Prediction | A Type line under the attack score, and the response guide |
| Alerts | A Type column, a Type filter, and a "What to do" button that opens the guide |
| Dashboard | The type in recent alerts |
| Reports | The type on each alert, a count by type, and a guide section for each type in the report |
| JSON API, Export pending records | The type fields |

Normal flows show no type. Records stored before 0.7 show "—".

### 6.7 Cloud storage

One migration adds six nullable columns to `prediction`:

| Column | Content |
|---|---|
| `attack_type` | The type shown: one of the nine names, or `Unclear` |
| `attack_type_guess_1`, `attack_type_p1` | The most likely type and its probability |
| `attack_type_guess_2`, `attack_type_p2` | The second most likely type and its probability |
| `attack_type_policy` | `attack-types-v1` |

- A check allows the six columns either all empty or all set. When set: only on Attack predictions;
  names from the nine; two different guesses; 0 ≤ p2 ≤ p1 ≤ 1; `attack_type` equal to guess 1 or
  `Unclear`; policy `attack-types-v1`.
- `private.normalize_flow` accepts the six keys, `store_flow_batch` stores them, and the
  `alert_detail` view adds them at the end.
- The client probes for `attack_type` before sending the fields, cached per cloud project like the
  score probe. Without the columns, uploads leave the fields out.

### 6.8 Response guide

- One module, `services/response_guide.py`, versioned `response-guide-v1`. Nothing about the guide
  is stored in the cloud; it is worked out from the type when shown.
- **Levels:**

| Level | Types | Steps |
|---|---|---|
| 1. Block the address | Reconnaissance, Analysis, Fuzzers, DoS, Generic | Block the outside address. Fuzzers and Generic: check that the targeted program is updated and running. DoS from many addresses: tell the network administrator. |
| 2. Block, then check this PC | Exploits, Shellcode | Block the address, install updates, run a full antivirus scan, look for unknown programs or accounts. |
| 3. Isolate this PC | Backdoor, Worms | Disconnect the PC from the network, tell the administrator, scan it, change passwords from another device, check the other PCs on the network. |

- **Type unclear:** the level 2 steps, saying plainly that AlgoGuard cannot tell floods, scans and
  hidden break-ins apart here. If either guess is Backdoor or Worms, the guide adds "tell your
  administrator". It never gives level 3.
- **First line of every guide:** AlgoGuard can be wrong; about 4 in 100 normal browsing flows are
  flagged. If the address is a site you were using, mark the alert Resolved instead of blocking.
- **The outside address** is the flow's only public (global) IPv4 endpoint: behind a router this
  PC's own address is private, so the other one is outside. If neither or both endpoints are
  public, the guide shows both and offers no command.
- **Firewall command:** for levels 1 and 2, a copyable PowerShell command that adds an inbound and an
  outbound Windows Firewall rule named "AlgoGuard block <address>", and the command that removes
  them. The analyst runs it in PowerShell as administrator. It is offered only for an IPv4 address
  that Python's `ipaddress` parses and calls global (`is_global`), so never for private, loopback,
  link-local, multicast or broadcast addresses. It is also never offered for sample replay rows or
  an address that the cloud project's host name resolves to.
- **After acting:** Acknowledged while working on it, Resolved when done (existing statuses, already
  logged).
- **Sources for the paper:** the UNSW-NB15 authors' descriptions of the types (Moustafa & Slay, 2015)
  and the containment, eradication and recovery order of NIST SP 800-61.

### 6.9 Docs and version

- `app_version` 0.7.0.
- README and `docs/ANALYST_GUIDE.md`: types and the response guide. The guide's section 7 still
  quotes model 60's figures and gets run 13's.
- `docs/MAINTAINER_GUIDE.md`: building, recording and publishing the bundle; the rollback.
- `docs/MODEL_TRAINING.md`: a section on the type model, its protocol and results.
- `ALGOGUARD_USER_MANUAL.txt`: the Type column and the guide.

### 6.10 Unchanged

Legacy local mode, the bundled samples, the questionnaire, the detector, the quality gate and the
decision line.

## 7. Compatibility

| Situation | Result |
|---|---|
| 0.6.1 installation, new bundle | Loads it, ignores the type part, detects as now |
| 0.7 installation, run 13 alone | No types; pages show "—" |
| 0.7 installation, cloud without the migration | Types shown locally, left out of uploads |
| 0.7 installation, invalid type part | Detects without types; the Live Monitor and Manual Prediction say types are unavailable |
| Rollback | `publish_model.py --model-id 72` with a new publication ID; the new columns stay, unused |

## 8. Testing

- Tests first for each unit: the type part (load, check, score), the scoring path and worker, the
  upload fields and probe, the guide (levels, unclear rule, address rules, command text), and the
  pages and reports.
- The usual checks: offline suite, ruff, `npm run typecheck`, node tests, the integration lane on
  the local Supabase stack (the migration, uploads with and without types, an old payload after the
  migration), clean install, browser walk.
- **Release checks:**
  - run 13 alone and the bundle give identical verdicts and scores on the hold-out and the bundled
    samples;
  - the 0.6.1 application code on main (498d7f0) loads the bundle and detects;
  - a 0.7 client uploads without types to a local stack that lacks the migration;
  - the type step stays within the 500 ms detection budget;
  - the bundle is at most 50 MiB.
- Records: a short test cycle 3 (test log and Testing Kanban cards), as in cycles 1 and 2.

## 9. Order and where it is built

1. **Model work first, on main in the repository folder:** the protocol, the type model's training
   and the one-time test, as evidence in `test-results/attack_types_v1/`. These files do not change
   the app, so PC A's AlgoGuard stays on 0.6.1. The data they read (`research/dataset/processed/`)
   and run 13's files exist only in this folder.
2. **If the ship rule fails,** the work stops here: the results are recorded and attack types go to
   Chapter 5. No app code is written.
3. **If it passes, the app work** happens in a git worktree on branch `feature/attack-types`, in a
   folder outside the repository, so PC A's AlgoGuard (run from the repository folder) stays on
   0.6.1.
   - The worktree's settings point only at the local Supabase stack, with its own state folder;
     nothing in it can reach the hosted pilot or use PC A's node identity.
   - Commits go on the branch, each batch shown to Alec first. A draft pull request would let
     GitHub's checks run on the branch, if Alec agrees to push it.

No training, full test runs or integration lane while an evaluation session is running on PC A.
The real bundle record is made at switch-on from the repository folder, since run 13's record and
file are there and the sessions' live training demos add model numbers.

## 10. Switch-on (after the last respondent)

1. Merge the branch into main.
2. Apply the migration to the hosted pilot.
3. Build and record the bundle, then publish it.
4. Restart PC A from the repository folder; copy the 0.7 analyst package over PC B's installation.
5. Quick check: a replay with "Save every flow" shows types in the feed, on Alerts and in the cloud;
   a short browsing capture shows the types that false alarms get.
6. Tag the release and update the board.

If anything goes wrong, publish model 72 again (section 7).

## 11. Paper

Respondents rated 0.6.1, so 0.7 is reported as work done after the evaluation in response to the
DICT feedback. Run 13's Chapter 4 figures do not change. The type results and the twin limit go to
Chapter 4 or 5; the honeypot, the dataset and automatic blocking go to Chapter 5 as recommendations.

## 12. Open items for the team

- Alec: push the branch for a draft pull request, or keep the checks local until the merge.
- Whether the adviser hears about 0.7 before the evaluation ends.
