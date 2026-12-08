# AlgoGuard

---
Kanban Board
https://github.com/users/pqauoz/projects/5/views/1
---
Testing Kanban Board
https://github.com/users/bry22191919-hash/projects/4/views/2

AlgoGuard detects anomalies in network traffic: flows that look like the attacks in the labelled UNSW-NB15 data it was trained on, reported as Normal or Attack verdicts with an attack score ([docs/MODEL_TRAINING.md](docs/MODEL_TRAINING.md) explains what that does and does not cover). Analysts run it on their own Windows computers: it classifies each network flow as Normal or Attack with a deployed Stacking Ensemble, and stores detections in a shared cloud project (Supabase) where administrators manage accounts, approve computers and review every installation's records. Models are trained and published by a maintainer; analyst installations only download and verify them.

From release 0.7 a second model names the **attack type** of each flow called Attack (one of UNSW-NB15's nine types, or "Type unclear"), and every alert has a **What to do** guide in three levels: block the address, block it and check this PC, or isolate this PC; see [Attack Types and What to Do](#attack-types-and-what-to-do).

From release 0.8 AlgoGuard says **who is connecting**: every flow is Incoming, Outgoing or between other devices, seen from this computer, and its other side is on your network or the internet. Alerts open on Incoming, grouped by address; an **Addresses** page shows what each address did, lets you name it and mark it trusted; and a **Block** button adds a Windows Firewall rule when a person presses it (Windows asks for administrator permission unless AlgoGuard already runs as administrator, and this PC, the router, DNS servers and the cloud are refused). The menu moved to the left, grouped by task. See [Directions, Addresses and Block](#directions-addresses-and-block). Release 0.8.1 reads every flow from the side that started its connection, so this PC's own connections no longer count as incoming after a quiet spell (DEF-41). Release 0.8.2 fades a message that something worked after eight seconds (it stays while pointed at; warnings and errors stay until closed), and the question before a Block or Unblock mentions Windows' permission only when Windows will ask (DEF-44). Release 0.8.3 lines the grouped Alerts view's buttons up with their row and fits the Live Monitor's feed, with all its columns, on a 1366 px screen (DEF-47, DEF-48). Release 0.8.4 shows the attack-type model's estimate for all nine types: under **All 9 types** on the Live Monitor's feed and as **Type estimates** on Manual Prediction, and "Type unclear" now names its two closest types with their estimates (for example "DoS 41% or Exploits 38%"). The nine estimates stay on this computer; only the two closest are uploaded, as before. From 0.8.4 analysts download AlgoGuard from this GitHub page (**Code → Download ZIP**).

From release 0.9 AlgoGuard runs a **port-scan check** beside the model: one device trying 20 or more ports of another within 60 seconds is an Attack of type **Reconnaissance (port scan)**, with a Medium alert that says how many ports it tried. The model judges one flow at a time, so in test cycle 5 a phone's port scan of this PC passed it (DEF-52); the check looks across flows. See [Port-Scan Check](#port-scan-check).

The Live Monitor accepts three traffic sources through one pipeline: **live packet capture** from a network interface (packets are grouped into flows in real time and each flow is classified when it ends), **recorded packet captures** (`.pcap` files replayed through the same flow tracker), and **labelled CSV replay** of bundled UNSW-NB15 samples, which keeps ground-truth labels visible for demonstrations. Live capture needs the Npcap driver and administrator rights on Windows; without them both replay sources keep working. AlgoGuard observes and classifies traffic; it never blocks it, and it stores flow metadata only, never packet payloads. Capture live traffic only on networks you are authorized to monitor. (From 0.8 it blocks an address only when a person presses Block.)

## Which guide to read

| You are | Read |
|---|---|
| An analyst installing or using AlgoGuard, or an administrator managing accounts and computers | [docs/ANALYST_GUIDE.md](docs/ANALYST_GUIDE.md) |
| The maintainer: cloud project, migrations, first administrator, training and publishing models, analyst packages, backups, cutover, recovery, tests | [docs/MAINTAINER_GUIDE.md](docs/MAINTAINER_GUIDE.md) |
| Reading how the models are trained, evaluated and chosen, and what the measured results mean | [docs/MODEL_TRAINING.md](docs/MODEL_TRAINING.md); the test plans, logs and completion reports are in [docs/testing/](docs/testing/) |
| Reviewing how and why it was built | [AlgoGuard Iterations (plan).md](<AlgoGuard Iterations (plan).md>), [the backlog](<AlgoGuard Migration (backlog).md>) and the stage records in [docs/migration/](docs/migration/) |

**Analyst quick start.** On this GitHub page press **Code → Download ZIP**, extract it (the folder is `AlgoGuard-main`; cloning the repository works too) and double-click `ALGOGUARD.cmd` in the extracted folder (opened inside the zip, it only says to extract it first). AlgoGuard runs on Python 3.14.6 or a later 3.14 release; if there is none, it offers to install Python 3.14.10 (the official python.org installer, checked against its published SHA-256, for the current Windows account only). The window then sets AlgoGuard up, asks for the project URL and publishable key from your administrator, starts AlgoGuard and opens the browser to sign in. Later: double-click and press **Start**. For live capture, **Install Npcap** opens Npcap's own installer, and live capture may need **Restart as administrator** (`SETUP_ALGOGUARD.cmd` and `START_ALGOGUARD.cmd` do the setting up and starting by hand). An administrator approves the computer once on the Nodes page.

## Runtime Architecture

| Part | Where it runs | Purpose |
|---|---|---|
| Web console (`app.py` → `cloud_app.py`) | Each analyst computer, on `127.0.0.1` only | Sign-in, Dashboard, Live Monitor, Manual Prediction, Alerts, Reports, Logs, Nodes; for administrators also Accounts, Computers and Retention. |
| Capture and scoring processes (`services/capture_worker.py`, `services/inference_worker.py`) | Each analyst computer | Packet capture and model scoring in separate processes, so neither waits behind the other or the web pages. |
| Local queue (`cloud_outbox.py`, `cloud_sync.py`) | Each analyst computer, in `.algoguard/` | Saves each stored detection on disk first, then uploads it in the background; records survive restarts and outages. |
| Model delivery (`model_delivery.py`, `model_runtime.py`) | Each analyst computer | Downloads the active published model, checks its hash and runtime, and pins it for each capture. |
| Cloud project (`supabase/`) | Supabase | Auth (online e-mail/password sign-in), the database with row-level security per user and installation, the private model store and the account-administration function. |
| Maintainer tools (`train.py`, `publish_model.py`, `cloud_migrate.py`, `bootstrap_admin.py`, `cloud_recovery.py`, `legacy_*.py`, `scripts/`) | The maintainer's computer only | Training, publishing, schema changes, the first administrator, backups, cutover and analyst packages. Analysts never need them; they are left out of the optional slim analyst package. |

`train.py` trains these exact candidates:

1. Random Forest
2. Gradient Boosting (histogram-based from training run 13, workflow v4)
3. AdaBoost
4. K-Nearest Neighbors
5. Naive Bayes
6. Stacking Ensemble using all five base estimators and Logistic Regression as the final estimator

Each individual model and the Stacking Ensemble receive fresh, unfitted estimator instances. Stacking uses all five model families as base learners and Logistic Regression as its final estimator. All evaluations use the same stratified train/test split. A Scikit-learn pipeline fits missing-value handling, scaling, and categorical encoding only on training data, then saves preprocessing and classification together in the Joblib artifact.

## Ranking

Higher is better for Accuracy, Precision, Recall, F1-score, and ROC-AUC. Lower is better for False Positive Rate, process CPU time, peak process RAM increase, and complete artifact size.

AlgoGuard min-max normalizes all nine metrics across the five valid individual models. The overall score is their equal arithmetic average. Invalid or incomplete individual results are excluded. Ties are resolved by F1, Recall, ROC-AUC, FPR, RAM, model size, then model name.

This ranking is for research comparison only and never chooses the deployed model. Stacking is evaluated separately on raw classification metrics and must pass the deployment quality gate.

## Main Workflow

On the maintainer's computer, when the model needs to be rebuilt:

```text
python train.py <csv> --deploy
  -> validation and independent training-run record (local SQLite training store)
  -> stratified split, five leakage-safe individual pipelines, comparison ranking
  -> Stacking training, evaluation and quality gate
  -> Stacking becomes the maintainer's local active model
python publish_model.py --model-id <id> --publication-id <uuid> --yes
  -> runtime and feature checks, immutable upload, hash verification
  -> the single active model of the cloud project
```

On each analyst computer, every day:

```text
START_ALGOGUARD.cmd  (python app.py)
  -> online sign-in; this installation approved by an administrator
  -> the active model is downloaded once, verified and cached
  -> Live Monitor or Manual Prediction classifies flows: Normal / Attack,
     confidence, attack score and latency
  -> stored detections are saved on this computer, then uploaded;
     an Attack becomes an alert in the cloud
```

## Project Structure

```text
AlgoGuard/
|-- app.py                     web console entry point (cloud mode by default)
|-- cloud_*.py                 cloud application, sign-in, local queue, uploads, recovery
|-- model_delivery.py          verified model download and cache
|-- config.py                  settings (.env), checked with `python config.py`
|-- ALGOGUARD.cmd              analyst entry: installs Python when missing, opens the window
|-- algoguard_launcher.pyw, launcher_core.py   the AlgoGuard window (standard library only)
|-- find_python.cmd            finds Python 3.14 (3.14.6 or later) for the .cmd files
|-- SETUP_ALGOGUARD.cmd        analyst setup by hand: packages and .env
|-- START_ALGOGUARD.cmd        analyst start by hand
|-- train.py, publish_model.py, cloud_migrate.py, bootstrap_admin.py, reset_password.py,
|   cleanup_model_objects.py, legacy_backup.py, legacy_import.py   maintainer tools
|-- services/                  flow tracking, capture, scoring, legacy local services
|-- templates/, static/        pages and styles (Bootstrap vendored; works offline)
|-- datasets/                  bundled UNSW-NB15 replay samples
|-- captures/                  your .pcap files for replay (not in git)
|-- supabase/                  migrations, account function, local stack config
|-- scripts/                   dataset building, evaluation, capture checks, packaging
|-- docs/                      guides, stage records (migration/), test cycles (testing/)
|-- tests/                     offline suite; tests/integration/ needs the local stack
|-- research/                  archived notebook workspace (not used by the app)
`-- database/, saved_models/, reports/   maintainer training records (not in git)
```

`research/` is an archived notebook workspace and is not imported by the application. `ALGOGUARD_USER_MANUAL.txt` is the older end-user and demonstration guide: its explanations of pages, flow fields and test values still apply, while installation and sign-in now follow the analyst guide. `uploads/` is kept for historical runtime files and is no longer written to.

## Installation

Analysts follow [the analyst guide](docs/ANALYST_GUIDE.md): `ALGOGUARD.cmd` (it installs Python 3.14.10 when no usable Python 3.14 is found), the two cloud settings, then **Start** (or by hand: `SETUP_ALGOGUARD.cmd`, the settings, `START_ALGOGUARD.cmd`). From release 0.11.2 the window also puts an **AlgoGuard** shortcut with the logo on the Desktop and in the folder, the first time it opens (Windows cannot show a logo on a `.cmd` file itself). Maintainers clone the repository and install the development and maintainer requirements as in [the maintainer guide](docs/MAINTAINER_GUIDE.md):

```bat
git clone https://github.com/AlgoGuard-CSThesis/AlgoGuard.git
cd AlgoGuard
py -3.14 -m venv venv
venv\Scripts\python.exe -m pip install -r requirements-dev.txt -r requirements-maintainer.txt
```

Use Python 3.14.6, the version recorded in `requirements-model.lock`, or a later 3.14 release: published models record the release they were made with, and loading refuses any Python outside that release's series or older than it. The web interface is self-contained (Bootstrap and its icons are vendored under `static/vendor/`).

`python config.py` checks the settings without starting anything. `python app.py` serves the cloud application when `.env` holds `NEXT_PUBLIC_SUPABASE_URL` and `NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY`; without them it refuses to start and says how to set it up. AlgoGuard listens on `127.0.0.1` with the debugger off; cloud mode refuses any other host.

## Updating AlgoGuard

From release 0.11 the AlgoGuard window checks GitHub each time it opens and shows the answer on its **Updates** line. When `main` holds a higher release number (`RELEASE` in `app_version.py`), **Update** asks once, then:

- stops AlgoGuard if the window started it, and downloads only the program files that differ, each checked against GitHub's own fingerprint of that file (git's SHA-1) before anything is replaced;
- keeps a copy of every file it replaces or removes in `backups/update-<release>/old`, moves the new files in, and reinstalls the Python packages only when a `requirements` file changed;
- never writes to the settings (`.env`), `.algoguard/`, `venv/`, `database/`, `captures/`, `uploads/`, `saved_models/` or `reports/`, and leaves `test-results/` and `research/` as they were downloaded;
- reopens the window on the new files, and starts AlgoGuard again if it was running.

If the computer stops in the middle of an update, the next window puts the previous files back and says so. Commits that keep the release number (test records, for example) are not offered. A git clone is updated with `git pull`, not by the window, and a packaged zip (one with a `BUILD` file) is replaced by downloading AlgoGuard from GitHub once. Installations of 0.10 or older have no Update button: download AlgoGuard from GitHub once more ([analyst guide](docs/ANALYST_GUIDE.md), section 11) and later releases come through the window.

## Cloud Mode

Only the project URL and publishable key belong in an analyst `.env`; a secret or service key, a non-HTTPS remote URL, or a non-loopback `ALGOGUARD_HOST` is refused at startup. Maintainer credentials live in `.env.maintainer` and are read only by maintainer tools.

- **Sign-in is online, every start.** Log in with the e-mail and password an Administrator created. Tokens live in process memory and are renewed in the background; the browser cookie is a random session ID. A cached model never permits offline sign-in. The app has no page for changing a password; the maintainer replaces a forgotten one with `reset_password.py`.
- **Installation approval.** The first sign-in enrolls this installation (node). An Administrator approves it on the Nodes page; until then monitoring and uploads are refused with an explanation.
- **Models come from the maintainer.** The verified active model is downloaded into the local cache and pinned for each capture. Analysts never train.
- **Local state** lives in `.algoguard/` (`ALGOGUARD_STATE_DIR`): the installation ID (`node-id`), the owner-restricted upload queue, and the model cache.

Stored detections are queued locally and uploaded in the background, up to four batches at a time, so a slow or lost connection never stalls classification. Each record reports one of `in_memory` (not yet saved), `durable_pending` (saved on this computer), `synced` (committed in the cloud), `dropped` (not stored: session cap, full queue, or local capacity), or `rejected` (refused by the cloud; kept for export). Only `synced` means the cloud has the record. Pending records survive restart, upload only under the account that produced them, expire after seven days, and can be downloaded from the dashboard's **Export pending records**. The analyst guide explains these states and their limits in plain terms.

**API in cloud mode.** `POST /predict` returns `event_uuid` and `persistence`; `prediction_id` and `alert_id` are `null` until the upload is acknowledged. Poll `GET /api/events/<event_uuid>` for `synced: true` and the database IDs. JSON endpoints (`/predict`, `/api/events/...`, `/monitor/...`, `/outbox/export`, `/api/reports/...`) also accept `Authorization: Bearer <access token>` without a cookie or CSRF token; HTML pages accept only the browser session. See `docs/migration/05d-integration.md`.

## Legacy Local Mode

Before the cloud migration AlgoGuard kept everything in a local SQLite database. That mode remains for installations that have not been moved to the cloud yet, for the maintainer's training records, and for the test suite, but it is no longer what `app.py` starts by default. It runs only with `ALGOGUARD_DB_MODE=sqlite` set in `.env` or the environment, and prints a notice at startup. In this mode:

- `python train.py datasets\algoguard_big.csv --deploy` must run once on a new database, since a fresh clone has no model; it creates `database/algoguard.sqlite3` and prints a one-time random password for the `admin` account (set `ALGOGUARD_ADMIN_USERNAME` and `ALGOGUARD_ADMIN_PASSWORD` before the first command to choose them).
- `python migrate.py` applies the additive SQLite migrations; `app.py` also applies them at startup. Do not delete the database to upgrade.
- Administrators create Administrator or Analyst accounts on the Admins page. New passwords need 12 to 128 characters with upper- and lower-case letters, a digit, and a symbol. Sign-in pauses for 15 minutes after 5 failures for one account or 20 from one address.
- `ALGOGUARD_SECRET_KEY` sets a persistent session-signing key; without it, sessions end when the process restarts. `ALGOGUARD_SECURE_COOKIES=1` marks the session cookie `Secure` (only behind HTTPS). `ALGOGUARD_HOST=0.0.0.0` exposes the console to other machines; only do that on a network you control.

Moving such an installation to the cloud is a maintainer task: [the maintainer guide](docs/MAINTAINER_GUIDE.md) section 8 and [the cutover procedure](docs/migration/05e-cutover.md). Cloud records cannot be converted back into a local database.

## CSV Contract

This contract applies to datasets passed to `train.py` and to any CSV replayed by the Live Monitor.
Replay also accepts fewer rows or a single recognized class, since it does not train a model.

- Use one `.csv` file per run.
- Include a header row.
- Put all input features before the target.
- Put the target label in the final column.
- Use exactly two target classes representing Normal and Attack.
- Prefer `Normal` / `Attack` or `0` / `1`. Exactly one class must be a recognized
  Normal label (`normal`, `benign`, `legitimate`, `clean`, `0`, or `0.0`, ignoring
  case and surrounding whitespace); the other class represents Attack. Ambiguous
  labels are rejected. Rename them explicitly rather than relying on alphabetical order.
- Include at least three rows per class; realistic evaluation requires substantially more.
- Numeric and text features are accepted. Missing feature values are imputed.
- Target values cannot be missing.

Example:

```csv
dur,proto,service,state,spkts,dpkts,sbytes,dbytes,rate,sload,dload,sinpkt,dinpkt,ct_dst_src_ltm,ct_dst_ltm,ct_srv_dst,label
0.017994,tcp,-,FIN,46,46,2870,24004,5057.241402,1248416.125,10440369.0,0.389267,0.396864,2,2,5,Normal
0.842104,tcp,http,FIN,10,6,508,268,17.812526,4351.006348,2128.003174,87.584222,154.941,2,2,2,Normal
1.1e-05,udp,-,INT,2,0,320,0,90909.0902,116363632.0,0.0,0.011,0.0,1,1,1,Attack
8e-06,pipe,-,INT,2,0,200,0,125000.0003,100000000.0,0.0,0.008,0.0,5,2,5,Attack
```

Each row is one traffic-flow observation. Each feature column is one measured property. The final `label` is the known class used during supervised training. Adding a row labeled `Attack` does not force future inputs with those exact values to be attacks; it gives the models another labeled example from which to learn.

## Included Dataset Files

Three CSV files are included in `datasets/`:

- `algoguard_big.csv`: 5,000 rows
- `algoguard_bigger.csv`: 10,000 rows
- `algoguard_biggest.csv`: 20,000 rows

The files are nested, stratified, non-replacement samples of the labeled UNSW-NB15 training partition, drawn from the rows outside the evaluation hold-out (see Retrain and Deploy). Each file uses the same 16 input features: the 13 per-flow features `dur`, `proto`, `service`, `state`, `spkts`, `dpkts`, `sbytes`, `dbytes`, `rate`, `sload`, `dload`, `sinpkt`, and `dinpkt`, and three connection counts: `ct_dst_src_ltm`, `ct_dst_ltm`, and `ct_srv_dst` (of the last 100 connections, how many had the same source and destination address, the same destination address, and the same service and destination address). The final binary `label` uses `Normal` and `Attack`. Other source columns, including the identifier and `attack_cat`, were removed to keep training practical and prevent identifier noise or direct target leakage.

These files serve two purposes: they are the replay sources offered by the Live Monitor, and they are valid inputs to `train.py` when the model is rebuilt. Because each row keeps its true `label`, the Live Monitor can show whether each prediction matched the recorded outcome.

Dataset source and attribution: [The UNSW-NB15 Dataset, UNSW Research](https://research.unsw.edu.au/projects/unsw-nb15-dataset). Academic work using these files should cite the dataset publications listed by UNSW.

## Live Monitor

Open **Live Monitor** and choose a traffic source:

- **Sample replay (labelled flows)**: one of the bundled CSV samples, with replay speed (slow, normal, fast, or maximum) and flow order (sequential or randomised). Maximum adds no delay: flows are classified as fast as the model allows, in batches. Each verdict is compared against the recorded label.
- **Recorded packets (PCAP)**: a `.pcap`, `.pcapng`, or `.cap` file placed in `captures/`. The data packets are aggregated into bidirectional flows by the flow tracker, and the resulting flows are replayed at the chosen speed. Packet-derived flows have no ground-truth label, so the Actual column shows a dash.
- **Live interface capture**: a network interface, sniffed in real time. Packets are tracked into flows as they arrive; a flow is classified when its TCP connection tears down, after 15 seconds of silence, or in 120-second slices for long-lived connections. Live mode runs at wire pace (speed and order do not apply) and reports detection lag — the time from a flow ending to its verdict — alongside inference latency, plus captured and dropped packet counters. Only IPv4 TCP and UDP packets are captured (UNSW-NB15 is IPv4), so IPv6 traffic and pings are not analysed, and the dropped counter counts packets AlgoGuard itself could not keep up with, not packets the Npcap driver discarded before passing them on. Each live session is recorded in the `capture_session` table.

For packet sources the flow tracker computes the same 16 features the model was trained on: the 13 per-flow features (`dur`, `proto`, `service`, `state`, `spkts`, `dpkts`, `sbytes`, `dbytes`, `rate`, `sload`, `dload`, `sinpkt`, `dinpkt`) and the three connection counts, taken over the last 100 flows the tracker finished. Only destination-keyed counts are used: on one capturing PC almost every connection has the same source address. UNSW-NB15's TTL fields (`sttl`, `dttl`) are not used: in the dataset they mostly identify the lab's own hosts, and Windows' default TTL of 128 never occurs there, so models trained with them flagged most benign live traffic. Flows that end together, such as the connections of one page load, are classified together in one model call. `service` is inferred from well-known ports (except HTTPS, reported as `-` because UNSW-NB15's `ssl` rows are all attacks) and `state` from observed TCP flags (pings report `ECO`; a closed connection is held 50 ms so packets still in flight are counted), which approximate how the original UNSW-NB15 features were generated. Byte counts are IP-layer and the loads leave out the first packet, as in UNSW-NB15, and a TCP packet larger than the 1,500-byte MTU counts as the segments that crossed the wire (Windows captures before the network card splits or after it merges them); the closer your training data is to your own network's traffic, the better the verdicts (see Retrain and Deploy).

CSV replay uses the same Normal/Attack label mapping as training, including numeric
labels and recognized Normal aliases. Missing or ambiguous labels report an error.
Missing feature values and invalid numeric values are imputed by the saved pipeline;
stored records preserve those missing values as `null`.

If live capture fails after starting, the monitor reports an error and closes the
capture. A session becomes completed, stopped, or failed only after cleanup and
final database writes finish, so it can be restarted as soon as that state appears.

Packet monitoring checks the deployed model's required fields before opening a
capture. If any field is outside these 16 features, it reports the missing fields
and asks you to train with compatible data. Manual prediction remains available
for models trained with custom fields.

Then choose a storage mode and Start; Pause, Resume, and Stop control the session. The page polls for new classifications, so reloading the browser re-attaches to a session that is still running rather than orphaning it.

Each feed row shows the verdict, its confidence and the model's **attack score** (50% is the line at which it calls a flow an attack), as a band (Low below 50%, Medium from 50%, High from 70%, Very high from 90%) and a percentage. The band travels with the classification, so rows the session did not save show it too. See Accuracy, Scores and Their Limits before reading a score as a measured likelihood.

The feed reconnects automatically after temporary connection failures. Requests
time out after ten seconds; if a control response is lost, the page checks the
session status without repeating the action. An expired login prompts you to log in again.

**Live capture prerequisites (Windows):** install [Npcap](https://npcap.com) with its defaults ("WinPcap API-compatible mode"). If Npcap was installed for administrators only, run AlgoGuard with Administrator rights. Without them, the monitor lists live capture as unavailable with the reason, and replay sources continue to work.

AlgoGuard excludes its own web traffic from capture. Without this, monitoring the interface the application serves from would classify the browser's own status polling and the feed would fill with AlgoGuard watching itself. The exclusion covers the port from `ALGOGUARD_PORT` and is applied both in the capture filter and per packet, so it still holds when a driver cannot compile the filter. Packets skipped this way are reported as "own traffic" beside the captured-packet count.

Storage modes bound how much the session stores (in cloud mode, through the local upload queue):

- **Session only** stores nothing; the feed is live output alone.
- **Save attacks** (default) stores only attack flows, each with a prediction and an alert.
- **Save every flow** stores every classification.

Persisting sessions stop storing after 300 records and mark themselves capped; classification continues. Stored flows are tagged `live_monitor` (replay sources) or `live_capture` (live interface) in `network_traffic`, so monitoring traffic stays distinguishable from manual predictions. Flows from packet sources store their real endpoint addresses and ports; CSV replay rows keep cosmetic private-range endpoints, since the samples carry no addresses.

One monitoring session runs per process. The artifact is loaded once when a session starts, so a redeployment mid-session is picked up the next time the monitor is started. Open monitor tabs track session IDs and reset their feeds when another tab starts a new session.

## Retrain and Deploy

Training is a maintainer task in a terminal, not a web page, and its records stay in the maintainer's local SQLite training store; publishing a trained model to the cloud is described in the maintainer guide:

```powershell
python train.py datasets\algoguard_big.csv
python train.py datasets\algoguard_big.csv --deploy
python train.py my_traffic.csv --deploy --admin your_admin
```

The last column is the label; the other columns are the features, except that `id`
and `attack_cat` are always dropped (a row number and the attack name, which would
leak the label). A file that has all 16 flow features, such as the raw UNSW-NB15
export, trains on exactly those 16. When a file's features are not the 16 flow
features, `train.py` says so before training and again before `--deploy`: such a
model still works for Manual Prediction and CSV replay with the same columns, but
Live Monitor packet capture and cloud publishing refuse it.

`--decision-line X` (for example `--decision-line 0.30`) sets the line at which the Stacking
Ensemble calls a flow an attack. The line is stored inside the model, so a score of 50% then
means an Attack probability of X; the app, the bands and the cloud records are unchanged
(`docs/MODEL_TRAINING.md`, section 5).

The deployed model from release 0.6.1 is training run 13, with the decision line at 0.30. It is
trained on:
- the UNSW-NB15 rows outside an evaluation hold-out (the rows listed in
  `research/dataset/holdout_ids.csv`);
- 76,089 rows of the official UNSW-NB15 training partition;
- benign flows recorded on a Windows PC.

Its protocol, data and results are in `test-results/model_run13/`, and
`docs/MODEL_TRAINING.md` (section 10) lists the commands that rebuild it. To rebuild the
repository-file part and measure a model on the hold-out with `scripts/evaluate_model.py`
(about 20 minutes):

```powershell
python scripts\build_flow_datasets.py --evidence test-results\<folder>
python train.py research\dataset\processed\flow_window_v2\training.csv --deploy
python scripts\evaluate_model.py --model saved_models\run_<id>\stacking.joblib --data research\dataset\processed\flow_window_v2\holdout_eval.csv --train-csv research\dataset\processed\flow_window_v2\training.csv
```

The first command also rewrites the three bundled samples from the same data. To add benign traffic from your own network, record captures and append their flows as Normal rows with `test-results/iter6_6a/build_def19_training.py`, then train on the combined file. A run that was evaluated before deployment is deployed as it is, without training again, with `python train.py --deploy-run <run id>`. Saved models
are compressed (about 33 MB for run 13's Stacking Ensemble, under the cloud storage limit).

Without `--deploy`, the run trains and ranks all six candidates, writes `reports/training_run_<id>_model_results.csv`, and prints the comparison table without touching the active model. With `--deploy`, the Stacking Ensemble is promoted only if it passes the quality gate; the five individual models are comparison results and can never be deployed. Each deployment saves the Stacking pipeline and its metadata to a separate `saved_models/deployed_model.<unique-id>.joblib` file, then switches the active file reference in one SQLite transaction. Previous files are retained for requests already in progress and deployment history. Existing installations that reference `deployed_model.joblib` continue to work. `ALGOGUARD_DEPLOYED_MODEL_PATH` sets the folder and base filename for new deployment files.

The default minimums are Accuracy 70%, F1-score 70%, and ROC-AUC 70%. They can be configured before startup with `ALGOGUARD_MIN_STACKING_ACCURACY`, `ALGOGUARD_MIN_STACKING_F1`, and `ALGOGUARD_MIN_STACKING_ROC_AUC`. Values are percentages from 0 to 100.

Artifacts from earlier deployment workflows are intentionally treated as legacy. `train.py` creates `stacking-five-v4` artifacts, whose Gradient Boosting member is histogram-based; `stacking-five-v3` artifacts such as model 60 are still accepted. An older individual or Stacking artifact cannot be reactivated under the current policy.

## Accuracy, Scores and Their Limits

Stage 6A measured the model on data it has never seen and checked live features against Argus.
The deployed model from release 0.6.1 is training run 13 (DEF-24). Before it, the deployed model
was training run 10 (model 60): run 8's UNSW-NB15 rows plus 2,460 benign flows recorded on a
Windows PC (DEF-19). The evidence is in:
- `docs/MODEL_TRAINING.md`;
- `test-results/model_run13/`;
- `docs/migration/06a-evidence.md`;
- `test-results/iter6_6a/`.

The main limits are:

- **Replay accuracy is not an accuracy claim.** The bundled samples are drawn from the training rows, so the Live Monitor's match rate on them shows the model reproduces its training data, nothing more.
- **Unseen evaluation.**
  - **Run 13 on 32,610 unseen rows.** These rows of the official UNSW-NB15 training partition had been read by no model. Run 13 reaches accuracy 92.9%, F1 93.3%, recall 92.8%, false-positive rate 6.9% and ROC-AUC 0.986, meeting all five targets. Model 60 on the same rows reaches 86.0%, 85.3%, 76.0%, 2.6% and 0.968.
  - **A same-file test.** Run 13 trained on other rows of that partition.
  - **Its weak spots.** On the evaluation hold-out from the repository file it flags 15.1% of normal flows (model 60: 2.7%). It catches 76.1% of Fuzzers attacks (model 60: 23.0%).
  - **Model 60's own figures.** The repository's file named `UNSW_NB15_training-set.csv` is in fact the official testing partition, and model 60 was trained on that file alone. On 108,700 unseen rows of the official training partition it reached accuracy 86.2%, F1 85.4% and recall 76.0%, below the 90% targets (DEF-24).
  - **Run 12.** Training run 12 (2026-11-11) used both partitions without the histogram member, the weighting or the line. It failed its predeclared gate (`test-results/model_run11/results_run11.md`).
- **Calibration.** On the hold-out run 8's scores were well calibrated (expected calibration error 0.015), so no calibrator was added. On the untouched set they were not (0.112): 21.9% of the flows scored Low were attacks. Run 13's scores on its final test are well calibrated (0.030; model 60 on the same rows: 0.112).
- **Live features.** Live features follow UNSW-NB15's definitions. On a fresh capture, 15 of the 16 inputs matched Argus within the predeclared tolerances; the 16th, `sload`, matches only once Argus's Ethernet-header bytes are discounted (99% of flows). Evidence: one PC, one Wi-Fi adapter, generated web traffic.
- **False alarms on live traffic (DEF-19).** UNSW-NB15 labels every HTTPS (`ssl`) row an attack, so HTTPS is reported as an unidentified service (`-`), and runs 10 and 13 have seen modern benign traffic. On ordinary browsing run 13 labels 4.1–4.4% of benign flows Attack (model 60: 3–7%; run 8 labelled 70–97%). That holds for the PC whose traffic it was trained with; other computers may see more, and attacks on live traffic remain untested.
- **Latency.** Live sessions capture packets and score flows in two separate processes, so neither waits behind the other or behind the web pages. In the app, from a flow's last packet to its verdict took a median of 89–92 ms and a 95th percentile of 114–129 ms (two 90-second runs on 2026-10-26, about 90 packets/s), within the 500 ms budget; 50 ms of that is the hold for packets in flight. Upload to the cloud adds about 0.8–0.9 s (median).
- **Attack types (release 0.7).** Of the attacks run 13 caught in its one-time test, the type model named 67.7% and 87.7% of those names were right. It names Fuzzers, Reconnaissance and Exploits well. Most DoS, Analysis and Backdoor flows have identical twins of another type in UNSW-NB15, so they show as Type unclear; Shellcode and Worms are never named. False alarms get a type too (on ordinary browsing mostly Exploits), and types on live attacks are untested (`docs/MODEL_TRAINING.md`, section 11).

## Attack Types and What to Do

From release 0.7, when the active model carries the attack-type part, every flow called Attack also shows its **type**: one of UNSW-NB15's nine attack types with its probability, or **Type unclear** with the two closest guesses. The type comes from a second model, run 13's Gradient Boosting settings trained on the attack rows only, which runs after the detector and never changes a verdict (`services/attack_types.py`). The Live Monitor feed, Manual Prediction, Alerts (with a Type filter), the Dashboard and reports show it, and the cloud stores it with each Attack (six optional columns; a computer leaves them out until the cloud has them).

Each alert has a **What to do** guide (`services/response_guide.py`):

| Level | Types | Advice |
|---|---|---|
| 1. Block the address | Reconnaissance, Analysis, Fuzzers, DoS, Generic | Block the outside address |
| 2. Block, then check this PC | Exploits, Shellcode, and every Type unclear | Block, update, scan, look for unknown programs or accounts |
| 3. Isolate this PC | Backdoor, Worms | Disconnect the PC, tell the administrator, scan, change passwords |

The guide itself never runs a command (release 0.8 adds a Block button; see [Directions, Addresses and Block](#directions-addresses-and-block)). For levels 1 and 2 of an alert without a direction, when exactly one end of the flow is a public address, the guide shows a Windows Firewall command that blocks it on this PC and the command that removes the block, for the analyst to run as administrator; it never offers one for private, replay or manual addresses or for the cloud project's own addresses. Every guide starts with the false-alarm warning. Without the attack-type part (for example model 72 alone), the Live Monitor and Manual Prediction say that attack types are not available, and everything else works as in 0.6.1. Publishing the part is a maintainer step (`docs/MAINTAINER_GUIDE.md`, section 5).

## Port-Scan Check

The model judges each flow on its own, and a port scan is many short probes that each look harmless: in test cycle 5 a phone scanned 235 ports of PC A and the model flagged 5 of them, never as Reconnaissance (DEF-52). From release 0.9 both Live Monitors (cloud and local mode) also run a check across flows (`services/scan_detector.py`):

- **Rule.** One source touching at least **20 distinct ports** (TCP and UDP counted apart) of one destination within **60 seconds** is a port scan. From the flow that reaches the 20th port, every flow of that pair is an Attack of type Reconnaissance while the count stays at 20 or more. Group and broadcast addresses, flows without ports and the sample replay are not checked.
- **Why 20.** PC A's recorded browsing and generated traffic never went above 3 distinct ports per pair in a minute; the phone's scan reached 232, and the check catches it at its 20th port, 18 seconds in.
- **What a hit changes.** The verdict (Attack, confidence 100%), the type (**Reconnaissance (port scan)**, policy `port-scan-v1`) and the alert (severity Medium, description "Port scan: *source* tried *n* ports of *destination* within 60 s"). The model's own attack score is kept as it was, and the type model's two closest guesses are kept only when the model itself called the flow Attack.
- **Cloud.** The database takes the new policy after migration `20261206010000_port_scan_check.sql`. A computer facing a cloud without it sends the model's own type (or none), with the same Attack verdict and alert.
- **Not covered.** Slower scans (fewer than 20 ports a minute) and sweeps of one port across many hosts. A sweep rule would fire on ordinary browsing (PC A reached 71 internet hosts on port 443 in one minute), so it needs its own evidence first.

## Home Network Chatter

The model flags some ordinary discovery and lookups on a home network: in test cycles 5 and 6, 9 of the 33 stored false alarms, and in one session a single device's broadcasts made 239 of 300. From release 0.10 both Live Monitors keep every such alert but show it at Low, labelled, and fold it after the other alerts (`services/home_chatter.py`):

- **Rule.** A flow the model called Attack, and the port-scan check did not, is chatter when it goes to a **group address** (224.0.0.0/4 or ff00::/8: mDNS, SSDP, LLMNR), to a **broadcast address** (255.255.255.255 or the broadcast address of one of this PC's networks), or is **DNS** (port 53, TCP or UDP) **to a device on this PC's own network** (the router). The sample replay is not checked: its devices are made up.
- **What it changes.** The alert's severity is **Low** and its description reads "Home network chatter: *source* to *destination:port*, *reason* (AlgoGuard's chatter rule)." The verdict, confidence, attack score and type stay as the model gave them, and a port scan stays a port scan. The Live Monitor shows "Home network chatter" under the score, with the reason on hover.
- **Alerts page.** Grouped by address, the chatter incidents are folded into one row after the others on the first page ("Home network chatter: *n* alerts from *m* addresses"), which opens to them with their own review buttons; Acknowledge all and Resolve all on an incident never change that address's chatter, and the reverse. Each alert lists chatter in place at Low. In local mode the list shows the other alerts first and the chatter alerts in a folded group after them.
- **Cloud.** Nothing new is uploaded: the database knows a chatter alert by its severity and description. The folded group needs migration `20261207010000_home_network_chatter.sql` (`alert_incidents` and `set_incident_status` take `p_chatter`); a computer facing a cloud without it shows the Alerts page as 0.9 did. Alerts stored before 0.10 are not changed.

## Directions, Addresses and Block

Release 0.8 (`services/network_side.py`, `services/address_book.py`, `services/firewall.py`, migration `20261130010000_network_sides.sql`):

- **Direction.** A flow's source is the side that started its connection: the sender of its SYN, the receiver of a SYN-ACK, the side remembered from the connection's earlier records, or, for a record that begins mid-connection, the side on the higher port (a service port answers a temporary one); the first packet's sender only when nothing else tells, and a flow sent to a multicast or broadcast address is always its sender's (release 0.8.1, DEF-41; 0.8.0 used each record's first packet, so a connection that resumed with the server's packet after 15 quiet seconds counted as incoming). The detector reads a record in which the starter sent nothing (the other side's last packets after a quiet spell) from the side that sent, because every record it was trained on has a packet from its source; the record keeps the connection's addresses and direction. Seen from this PC's own addresses (with its networks' broadcast addresses, worked out from the netmask where Windows reports none, release 0.8.1, DEF-42), a flow is **outgoing** (this PC started it), **incoming** (another device started it, or sent it to a broadcast or multicast address) or **between other devices**. The other side is on **your network** (private, link-local, multicast) or **the internet**. A sample replay simulates a PC (192.168.50.10) and twelve made-up devices; packet replays use this PC's addresses. The cloud stores the direction with each flow; a computer leaves it out until the cloud has the 0.8 update, and the 0.8 pages say so.
- **Alerts** open on the **Incoming** tab and **grouped by address**: one row per address and direction until it is quiet for more than ten minutes (`alert_incidents`), with Acknowledge all and Resolve all (`set_incident_status`). On four recordings of PC A's own browsing (9.6 minutes), release 0.8.1 raises 119 alerts, all false alarms, of which 4 are incoming (`test-results/release_0_8_1/def41_fix_check.json`); 0.8.0 raised 115, of which 12 were incoming, 8 of them this PC's own connections (`test-results/release_0_8/measure_directions.md`).
- **Addresses** (`address_summary`) lists, per computer, every remote address with its connections in and out, attacks, alerts, types, ports touched and first and last seen. Names and trusted marks are kept on the PC only (`.algoguard/address-book.json`); a trusted mark never hides an alert.
- **Block** adds inbound and outbound Windows Firewall rules (group "AlgoGuard") only when a person presses it, through Windows' administrator permission prompt unless AlgoGuard already runs as administrator. It refuses this PC's addresses, the default gateway and DNS servers, the cloud project, broadcast, multicast and documentation addresses, and anything not seen in live capture. The **Blocked** page lists and removes the rules.

## Manual Prediction

The Prediction page builds its fields from the active artifact's saved feature schema. A prediction stores Normal or Attack, confidence, the attack probability with its band and band-policy version, model name, timestamp, latency, and alert status. Confidence belongs to the verdict (a confident Normal has a high confidence and a Low attack score); the attack score is always the Attack class's probability. Attack creates an alert and audit events; Normal does not create an attack alert. The same path is available as JSON at `POST /predict` for an authenticated session.

**Paste a CSV row** (release 0.11), above the fields, fills every field from one pasted row: with its header line (columns are matched by name, in any order, and extra columns are ignored), or a bare row of an `algoguard_*.csv` file or of UNSW-NB15's training or testing file (matched by their own column order). Rows copied from Excel (tab-separated) work as well. The fill happens in the browser and sends nothing; when the file labels the row, the note says so (for example "The file labels this row Attack (Exploits)") for comparison with the verdict. **Run Prediction** then checks the values exactly as typed ones.

The prediction and monitor-start APIs require a JSON object and the
`Content-Type: application/json` header. Malformed JSON, arrays, and scalar values
are rejected before any prediction is stored or monitor session is started.

Every field of the saved feature schema is required, in the form and in the JSON API:
an omitted, `null` or empty field is refused with "Enter a value for every field;
missing: ..." and nothing is stored, so a guessed default is never recorded as if it
had been observed. Counts, sizes, rates, durations, TTLs and gaps cannot be negative,
and values beyond the model's numeric range are refused in plain language.
Non-finite numbers such as `NaN` or `Infinity` are rejected with a validation error.
Very large finite byte counts retain their feature values even when the optional
packet-size summary exceeds the database's integer range; that summary is stored as `null`.

## System Logs and Alerts

Alert History contains anomalous predictions from both the Live Monitor and manual prediction, with the source and destination of each flow. Alerts, reports, the dashboard and the monitor feed show the same attack-score band (`services/alert_policy.py`, policy `attack-score-bands-v1`). The score is a probability, not a measure of impact, and no band is called Critical. Alerts stored before scores existed show **Not scored** with their legacy severity (High, Medium or Low by confidence), which is still recorded for older readers. Changing a band threshold requires a new policy version; the cloud database accepts only versions its migrations define. Alerts start Open and are moved to Acknowledged or Resolved (or reopened) from the Alerts page in both SQLite and cloud mode; the dashboard's Open Alerts counts only Open alerts, and every change is logged.

System Logs contain authentication, validation, preprocessing, training, ranking, deployment, live monitoring, prediction, reporting, and application events. Logs are newest first and support date, module, status, model, run ID, and text filters.

## Quality Assurance

Install QA tools and run all checks (the maintainer guide, section 9, also covers the integration lane against the local Supabase stack):

```bat
venv\Scripts\python.exe -m pip install -r requirements-dev.txt -r requirements-maintainer.txt
npm ci
npm run typecheck
venv\Scripts\python.exe -m ruff check .
venv\Scripts\python.exe -m pytest -q
```

The browser script checks (the Live Monitor's polling and type estimates, and the fading
messages) use Node.js's built-in test runner (no npm packages):
`node --test tests/monitor_poll.test.cjs tests/flash_messages.test.cjs tests/type_estimates.test.cjs`.

GitHub Actions (`.github/workflows/ci.yml`) runs the same lint, type, unit, and
polling checks on Windows for every push to `main` and every pull request. The
Supabase integration lane stays a local run because it needs Docker.

Before running it, check that every local service is up: `npx supabase start` can
exit successfully while listing a crashed container under "Stopped services". If
the Edge Runtime is listed there, run `docker start supabase_edge_runtime_AlgoGuard`;
otherwise the Edge Function tests fail with HTTP 503 "name resolution failed".

The pinned Pyright checker uses the project's `venv` and checks all application,
script, and test modules. Its scope is configured in `pyproject.toml`; generated
reports and backup copies are not included.

The ruff rule set is pinned in `pyproject.toml` (`E`, `F`, `W`, `I`) so the check reports the same result on every ruff release. The test suite uses temporary database and artifact paths, so it never modifies `database/` or `saved_models/`; the expanded cloud suite can take several minutes on Windows.

## Troubleshooting

Analyst problems (setup, sign-in, approval, models, uploads, capture) are covered in the analyst guide's Troubleshooting table. For maintainers:

`AlgoGuard cannot start. This installation is not set up yet.`: `.env` has no cloud settings. Fill them in, or set `ALGOGUARD_DB_MODE=sqlite` for legacy local mode. `python config.py` reports what is wrong without starting anything.

`ModuleNotFoundError`: use the virtual environment where the requirements were installed, `venv\Scripts\python.exe`.

`python` opens the Microsoft Store or is not recognised: use `py -3.14` for the `venv` step, then run everything through `venv\Scripts\python.exe`.

Invalid CSV: confirm the file is CSV, the target is last, exactly two target classes exist, and both classes have enough rows.

No active deployment in legacy local mode or before publishing: run `python train.py <csv> --deploy` and confirm Stacking passed the quality gate. Missing artifact: the active deployment's record must point to an existing model file; use the artifact path printed by `train.py`, or redeploy.

Live Monitor will not start: a session is already running, so stop it first. Live capture unavailable: install Npcap and run AlgoGuard with Administrator rights, then reload the Monitor page; flows appear when they end (TCP teardown or 15 seconds of idle), not on the first packet.

Lost the `admin` password of a disposable legacy local database: stop the server, delete `database/algoguard.sqlite3` (only if it holds nothing you need), set `ALGOGUARD_ADMIN_USERNAME` and `ALGOGUARD_ADMIN_PASSWORD`, start again and redeploy. Cloud passwords are reset in the Supabase dashboard; AlgoGuard has no password-reset page.

## Scope

AlgoGuard is intended for academic and controlled use, released at the scope of its documented pilot: training run 13 meets the targets of 90% accuracy, F1 and recall on untouched data only in a same-file test, and attack detection on live traffic is untested, as recorded under Accuracy, Scores and Their Limits. Model quality depends on representative, correctly labeled data. Each installation captures and classifies traffic on its own host, stores flow metadata only, and never blocks traffic or inspects payloads; its response guide only advises. Administrators can observe installations but not control their captures. It is not a replacement for a production IDS/IPS or a security operations platform.
