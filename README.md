# AlgoGuard

Real-time network anomaly detection for Windows computers, built on an ensemble machine-learning model trained on the UNSW-NB15 dataset.

AlgoGuard watches the network traffic of the computer it runs on, groups packets into flows and classifies each flow as **Normal** or **Attack** with a Stacking Ensemble model. Analysts run it on their own Windows computers. Detections go to a shared cloud project (Supabase), where administrators manage accounts, approve computers and review alerts from every installation.

## Features

- **Three traffic sources, one pipeline.** AlgoGuard reads live packets from a network interface, replays recorded `.pcap` files, or replays labelled UNSW-NB15 samples for demonstrations.
- **A verdict for every flow.** Each flow is Normal or Attack, with a confidence and an attack score banded Low, Medium, High or Very high.
- **Attack types and response advice.** An Attack is named as one of UNSW-NB15's nine attack types, or "Type unclear". Every alert comes with a **What to do** guide.
- **Port-scan check.** One device trying 20 or more ports of another within 60 seconds is reported as Reconnaissance (port scan).
- **Who is connecting.** Each flow is Incoming, Outgoing or between other devices. The **Addresses** page shows what each address did.
- **Block on request.** The **Block** button adds a Windows Firewall rule, but only when a person presses it.
- **Alert review.** You can acknowledge and resolve alerts, build reports and filter the audit logs. Ordinary home-network chatter is shown at Low and folded away.
- **Manual prediction.** The **Predict** page classifies one flow from values you type in or a CSV row you paste.
- **Reliable uploads.** Detections are saved on disk first and then uploaded in the background, so they survive restarts and lost connections.
- **In-app updates.** The AlgoGuard window updates itself from this repository.

AlgoGuard stores flow metadata only, never packet contents.

## How it works

```text
Network interface / .pcap file / sample CSV
        |
        v
Flow tracker -------------- 16 UNSW-NB15 features per flow
        |
        v
Stacking Ensemble --------- Normal / Attack, confidence, attack score
        |                   (plus the port-scan check across flows)
        v
Attack-type model --------- attack type + "What to do" guide
        |
        v
Local queue (.algoguard/) -> Supabase cloud: alerts, reports, accounts, computers
```

| Part | Runs on | Purpose |
|---|---|---|
| Web console (`app.py`, `cloud_app.py`) | Each analyst computer, `127.0.0.1` only | Dashboard, Live Monitor, Predict, Alerts, Addresses, Reports, Logs, plus admin pages |
| Capture and scoring workers (`services/capture_worker.py`, `services/inference_worker.py`) | Each analyst computer | Packet capture and model scoring in separate processes |
| Local queue (`cloud_outbox.py`, `cloud_sync.py`) | Each analyst computer | Saves each detection to disk, then uploads it |
| Model delivery (`model_delivery.py`, `model_runtime.py`) | Each analyst computer | Downloads the published model and verifies it |
| Cloud project (`supabase/`) | Supabase | Sign-in, database with row-level security, model storage |
| Maintainer tools (`train.py`, `publish_model.py`, `cloud_migrate.py`, `scripts/`) | The maintainer's computer | Training, publishing models and database changes |

## The model

The detector is a **Stacking Ensemble**. Its five base models are Random Forest, Gradient Boosting (histogram-based), AdaBoost, K-Nearest Neighbors and Naive Bayes, and Logistic Regression is its final estimator. `train.py` also trains each base model on its own for comparison. Only the ensemble can be deployed, and only if it passes a quality gate of at least 70% accuracy, F1 and ROC-AUC. A second model, Gradient Boosting trained on attack flows only, names the attack type. It never changes a verdict.

The current model (training run 13) was trained on UNSW-NB15 plus benign traffic recorded on a Windows PC. It was then tested on 32,610 UNSW-NB15 rows it had never seen:

| Accuracy | F1-score | Recall | False-positive rate | ROC-AUC |
|---|---|---|---|---|
| 92.9% | 93.3% | 92.8% | 6.9% | 0.986 |

These test rows come from the same dataset as the training data. On live traffic, it flags about 4% of ordinary browsing flows on the PC whose traffic it was trained with, and other computers may see more. One real attack has been tested on live traffic: a port scan from a phone. The model alone flagged 5 of its 235 probes. The port-scan check, added in release 0.9, flags every probe from the 20th port on. Other attack types have not been tested on live traffic. [docs/MODEL_TRAINING.md](docs/MODEL_TRAINING.md) covers the full method, results and limits.

## Requirements

- Windows 10 or 11, 64-bit
- Python 3.14.6 or a later 3.14 release (`ALGOGUARD.cmd` installs Python 3.14.10 if none is found)
- [Npcap](https://npcap.com), only for live capture
- An account, the cloud project URL and the publishable key, all from your administrator

## Getting started (analysts)

1. On this GitHub page, press **Code → Download ZIP**. Right-click the zip and choose **Extract All...**.
2. In the extracted folder, double-click `ALGOGUARD.cmd`. It installs Python if needed and sets AlgoGuard up.
3. Enter the project URL and publishable key from your administrator, then press **Save**.
4. Press **Start**. Your browser opens at `http://127.0.0.1:5000`, where you sign in.
5. Copy the installation ID from the Dashboard and send it to your administrator, who approves it on the **Nodes** page.

The first time the AlgoGuard window opens, it puts an **AlgoGuard** shortcut with the logo on your Desktop and in the folder. Use that shortcut from then on. Windows cannot show a logo on `ALGOGUARD.cmd` itself.

For live capture, press **Install Npcap** in the AlgoGuard window. New releases come through the window's **Update** button. The full walkthrough is in the [analyst guide](docs/ANALYST_GUIDE.md).

## Development setup (maintainers)

```bat
git clone https://github.com/AlgoGuard-CSThesis/AlgoGuard.git
cd AlgoGuard
py -3.14 -m venv venv
venv\Scripts\python.exe -m pip install -r requirements-dev.txt -r requirements-maintainer.txt
copy .env.example .env
```

Put the project URL and publishable key in `.env` (`NEXT_PUBLIC_SUPABASE_URL`, `NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY`). Then check the settings and start the web console:

```bat
venv\Scripts\python.exe config.py
venv\Scripts\python.exe app.py
```

Maintainer credentials belong in `.env.maintainer` (see `.env.maintainer.example`), never in `.env`.

### Train and publish a model

```bat
venv\Scripts\python.exe train.py datasets\algoguard_big.csv --deploy
venv\Scripts\python.exe publish_model.py --model-id <local model id> --publication-id <new uuid> --yes
```

`train.py` trains and compares the six candidates. With `--deploy`, it makes the Stacking Ensemble the local active model if the ensemble passes the quality gate. `publish_model.py` checks the model, uploads it and makes it the active model for every installation. See the [maintainer guide](docs/MAINTAINER_GUIDE.md), section 5.

### Quality assurance

```bat
npm ci
venv\Scripts\python.exe -m ruff check .
npm run typecheck
venv\Scripts\python.exe -m pytest -q
node --test tests/monitor_poll.test.cjs tests/flash_messages.test.cjs tests/type_estimates.test.cjs tests/scan_feed.test.cjs tests/chatter_feed.test.cjs tests/csv_paste.test.cjs
```

GitHub Actions (`.github/workflows/ci.yml`) runs the same checks on Windows for every push to `main` and every pull request. The Supabase integration tests (`pytest -m integration`) need Docker. See the [maintainer guide](docs/MAINTAINER_GUIDE.md), section 9.

## Project structure

```text
AlgoGuard/
|-- app.py                 web console entry point
|-- cloud_*.py             cloud app, sign-in, upload queue, sync, recovery
|-- config.py              settings from .env (check with `python config.py`)
|-- model_delivery.py      verified model download and cache
|-- ALGOGUARD.cmd          analyst entry point; opens the AlgoGuard window
|-- train.py               train and compare models (maintainer)
|-- publish_model.py       publish a model to the cloud (maintainer)
|-- services/              flow tracking, capture, scoring, alerts, firewall
|-- templates/, static/    web pages and styles (work offline)
|-- datasets/              bundled UNSW-NB15 samples
|-- supabase/              migrations, account function, local stack config
|-- scripts/               dataset building, evaluation, packaging
|-- tests/                 test suite; tests/integration/ needs local Supabase
`-- docs/                  guides and project records
```

## Documentation

| Read | For |
|---|---|
| [docs/ANALYST_GUIDE.md](docs/ANALYST_GUIDE.md) | Installing and using AlgoGuard; administrators managing accounts and computers |
| [docs/MAINTAINER_GUIDE.md](docs/MAINTAINER_GUIDE.md) | Cloud project, migrations, training and publishing models, backups, tests |
| [docs/MODEL_TRAINING.md](docs/MODEL_TRAINING.md) | How the models are trained, evaluated and chosen, and what the results mean |
| [docs/testing/](docs/testing/) | Test plans, logs and completion reports |
| [AlgoGuard Iterations (plan).md](<AlgoGuard Iterations (plan).md>), [the backlog](<AlgoGuard Migration (backlog).md>), [docs/migration/](docs/migration/) | How and why it was built |

## Project boards

- [Kanban Board](https://github.com/users/pqauoz/projects/5/views/1)
- [Testing Kanban Board](https://github.com/users/bry22191919-hash/projects/4/views/2)

## Dataset

AlgoGuard is trained on [the UNSW-NB15 dataset](https://research.unsw.edu.au/projects/unsw-nb15-dataset) from UNSW Canberra. The bundled samples in `datasets/` (5,000, 10,000 and 20,000 rows) are drawn from it. Academic work that uses them should cite the dataset publications listed by UNSW.

## Scope

AlgoGuard is an academic thesis project, meant for controlled use. It is not a replacement for a production IDS/IPS. Capture traffic only on networks you are authorized to monitor.
