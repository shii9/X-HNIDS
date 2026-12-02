# X-HNIDS — Explainable Hybrid Network Intrusion Detection System

[![CI](https://github.com/shii9/X-HNIDS/actions/workflows/ci.yml/badge.svg)](https://github.com/shii9/X-HNIDS/actions/workflows/ci.yml)
[![Pages](https://github.com/shii9/X-HNIDS/actions/workflows/pages.yml/badge.svg)](https://github.com/shii9/X-HNIDS/actions/workflows/pages.yml)

**Live Console (GitHub Pages):** https://shii9.github.io/X-HNIDS/

> **Note on Live Hosting:** The GitHub Pages site hosts the static React/TypeScript SOC console. Full packet capture, Zeek/Suricata ingestion, frozen ML inference, and SQLite/PostgreSQL persistence run on the local backend (`http://127.0.0.1:8001`) or via Docker Compose.

X-HNIDS is a 10-level, fail-closed **Explainable Hybrid Network Intrusion Detection System** combining passive network telemetry (Npcap, Zeek, Suricata), deterministic feature engineering, a 3-branch stacked ensemble (classical, gradient-boosted/tree, and deep tabular neural models fused by CatBoost), offline-calibrated decision fusion, asynchronous explainability, analyst case workflows, SIEM export, research governance, and network topology intelligence.

![X-HNIDS Architecture Overview](X-HNIDS_Architecture_Overview.png)

---

## Dataset

X-HNIDS is developed and benchmarked against the **UNSW-NB15** network intrusion dataset:

- **Dataset Link (Kaggle):** [UNSW-NB15 Dataset on Kaggle (`mrwellsdavid/unsw-nb15`)](https://www.kaggle.com/datasets/mrwellsdavid/unsw-nb15)
- **Official Source:** [UNSW Canberra Cyber Range Lab — UNSW-NB15](https://research.unsw.edu.au/projects/unsw-nb15-dataset)
- **Official Split:** `175,341` training/development records and `82,332` locked test records
- **Target Classes (10):** `Normal`, `Analysis`, `Backdoors`, `DoS`, `Exploits`, `Fuzzers`, `Generic`, `Reconnaissance`, `Shellcode`, `Worms`
- **Feature Pipeline:** 13 deterministic engineered features and 25 consensus-selected features (via ANOVA, Mutual Information, Random Forest, and XGBoost-SHAP), with strict offline/live parity validation before scoring.
- **Reference:** N. Moustafa and J. Slay, *"UNSW-NB15: a comprehensive data set for network intrusion detection systems (UNSW-NB15 network data set),"* 2015 Military Communications and Information Systems Conference (MilCIS).

---

## Architecture (Levels 1–10)

| Level | Subsystem | Responsibility |
|---|---|---|
| **1** | **Data Sources & Traffic Input** | Authorized PCAP/PCAPNG upload, SHA-256 provenance, adapter enumeration, isolated lab scenarios |
| **2** | **Collection & Observability** | Rotating 60s Npcap/dumpcap capture, Zeek `conn.log` & Suricata EVE JSON ingestion, sensor health |
| **3** | **Feature Integrity** | Type/unit/range checks, 13 engineered features, offline-vs-live golden-vector parity gates |
| **4** | **Hybrid Detection Engine** | Frozen 3-branch inference (**DT + IF**, **XGB + RF + ExtraTrees**, **ResMLP + TabNet**) → **CatBoost** meta-learner + OVR isotonic calibration |
| **5** | **Fusion & Decision Policy** | Offline-validated abstention, independent Suricata evidence correlation, immutable `decision-snapshot/1.0` persistence |
| **6** | **Explainability & Robustness** | Asynchronous SHAP / LIME / surrogate explanations via durable bounded queue |
| **7** | **Analyst Operations** | Alert triage, investigation cases, evidence timelines, reviewed-label quarantine, append-only audit log |
| **8** | **Platform Services** | Versioned APIs, Alembic migrations, SQLite WAL / PostgreSQL, Wazuh SIEM export, readiness gates |
| **9** | **Research & Governance** | Reproducible experiment tracking, artifact SHA-256 registry, locked-test evaluation, no-auto-retraining boundary |
| **10** | **Network Intelligence** | Read-only directional communication topology projected from verified non-fixture flow evidence |

See [STATUS.md](STATUS.md) for the current truthfulness ledger and gate verification state.

---

## Model Performance & Honesty Notice

The reference paper's abstract cites `98.83%` accuracy on development splits, whereas the locked-test evaluation reports **`77.31%` accuracy, `0.5377` Macro-F1, `58.99%` balanced accuracy, and `23.91%` FAR**. These numbers represent different evaluation regimes and must not be conflated. See [docs/research/EVALUATION_PROTOCOL.md](docs/research/EVALUATION_PROTOCOL.md) for full details.

---

## Quick Start

### 1. Environment Configuration
```bash
cp .env.example .env
```
Never commit `.env`, real credentials, raw private captures, or trained model binaries to Git.

### 2. Option A — Docker Compose
```bash
docker compose up --build
```
- **SOC Console:** `http://localhost:5173`
- **API Docs (Swagger):** `http://localhost:8000/docs`

### 3. Option B — Local Development
**Backend (FastAPI):**
```bash
python -m venv .venv
# Windows: .venv\Scripts\activate  |  Linux/macOS: source .venv/bin/activate
pip install -r backend/requirements.txt
python -m alembic -c backend/alembic.ini upgrade head
uvicorn app.main:app --app-dir backend --host 127.0.0.1 --port 8001 --reload
```

**Frontend (React + TypeScript + Vite):**
```bash
cd frontend
npm install
npm run dev
```
Open `http://localhost:5173`.

**Optional Synthetic Demo Fixtures:**
```bash
python scripts/seed_demo.py
```

### 4. Running Tests & Verification
```bash
python scripts/validate_structure.py
python -m pytest backend/tests -q
cd frontend && npm run build
```

---

## Security & Architecture Invariants

- **Passive, alert-only NIDS:** Automated blocking/IPS is out of scope.
- **No online training:** Live inference never fits scalers, computes OOF predictions, or retrains from unreviewed alerts.
- **Strict evidence separation:** Model score, Suricata signature evidence, correlated severity, and analyst ground-truth verdict are stored independently.
- **Artifact safety:** Model bundles are SHA-256 verified and path-confined via manifests before loading.
- **Fail-closed feature parity:** Missing or unverified fields halt ML scoring rather than silently guessing UNSW-NB15 features.

---

## Documentation Map

| Document | Purpose |
|---|---|
| [STATUS.md](STATUS.md) | Live implementation truthfulness ledger |
| [AGENTS.md](AGENTS.md) | Engineering invariants & agent instructions |
| [01 PRD](docs/01_PRD.md) | Users, scope, functional requirements, acceptance criteria |
| [02 TRD](docs/02_TRD.md) | Technical & ML contracts, quality attributes, risks |
| [03 Tools Flow](docs/03_TOOLS_FLOW.md) | Tool-to-stage mapping and data handoffs |
| [04 UI/UX Brief](docs/04_UI_UX_BRIEF.md) | Screen map, interactions, visual system |
| [05 Backend & DB](docs/05_BACKEND_ARCHITECTURE_DATABASE.md) | Services, schemas, API, database lifecycle |
| [06 Implementation Plan](docs/06_IMPLEMENTATION_PLAN.md) | Phased delivery, DoD, and test plan |
| [System Architecture](docs/architecture/SYSTEM_ARCHITECTURE.md) | Conceptual levels and operational/research separation |
| [Feature Parity Protocol](docs/research/FEATURE_PARITY_PROTOCOL.md) | UNSW-to-live comparability gate |
| [Model Onboarding](docs/research/MODEL_ONBOARDING.md) | Artifact manifest & verification requirements |
| [Evaluation Protocol](docs/research/EVALUATION_PROTOCOL.md) | Benchmarks, live experiments, and metrics |
| [Threat Model](docs/security/THREAT_MODEL.md) | Security, isolation, and ML poisoning threats |
| [Safe Lab](docs/security/LAB_SAFETY.md) | Isolated experiment and replay controls |
| [Operations Runbook](docs/operations/RUNBOOK.md) | Start, stop, triage, monitoring, rollback |

---

## Official References

- **UNSW-NB15 Dataset (Kaggle):** https://www.kaggle.com/datasets/mrwellsdavid/unsw-nb15
- **UNSW-NB15 Official Source:** https://research.unsw.edu.au/projects/unsw-nb15-dataset
- **Zeek Connection Logs:** https://docs.zeek.org/en/master/reference/logs/conn.html
- **Suricata EVE JSON:** https://docs.suricata.io/en/latest/output/eve/eve-json-output.html
- **MLflow Model Registry:** https://mlflow.org/docs/latest/ml/model-registry/
- **Wazuh Suricata Integration:** https://documentation.wazuh.com/current/proof-of-concept-guide/integrate-network-ids-suricata.html
