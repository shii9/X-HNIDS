# 03 — Tools Flow Document

## 1. Tool choices by stage
| Stage / goal | Preferred tools | Inputs → outputs | Status |
|---|---|---|---|
| Controlled sources | Isolated VirtualBox/VMware/KVM, labeled PCAP, authorized lab actors | network traffic, scenario manifests | Planned; JSON fixtures included |
| Flow telemetry | Zeek, optionally NFStream | packets/PCAP → conn/session JSON + packet-drop telemetry | Strict adapter and collector software ready; real Zeek run not yet evidenced |
| Signatures | Suricata + EVE JSON | packet stream → rule alerts / metadata | Strict adapter, durable cursor/tailer and collector software ready; real Suricata run not yet evidenced |
| Offline preparation | Pandas, NumPy, sklearn Pipelines | official partitions → cleaned, engineered fold-safe data | Research spec only |
| Feature selection | ANOVA, mutual information, RF importance, XGBoost-SHAP | dev folds → stable selected features | Research spec only |
| B1 | sklearn DT + IsolationForest | selected features → binary + anomaly evidence | Trained artifacts needed |
| B2 | XGBoost, RandomForest, ExtraTrees | selected features → 10-class probabilities | Trained artifacts needed |
| B3 | PyTorch ResMLP + TabNet | selected features → 10-class probabilities | Trained artifacts needed |
| Stacking | CatBoost + calibration | OOF branch features (offline) → final predictor | Trained artifacts needed |
| Online serving | FastAPI collector + dedicated inference worker later | authenticated telemetry → normalized evidence; later verified model result | Collector software ready; model stub explicitly disabled |
| Evidence correlation | rules + timestamp/session joins | ML + Suricata + metadata → alert evidence | Baseline signature-only ingest |
| XAI | SHAP, LIME, surrogate tree | immutable prediction snapshot → explanations | Planned |
| UI | React + TypeScript, CSS | alerts/cases/metrics → views | MVP included |
| Storage | SQLite dev / PostgreSQL container | alerts, flows, cases, labels, audit | MVP included |
| Tracking | MLflow + artifact checksums | experiments → immutable approved candidate | Planned |
| SIEM | Wazuh + JSON connector | alert events → SIEM | Planned |
| CI | pytest, GitHub Actions, npm build | code → reproducible smoke results | Basic CI included |

## 2. Runtime happy path
`Traffic` → `Zeek conn.log` → `NormalizedFlow` → `Feature parity gate` → `Frozen preprocess` → `B1 + B2 + B3` → `Frozen branch fusion/meta-features` → `CatBoost` → `Calibration` → `Confidence / abstain` → `Independent Suricata correlation` → `alert` → `case` → `async XAI` → `UI / SIEM`.

**Important:** Suricata events may reach alerting without ML; the UI must identify this as signature evidence, not a prediction by the three-branch model. If feature parity fails, stop ML inference but preserve independently valid signature alerts.

## 3. Offline original-research path
`Official UNSW development` → `record integrity + 13 deterministic features` → `nested group-aware CV` → `fold-local preprocess + ANOVA/MI/RF/XGB-SHAP consensus` → `three branch models` → `group-safe out-of-fold meta-feature build` → `CatBoost stack` → `held-out development calibration` → `freeze model` → `locked test once` → `predictive + ablation + XAI + perturbation reports` → `model registry`. Do not use deployment telemetry or official test labels to fit the canonical benchmark model.

## 4. Lab scenario flow
`Reviewed scenario manifest` → `isolated allowlisted subnet` → `bounded launch / PCAP replay` → `Zeek+Suricata capture` → `ground truth timestamps/event IDs` → `prediction/signature matching` → `per-scenario detection and latency measurements` → `signed experiment report` → `analyst review`. Differentiate *attacker action started* from *sensor observed* and *detector alerted* times.

## 5. Continuous learning without self-poisoning
`alert` → `analyst verifies raw evidence` → `reviewed label with provenance` → `quarantined research candidate` → `dedupe / label QA / group split` → `new isolated experiment` → `independent evaluation + security review` → `shadow deploy` → `human promotion` → `rollback-ready registry`. **No automatic update of production model weights.**

## 6. Tool operating boundaries
- Zeek logs: connection records are not packet payloads; `orig_bytes`/`resp_bytes` are not interchangeable with arbitrary UNSW `sbytes`/`dbytes` without measurement checks.
- NFStream: choose one canonical feature generator to avoid discrepancies between train/live pathways; mix only with explicit schema equivalence tests.
- Suricata: enable EVE JSON and isolate active rulesets/config from the API. Timestamp and link rules to sensor ID.
- MLflow: registry approved alias can be promoted only through reviewed CI/CD; record exact run ID and artifact hashes.
- Wazuh: an integration sink, not the source of truth for benchmark labels.
- Packet replay: record original and replayed timestamps to avoid incorrect time-to-detect claims.

## 7. References
- https://docs.zeek.org/en/master/reference/logs/conn.html
- https://docs.suricata.io/en/latest/output/eve/eve-json-output.html
- https://www.nfstream.org/docs/
- https://mlflow.org/docs/latest/ml/model-registry/
- https://documentation.wazuh.com/current/proof-of-concept-guide/integrate-network-ids-suricata.html
