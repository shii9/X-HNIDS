# Instructions for Codex / local engineering agents

**Mission:** Implement X-HNIDS incrementally while preserving the original paper's methods and the separation between research (offline) and operation (live).

## Non-negotiable architecture invariants
1. Never train, fit scalers/encoders, feature-select, compute OOF predictions or calibrate using production events in the live inference request path.
2. OOF is a **training technique**; production uses fully fitted branch models and a validated CatBoost meta-model.
3. Never silently translate Zeek/NFStream fields into UNSW-NB15 features without documented formula equivalence; fail closed if required fields unavailable.
4. Preserve 3 detection branches and their named constituents. A new model may be an optional ablation, not a silent replacement.
5. Treat Suricata as an independent sensor. It is not an existing input to the trained CatBoost model.
6. Preserve absolute separation of model score, signature evidence, correlated severity, and human ground-truth verdict.
7. Treat novel/unknown predictions as uncertainty/novelty states, not proof of an unseen exploit.
8. Inference and XAI must be decoupled; expensive SHAP/LIME runs asynchronously for sampled/priority alerts.
9. Alerts do **not** retrain anything. Only analyst-reviewed, quality-checked, provenance-linked records can be candidates for future offline datasets.
10. Simulator must target only allowlisted, isolated lab assets and record ground truth; no arbitrary shell command or public target executor.
11. Never load untrusted pickle/joblib artifacts. Record hashes, dependencies, signatures, feature and label maps.
12. Never claim a metric/test/sensor is operational unless verification artifacts exist. Separate demo fixtures from sensor telemetry in the UI.

## Working method
- Read docs/06_IMPLEMENTATION_PLAN.md and STATUS.md before work.
- Implement one vertical slice at a time; keep OpenAPI and `contracts/` aligned.
- Add tests for every new endpoint, parsing edge, schema check, and safety boundary.
- Run `python -m pytest backend/tests -q`; run frontend build; report actual command outputs.
- Maintain `.env.example`; no real credentials, attack binaries, trained files, or PCAP containing personal data in Git.
- Use typed Python/Pydantic and TypeScript. Run formatters and dependency audit on new code.
- Keep API errors explicit, timestamps UTC, stable IDs, case-to-event provenance, and model version in predictions.
- Update STATUS.md after each completed phase; list blockers and assumptions.

## First implementation tasks
1. Confirm current APIs and smoke tests.
2. Create Alembic migrations and constraints.
3. Add a `ModelBundle` manifest validator and disabled/default adapter.
4. Receive verified model artifacts from the user, document exact feature contract and preprocessing fidelity.
5. Add Zeek `conn.log` normalization and Suricata EVE tailer integration with authenticated ingestion.
6. Integrate frozen inference + calibration + explicit abstention. Then performance benchmark.
7. Add async explanation workers, SIEM exports, experiment harness, and proper frontend workflows.
