# System Architecture — faithful research workflow plus operational extension

## Architectural correction
The original paper is an **offline research process** and must remain intact: 13-feature engineering, group-safe feature selection, three branches, group-safe OOF for **training**, CatBoost, calibration, benchmark evaluation, Permutation SHAP/repeated LIME/surrogate validation, robustness and analyst guidance. The live process consumes **the frozen models**; it does not recalculate OOF or refit preprocessing per request. The 'learning from attack' feedback route is offline, reviewed and manually approved. See editable `.mmd` files.

## Architecture levels
| Level | Stage | Principal plane |
|---|---|---|
| 1 | Data sources and traffic input | Online inputs / controlled lab |
| 2 | Traffic collection and observability | Online sensors |
| 3 | Feature integrity and preprocessing | Online/offline compatibility boundary |
| 4 | Three-branch hybrid detection engine | Offline train / frozen online inference |
| 5 | Fusion, calibration, decision, and evidence correlation | Offline OOF / frozen online decision |
| 6 | Explainability and robustness | Offline validation / asynchronous online explanation |
| 7 | Analyst operations and response support | SOC operations |
| 8 | Platform and integration services | Cross-cutting operational platform |
| 9 | Offline research, governance, and continuous improvement | Governed offline feedback |

The architectural data flow is Level 1→9. Safe construction also requires Level 9 artifact trust and approval controls before executing Levels 4–5. See `plans/LEVEL_BY_LEVEL_IMPLEMENTATION.md` for dependencies and exit gates.

## Online/offline dependency
1. Offline develops features and artifacts; feature schema and model hash stored immutably.
2. Runtime `FeatureGate` checks actual live record against compatible trained feature contract.
3. If parity passes, use **the entire frozen pipeline**, not individual model files with improvised preprocessing.
4. Suricata alerts are distinct independent evidence, correlated **after** stack output until joint retraining justified by labeled data.
5. Any alert can open a case, but only reviewed and approved cases enter candidate datasets; new models pass separate tests and promotion.

## Key data flows
- Raw packets are inspected by independently managed sensors; web backend does not require root or packet-interface access.
- Traffic/session telemetry and Suricata alert JSON land in separate event records with provenance and UTC timestamps.
- Flow joins use sensor + 5-tuple + event-time window, handling direction reversal and uncertainty.
- ML prediction logs model version, contract hash, class ordering, confidence and branch evidence.
- Distinguish observed alert vs analyst verdict vs experimental ground truth.

## Mermaid previews
See [`01_system_overview.mmd`](01_system_overview.mmd), [`02_offline_training.mmd`](02_offline_training.mmd), [`03_live_detection.mmd`](03_live_detection.mmd), and [`04_level_by_level.mmd`](04_level_by_level.mmd). Render in GitHub or VS Code Mermaid extension.
