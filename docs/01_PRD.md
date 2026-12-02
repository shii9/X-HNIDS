# 01 — Product Requirements Document (PRD)
**Product:** X-HNIDS · **Version:** 1.0 specification · **Target:** Research-grade NIDS with defensible SOC demonstration

## 1. Executive summary
X-HNIDS transforms an existing explainable, three-branch UNSW-NB15 research workflow into a reproducible network telemetry, intrusion-detection and SOC review platform. Offline dataset science remains separate from runtime traffic capture and alerting. The product supports validated PCAP replay, isolated lab scenarios, analyst review, and controlled model updates. The software is **NIDS (passive)**; it does not promise attack prevention.

## 2. Problem and opportunity
Dataset-only results do not establish live security efficacy. Key obstacles: incompatible Zeek/UNSW feature definitions; limited real-time latency evidence; class confusion and minority attack failure; high locked-test false alarm rate; costly per-event explanations; lack of case provenance and controlled feedback. A usable system must surface uncertainties rather than presenting all ML outputs as trusted incidents.

## 3. Research baseline and constraints
Source paper uses official UNSW-NB15 development (175,341) and locked test (82,332), 10 target classes (Normal + nine attacks), 13 additional row-wise features, top-25 consensus selection, branches DT+IF, XGBoost+RF+ExtraTrees, ResMLP+TabNet, CatBoost OOF stacking, calibration, SHAP/LIME/surrogate and robustness. Abstract mentions 98.83%; locked-test results report accuracy 77.31%, Macro-F1 0.5377, balanced accuracy 58.99%, FAR 23.91%. Treat inconsistencies as an explicit research issue; do not use 98.83% as a live system claim.

## 4. Users and main jobs
| User | Job-to-be-done | Key UX |
|---|---|---|
| SOC analyst L1 | Review alerts and distinguish likely threats from uncertain noise | Alert queue, filters, evidence, triage and disposition |
| SOC analyst L2 / detection engineer | Correlate events and document investigation | Timeline, raw event provenance, case notes, false-positive analysis |
| ML researcher | Reproduce models, compare ablations and calibrations | Registry, reproducible runs, leak-safe evaluation reports |
| Lab operator | Run isolated reproducible traffic scenarios | Target allowlist, replay controls, ground truth report |
| System administrator | Assess service health and safely deploy versions | Sensor status, capacity, failure modes, rollback, audit |

## 5. Product outcomes
- Grounded real-time and replay alerting with event provenance and accurate severity semantics.
- Reproducible offline research that does not leak final-test labels into development.
- Detect known benchmark families when feature-valid models support them, and flag uncertainty as such.
- Make evidence and explanations inspectable, with high priority on minimizing alert noise.
- Demonstrate detection via **captured, independently labeled traffic**, not predetermined alerts.

## 6. Scope, priorities and acceptance
| ID | Priority | Requirement | Acceptance criterion |
|---|---|---|---|
| PRD-01 | P0 | Offline/live architectural separation | All training/OOF/calibration code inaccessible from runtime request path |
| PRD-02 | P0 | Feature contract/version validation | Schema mismatch raises explicit error or skips inference; no silent substitution |
| PRD-03 | P0 | Import normalized network flow events | Invalid flows rejected; valid ones timestamped with source provenance |
| PRD-04 | P0 | Receive Suricata EVE events | Alert type produces an independent signature alert, preserving `signature_id`, raw event hash and source |
| PRD-05 | P0 | Model readiness state | Without approved artifacts UI/API clearly show `model_not_configured` |
| PRD-06 | P0 | Analyst alert queue/cases | Analyst can triage, create case, add verdict and preserve audit history |
| PRD-07 | P0 | Safety of lab tools | No command execution on public or non-allowlisted targets; fixture replays labeled |
| PRD-08 | P1 | Integrated frozen three-branch inference | Feature parity tested, class order verified, meta-learner and calibration reproducible |
| PRD-09 | P1 | Evidence correlation | Signature, anomaly, ML, and time context separately visible and linked |
| PRD-10 | P1 | Calibrated uncertainty and abstention | Thresholds set from development validation and recorded per version |
| PRD-11 | P1 | Explainability jobs | SHAP, repeated LIME, surrogate stored asynchronously with timing and validation status |
| PRD-12 | P1 | Controlled lab simulation | Fixture/PCAP test labeled ground truth; observed detector output compared to expected behavior |
| PRD-13 | P1 | Model governance | Registry, shadow evaluation, approval and rollback with audit trail |
| PRD-14 | P1 | Research reporting | F1/macro, balanced accuracy, per-class confusion, false alarms/hour and p95 latency |
| PRD-15 | P2 | Wazuh export / correlation | Schema-preserving forwarding to SIEM and acknowledgement/error monitoring |
| PRD-16 | P2 | Analyst usability study | Time-to-triage and correctness measured in controlled blind study |

## 7. Main user journeys
**Detection:** network input → sensors → schema validation → frozen inference if compatible → independent Suricata event correlation → alert and optional async XAI → analyst decision → case record.

**Simulation:** isolated target selection → approval and bounded scenario → telemetry capture + ground-truth file → detection matching → latency, missed detection and false-positive report. Fixture-only simulation must be visually marked as synthetic, not live attack detection.

**Model improvement:** reviewed cases → quarantine and label QA → duplicate/session/time-safe separation → retraining → candidate comparison on fresh temporal/cross-domain holdout → manual sign-off → shadow run → promotion/rollback. No automatic model promotion.

## 8. Non-goals
- Production IPS/blocking, automatic remediation, hands-off retraining, unrestricted offensive tool execution.
- Guaranteed zero-day recognition, 100% detection accuracy, or universal feature equivalence.
- Claiming exact real-time multiclass inference on partial flows with models trained only on completed flows.
- Confusing benchmark taxonomy with guaranteed MITRE ATT&CK technique classification.

## 9. Success measures and launch gates
These are **goals, not achieved results**. P0: reproducible API flow and signature event import, correct provenance, functional case review, zero synthetic-to-live presentation confusion, security smoke tests. P1: validated model feature parity, full dataset/ablation audit, flow-to-alert traceability, measured precision/recall/FAR on lab traffic, p95 detection latency report, measured packet-loss and queue-depth. Before external deployment: API authentication, TLS, data retention/privacy review, sensor authorization and load tests.

## 10. Dependencies and open decisions
- User provides trained model bundle + immutable preprocessing, 25 selected feature names/order, 13 formulas, label mapping, calibration object, runtime versions and input fixture.
- Whether benchmark-feature parity is feasible determines reuse vs separate live model training.
- Hardware NIC mirroring, legal authorization, available GPU, retention policy and operational alert thresholds require lab owner decisions.
- Severity policy must be calibrated/validated; model confidence alone is not risk/severity.
