# 02 — Technical Requirements Document (TRD)

## 1. System model
Three planes: **research plane** (training/validation/feature selection/OOF/calibration), **data plane** (sensor flow/signature ingest → inference → alerts), **control plane** (models, users, audit, experiment approvals, labels). Runtime artifacts are frozen and versioned. OOF is an offline construction method, never a runtime service.

## 2. Functional engineering requirements
| ID | Module | Contract / behavior |
|---|---|---|
| TRD-01 | Sensor ingestion | Capture Zeek conn records; ingest Suricata EVE `alert` event and raw metadata; preserving UTC sensor times |
| TRD-02 | Flow normalization | Map sensor-native into neutral `NormalizedFlow` with explicit measurement semantics; source/provenance included |
| TRD-03 | Feature parity | Versioned `FeatureContract` enumerating raw field, formula, unit, direction, window, dependency and availability; strict shape/version checks |
| TRD-04 | Runtime inference | Loads approved bundle: transforms, selected-feature order, trained branch models, branch mixers, CatBoost stack, calibration and class order |
| TRD-05 | Interpretable branch | DT and IF yield binary evidence, not fabricated 10-class probabilities |
| TRD-06 | ML branch | XGBoost, RF, ExtraTrees produce consistently ordered 10-class probability arrays |
| TRD-07 | DL branch | ResMLP and TabNet yield consistently ordered 10-class probabilities |
| TRD-08 | Fusion | Meta-feature layout identical to OOF training; mismatch is fatal; CatBoost followed by chosen temperature calibration |
| TRD-09 | Uncertainty | Keep class prediction, confidence, entropy, branch disagreement, optional abstain and novelty distinct |
| TRD-10 | Correlation | Signature evidence correlated by reliable flow/tuple/time keys, with linkage confidence; never trained-feature shortcut |
| TRD-11 | Case management | Alert lifecycle, analyst review, label provenance, immutable event references and audit logging |
| TRD-12 | Explanations | Async jobs with bounded worker concurrency, standardized feature attributions and explainer version; no alert request blocking |
| TRD-13 | Feedback | Only manually reviewed labels accepted to quarantine; retraining requires separate experiment and approval |
| TRD-14 | Deployment | Local Docker Compose first; privileged capture sensor kept isolated from API/UI |

## 3. Normalized data contracts
`NormalizedFlow`: `event_id`, `sensor_id`, `timestamp`, `flow_id`, `src_ip`, `src_port`, `dst_ip`, `dst_port`, `protocol`, `duration_s?`, `bytes_orig?`, `bytes_resp?`, `pkts_orig?`, `pkts_resp?`, `service?`, `origin` (`sensor|pcap|fixture`), `raw_ref?`, `schema_version`. Fields are **neutral**; they are not asserted equal to UNSW (`sbytes`,`sttl`, `ct_srv_dst`, etc.).

`ThreatEvidence`: `evidence_id`, `flow_id?`, `sensor_id`, `source` (`ml|suricata|anomaly|analyst`), `observed_at`, `classification?`, `confidence?`, `signature_id?`, `raw_ref`, `model_version?`. Unknown/missing does not mean zero.

`DetectionAlert`: `alert_id`, `severity`, `status`, `title`, `source_type`, `first_seen`, `last_seen`, `model_version?`, `correlation_group?`, `evidence_refs[]`, `simulation_run_id?`, `origin`, `review_status`. Cross-flow sensor joins require time tolerance and direction mapping; correlation uncertainty shown.

`ReviewedLabel`: `case_id`, `event_ids[]`, `label`, `reviewer`, `reviewed_at`, `evidence_ref`, `confidence`, `dataset_eligibility`, `approval_state`. Analysts can mark insufficient evidence; never force a class.

## 4. Research reproducibility requirements
- Preserve official train/test split: 175,341 / 82,332. No tuning on final test labels.
- 13 deterministic row-wise flow features must be copied from source formulas and have property-based tests. If formulas absent, do not invent them.
- Fold-local imputation, clipping, encoding, scaling and weighting; never fit on hold-out.
- Duplicate/group-aware nested CV for selection, OOF, tuning; feature consensus ANOVA+MI+RF+XGB-SHAP.
- Three branches and CatBoost stack fixed by versioned config, calibrated on held-out development data.
- Report benchmark vs live results separately. Published abstract's 98.83% inconsistent with locked-test 77.31%; resolve lineage before making accuracy claims.
- Historical locked test has already been reported: new architecture tuning requires separate fresh holdout/temporal lab data for unbiased confirmation.

## 5. Nonfunctional requirements (targets, not measured)
| Dimension | Target / verification |
|---|---|
| Event integrity | UTC timestamps, unique IDs, raw hash, provenance, input schema version |
| Sensor correctness | Document source NIC/mirror mode and display packet loss/drops |
| Availability | Heartbeats and actionable degraded states, retryable ingestion and backpressure |
| Latency | Record capture→flow emit, flow emit→inference, inference→alert; target p95 inference under 2s is provisional |
| Throughput | Establish flows/s capacity on lab hardware; report error/drops under load |
| Privacy | Minimal payload retention; redact/export-control IPs and personal information where appropriate |
| Security | Localhost-only MVP, then OIDC/RBAC/TLS, dedicated ingest credentials, input limits, secret rotation |
| Model safety | Approved signed/checksummed bundle and immutable version, explicit failure if mismatched |
| Interpretability | Attribute originals not one-hot indices; explanations reference model version + input snapshot |
| Observability | Trace IDs, logs, metrics, health, dead-letter/failures counters |
| Reproducibility | Seeded experiments, configs, package lockfiles, hash of artifacts and data splits |
| Testability | Unit, integration, schema, E2E, lab replay, adversarial perturbation, deployment smoke |

## 6. Inference behavior / failure modes
1. Parse and validate record; reject malformed input with reason.
2. Resolve model version and feature contract. If unavailable/mismatched, record flow and return `model_not_configured` / `feature_incompatible`; **do not invent a class**.
3. Transform with frozen pipeline and all branch models; CatBoost predicts meta features; fixed calibration; compute confidence and uncertainty.
4. Mark `known`, `suspicious`, or `abstain` according to development-calibrated policy. `unknown` is an escalation/novelty label, not a class trained from UNSW.
5. Correlate Suricata separately and deduplicate events. Record provenance and lineage for any severity assignment.
6. Produce alert; queue XAI for eligible alerts; analyst can attach case and disposition.
7. On failure, emit degraded/service issue with deterministic recovery; no silent `Normal` fallback.

## 7. Threats and mitigations
Traffic poisoning, feature extraction mismatch, model artifact RCE, untrusted uploads, false-alarm flooding, leaked capture payloads, ingest spoofing, sensor clock drift, explanation misuse, and accidental attack simulation outside laboratory are covered by [Threat Model](security/THREAT_MODEL.md). Hard isolation and approval controls are prerequisites for actual attack-simulation execution.

## 8. Backend boundary
FastAPI + Pydantic + SQLAlchemy; local SQLite for development, PostgreSQL for multi-user Compose; Redis Streams optional next milestone. Model worker separate from API, explanations separate queue. One-process local MVP is intentionally limited and must not be mistaken for production architecture.

## 9. Dependencies
Python 3.11+, Node 20+, PostgreSQL 16-class image example, Zeek, Suricata, NFStream subject to host/network setup. Pin exact versions and model runtime dependencies once user supplies artifacts. No requirement to use all tools at once.
