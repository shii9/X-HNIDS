# X-HNIDS Level-by-Level Construction Plan

## Objective
Implement the original nine-level architecture in measurable increments, then add Level 10 as a derived network-intelligence and threat-visualization layer. Preserve the offline research workflow, keep live inference frozen until its gates pass, and prevent unreviewed production events from entering training.

## Execution mode
This copied project has no Git metadata, so work is performed directly in place. Each level is a delivery step with tests, evidence, a status update, and a rollback note. A later level may be prepared, but it cannot be declared complete until all required predecessor gates pass.

## Non-negotiable invariants
1. OOF prediction generation and fitting happen offline only.
2. Live requests never fit preprocessors, select features, calibrate, or retrain.
3. Zeek/NFStream fields are not treated as UNSW-NB15 equivalents without measured parity.
4. Suricata remains independent signature evidence unless a separately trained model contract says otherwise.
5. Unknown or low-confidence results are uncertainty states, not proof of a novel exploit.
6. Only reviewed, provenance-linked records may become offline dataset candidates.
7. Model promotion is human-approved and rollback-ready.
8. Lab execution is allowlisted and isolated; no public target or arbitrary-command execution.
9. Level 10 visualizations are projections of stored evidence. They never invent hosts, attacker identities, relationships, classifications, or model output.

## Dependency graph

```text
Foundation (implemented starter hardening)
  └─ Level 1 Sources
      └─ Platform prerequisite A: sensor auth + request limits
          └─ Level 2 Collection
              └─ Level 3 Feature Integrity
                  ├─ Level 9A Governance prerequisite: trusted artifacts + lineage
                  └─ Level 4 Hybrid Detection
                      └─ Level 5 Fusion and Decision
                          ├─ Platform prerequisite B: durable bounded job queue
                          │   └─ Level 6 Explainability and Robustness
                          └─ Level 7 basic Analyst Operations
                              └─ Level 6 explanation integration
                                  └─ Level 7 final gate
                                      └─ Level 8 Platform Integrations
                                          └─ Level 9B Continuous Improvement
```

Level 9 is architecturally the feedback destination, but its artifact trust and approval controls (`Level 9A`) are prerequisites for safely executing Levels 4–5. This is a gate, not a relocation of the research workflow.

## Gate semantics
Hardware-dependent levels have two states:

- `software_ready`: contracts, implementation, negative tests, and simulated/fixture evidence pass. This permits dependent software work.
- `operationally_verified`: approved hardware/sensors and real or labeled replay evidence pass. Only this state permits operational claims.

No level involving live/SPAN, PCAP replay, sensors, inference, or deployment is called operational merely because its software-ready gate passes.

## Construction contract matrix

| Level | Primary inputs | Main files/modules | Required verification | Evidence record |
|---|---|---|---|---|
| 1 | Source authorization, fixture/PCAP/lab metadata | `contracts/`, `lab/scenarios/`, source provenance service/tests | `python -m pytest backend/tests -q -k source` | `evidence/level-1/` outside Git; summary in `STATUS.md` |
| 2 | Level 1 source IDs, Zeek/Suricata records | sensor adapters, ingest API, health/dead-letter tables | parser/auth/dedupe tests plus approved PCAP sensor run | `evidence/level-2/` + counters in report |
| 3 | Normalized flows, exact research contract | feature-contract service, extractor/parity tests | golden feature vectors and side-by-side PCAP parity | `evidence/level-3/feature-parity.json` |
| 4 | Approved bundle and Level 3 contract | model runtime, branch adapters/tests | golden branch probabilities, shapes, classes, failure tests | `evidence/level-4/branch-parity.json` |
| 5 | Frozen branch outputs and meta-feature layout | fusion/calibration/decision/correlation services | golden final predictions, no-fit online test, latency benchmark | `evidence/level-5/decision-parity.json` |
| 6 | Immutable Level 5 snapshots and durable queue | XAI worker, robustness harness, explanation store | async isolation, timeout, stability, fidelity tests | `evidence/level-6/xai-robustness.json` |
| 7 | Decisions, evidence, explanations, identities | alert/case API and React SOC workflows | API tests, role tests, frontend build, analyst journeys | `evidence/level-7/analyst-journeys.md` |
| 8 | Completed service contracts | queue/storage/export/deployment/observability | auth/load/recovery/backup/export tests; `npm audit` | `evidence/level-8/platform-validation.md` |
| 9 | Official datasets, reviewed candidates, locked design | offline pipelines, experiment harness, registry | leakage audit, locked test, ablations, shadow/rollback drill | `evidence/level-9/reproducibility-report.md` |
| 10 | Provenance-linked flows, alerts, DNS, cases, and verified predictions | graph projection/API/streaming services and network-intelligence React views | projection accuracy, evidence lineage, bounded rendering, reconnect/replay, accessibility | `evidence/level-10/visualization-validation.md` |

`evidence/` is intentionally ignored by Git because it may contain environment-specific or sensitive validation material. Only sanitized summaries and hashes belong in the repository.

## Unified Levels 1–6 integration contract

`GET /api/v1/pipeline/status` evaluates Levels 1–6 from one database and readiness snapshot. Each stage reports `operational` separately from `downstream_ready`: this permits Levels 1–3 to truthfully process neutral live telemetry while preventing benchmark-incompatible features from enabling Level 4. The same dependency state is then propagated through Level 5 decision fusion and Level 6 explainability. Five explicit handoff records cover L1→L2, L2→L3, L3→L4, L4→L5, and L5→L6. The System Readiness page consumes this contract directly and contains no static completion claims.

## Current baseline

- Direct-mode repository; no `.git` directory.
- Alembic schema migration, API starter, React starter, strict bundle manifest validation, checksum verification, fixtures, case review, and audit records exist.
- Level 2 is operationally verified on this machine. Level 3's neutral-live contract, validation service, API, and tests are software-ready; exact benchmark parity is fail-closed because its authoritative formulas, preprocessing artifacts, and golden vectors were not supplied. Trusted trained bundles, frozen inference, XAI workers, governed retraining, and integrated Level 10 graph views do not yet exist.

---

## Step 1 — Level 1: Data Sources and Traffic Input

### Context
Establish explicit, provenance-preserving inputs for live mirrored traffic, labeled PCAP replay, and isolated lab scenarios. This level describes and verifies sources; it does not yet claim successful sensor observation.

### Work
- `L1-001`: Define source/capture/scenario manifests with stable IDs, origin, owner, authorization, clock, hash, and retention fields.
- `L1-002`: Require every fixture, PCAP, and live source to reference a registered provenance record.
- `L1-003`: Validate PCAP metadata and hashes without parsing untrusted payloads in the API process.
- `L1-004`: Enforce lab subnet/target allowlists and command-free scenario definitions.
- `L1-005`: Record a hardware evidence checklist for SPAN visibility, isolation, and UTC synchronization.

### Verification
- Contract tests reject unknown origins, missing provenance, path traversal, public lab targets, and hash mismatch.
- Fixture, PCAP-manifest, and lab-scenario positive tests pass.
- A human-supplied hardware record is required before live/SPAN is marked verified.

### Exit gate
`software_ready`: all three source types have validated manifests and fixture/lab sources are visibly distinct. `operationally_verified`: live/SPAN and labeled PCAP evidence records also pass.

### Rollback
Disable the affected source registration, pin the previous source-contract version, and retain audit/provenance under the configured evidence retention path. Re-run the source contract tests after rollback.

---

## Step 2 — Level 2: Traffic Collection and Observability

### Context
Turn approved sources into independently attributable Zeek/NFStream telemetry and Suricata evidence.

### Work
- `SENSOR-001`: Parse Zeek `conn.log` JSON with sensor ID, UID, direction, units, and UTC tests.
- `SENSOR-002`: Add a bounded persistent Suricata EVE tailer preserving rule metadata and sensor identity.
- `PLATFORM-PRE-01`: Add minimum sensor authentication, payload limits, idempotency keys, drop counters, and sensor health before external collection.
- Preserve raw hashes and source-native IDs; never treat receipt as proof that a sensor is verified.

### Verification
- Parser edge cases, duplicates, malformed timestamps, oversized inputs, and replay behavior are tested.
- A known PCAP produces attributable Zeek and Suricata records when the external sensor environment is available.

### Exit gate
`software_ready`: parsers/auth/dedupe/health tests pass. `operationally_verified`: normalized events from an approved source remain traceable, observed event loss is recorded against a hardware-specific budget, and sensor evidence is not mislabeled as model output.

### Rollback
Stop the collector, drain or freeze the queue, preserve offsets/dead letters, pin the prior event schema, and verify replay does not duplicate accepted records.

---

## Step 3 — Level 3: Feature Integrity and Preprocessing

### Context
Create the strict compatibility boundary between observed telemetry and the original research feature contract.

### Work
- `MODEL-002`: Record exact selected-feature order, categorical maps, preprocessing, and all 13 formulas.
- `SENSOR-003`: Compare offline and live extraction over the same approved PCAP.
- Implement schema/type/range/missing/unit checks and dependency-aware feature recomputation.
- Maintain distinct `benchmark_compat` and `neutral_live` contracts where parity is unavailable.

### Verification
- Golden feature vectors match within documented tolerances.
- Missing or incompatible fields return `feature_incompatible`; they never become zero or Normal silently.

### Current implementation (2026-11-10)
- `neutral_live` v1 provides 8 deterministic operational features over complete normalized Level 2 flow counters, with explicit units and zero-denominator rules.
- `benchmark_compat` v1 is intentionally blocked and enumerates every missing authoritative research input. It produces no features or predictions.
- The status, validation, and recent-flow APIs expose contract hashes and compatibility results; the dashboard renders this state without claiming ML readiness.
- Seven focused tests cover contract validity/hash determinism, extraction, type/range/missing/finite failures, dependency failures, valid all-zero semantics, API behavior, and benchmark fail-closure.
- Level 2 Suricata flow start/end timestamps now produce normalized duration; the Level 3 API exposes compatible-only flow results and recent compatibility coverage. A live rotating segment verified real Suricata `sensor` records as `feature_ready` without changing the benchmark gate.
- `MODEL-002` and `SENSOR-003` remain open until exact source artifacts and same-PCAP golden outputs are supplied. This is the designed exit-gate behavior, not a fallback implementation.

### Exit gate
Feature parity evidence exists for the serving contract, or ML serving remains disabled with telemetry preserved.

### Rollback
Pin the previous contract version, disable scoring for the incompatible source/model pair, preserve raw telemetry, and rerun golden parity before re-enabling.

---

## Step 4 — Level 4: Hybrid Detection Engine

### Context
Load only trusted, approved artifacts for the three named branches: DT+IF, XGB+RF+ExtraTrees, and ResMLP+TabNet.

### Prerequisite gate (Level 9A)
`MODEL-001` artifact isolation/hash review, exact dependencies, at least 10 golden records, lineage, approval identity, and safe portable formats must pass.

### Work
- `MODEL-003`: Implement safe runtime loaders and branch consistency tests.
- Preserve label order and the binary-vs-multiclass semantics of each branch.
- Isolate runtime failures and record branch latency without inventing fallback predictions.

### Verification
- Golden branch outputs match reference probabilities and shapes.
- Unsafe formats, class-order mismatch, NaN/Inf, mutable transforms, and partial bundles hard-fail.

### Current implementation (2026-11-11)
- A fail-closed readiness endpoint and dashboard inventory the classical, ensemble, neural, and CatBoost fusion groups without deserializing artifacts.
- All eight required artifact identities, formats, lifecycle state, hashes, benchmark feature parity, golden-vector validation, calibration, human approval, and frozen-runtime gates are reported independently.
- Missing or invalid bundles remain `model_not_configured` or `model_bundle_invalid`; no placeholder prediction is generated. Actual branch execution remains blocked until approved artifacts and Level 3 benchmark parity are supplied.

### Exit gate
All three frozen branches reproduce approved references. No branch may be silently replaced.

### Rollback
Deactivate the bundle through the registry state/feature switch, restore the prior approved bundle if compatible, retain validation evidence, and rerun branch golden tests.

---

## Step 5 — Level 5: Fusion, Calibration, and Decision

### Context
Reconstruct the exact OOF-trained meta-feature layout for offline training and use full fitted branches for online inference.

### Current implementation (2026-11-18)
The software boundary is implemented and deliberately fail-closed. `GET /api/v1/decisions/status` publishes a typed `decision-fusion/1.0` readiness contract, eight activation gates, the eight decision fields, the three analyst display states, independent evidence sources, policy identity/lifecycle/artifact inventory, and live-request safety invariants. The `decision-policy/1.0` loader validates its JSON Schema, confines all four JSON artifacts to the policy bundle, verifies SHA-256 hashes, checks offline calibration and abstention metadata, requires all four independent correlation sources, requires ten golden decisions, binds the exact Level 4 manifest and meta-feature order, and requires approval evidence. Installing a valid policy cannot bypass Level 4 serving. The dashboard presents the same contract without manufacturing a current prediction. An append-only, SHA-256 content-addressed `decision-snapshot/1.0` store is available through reversible migration `20261118_0002`, with strict semantic validation, idempotent persistence, mutation rejection, read-only status/list/detail APIs, and no public write endpoint. Decision execution remains blocked while Level 4 serving and real approved policy artifacts are unavailable.

### Work
- `MODEL-004`: Verify group-safe OOF construction offline and fixed meta-feature ordering online.
- `MODEL-006`: Integrate CatBoost, calibration, confidence, abstention, and latency metrics.
- `SOC-001`: Correlate model, anomaly, Suricata, and context evidence without blending their meanings.
- Emit a structured decision contract with separate `predicted_class`, `confidence`, `novelty_evidence`, `abstained`, `abstention_reason`, `display_state` (`known_attack`, `suspicious`, or `unknown`), and correlated severity. Unknown is a display/uncertainty state and does not collapse the underlying abstention reason.

### Verification
- Golden final probabilities and decisions match reference output.
- Tests prove no OOF calculation or fitting occurs in live requests.
- Correlation ambiguity and direction reversal remain explicit.

### Exit gate
Every decision has model version, contract hash, branch evidence, calibration, uncertainty, and source provenance.

### Rollback
Return to the last approved bundle and calibration/threshold contract, or disable ML scoring while retaining independent signature evidence. Verify golden decisions after rollback.

---

## Step 6 — Level 6: Explainability and Robustness

### Context
Explain immutable prediction snapshots asynchronously and test stability rather than presenting explanations as certainty.

### Current implementation (2026-11-18)
The software boundary is implemented and deliberately fail-closed. `GET /api/v1/explanations/status` publishes a typed `explainability-readiness/1.0` contract with ten activation gates, three planned explainer methods, twelve immutable explanation fields, six durable job states, five robustness dimensions, and live-path safety invariants. The dashboard presents the same contract without manufacturing feature importance or robustness results. The immutable Level 5 snapshot-contract gate now passes against the real append-only store; the other nine gates remain blocked while approved decisions, the durable queue, approved explainer artifacts, validation thresholds, isolation measurements, and approval are unavailable.

### Work
- `PLATFORM-PRE-02`: Provide a minimum durable, bounded job queue before enabling XAI.
- `XAI-001`: Queue bounded Permutation SHAP, repeated LIME, and surrogate jobs outside inference.
- Recompute dependent engineered features during perturbation.
- Record fidelity, stability, latency, model/input snapshot, and failure state.
- Evaluate drift, uncertainty, minority-class errors, and low-confidence cases.

### Verification
- Ingestion latency is unaffected by XAI jobs.
- Tests cover timeouts, unavailable explainers, feature dependencies, and inconsistent explanations.

### Exit gate
Explanations are reproducible, caveated, linked to exact predictions, and never block detection. Hardware-specific XAI queue delay and inference p95 deltas must be recorded before operational verification.

### Rollback
Disable XAI workers independently, drain/freeze queued jobs, preserve predictions and partial job state, and mark explanations unavailable.

---

## Step 7 — Level 7: Analyst Operations and Response Support

### Context
Give analysts traceable alerts, evidence timelines, case workflow, reviewed verdicts, and bounded guidance.

### Current implementation (2026-11-18)
The evidence-driven core is operational and deliberately separated from unavailable upstream enrichment. `GET /api/v1/analyst/status` publishes the typed `analyst-operations/1.0` contract with eight gates, live case/evidence/verdict/audit inventory, upstream Level 5–6 state, four supported capabilities, and four safety invariants. Investigations expose search/time/status/priority filters, pagination, evidence-linked case details, assignment and lifecycle controls, reviewed verdict history, and append-only API audit history. Tests verify an end-to-end audited case journey and prove reviewed verdicts never approve training or trigger retraining. The dashboard shows the same state in Investigations and System Readiness. Full Level 7 remains gated until authenticated analyst/reviewer/approver RBAC exists and approved Level 5 decisions plus Level 6 explanations can be linked with their reliability caveats.

### Work
- Complete alert detail, filters, assignment, case timeline, audit view, and label-review form.
- Keep prediction, signature, correlated severity, ground truth, and analyst verdict separate.
- `PLATFORM-PRE-03`: Add the minimum identity/RBAC foundation for analyst, reviewer, and approver roles before enabling mutations.

### Verification
- End-to-end analyst journeys cover true positive, false positive, insufficient evidence, and abstention.
- Reviewed labels never trigger automatic training or deployment.

### Exit gate
The basic read-only/case gate may proceed after Level 5. The final Level 7 gate requires Level 6 explanations to be integrated with reliability caveats. Every alert and case is attributable, auditable, and usable without overstating evidence.

### Rollback
Disable mutations with an authorization feature switch, retain read-only evidence/audit access, and verify no queued label action is silently applied.

---

## Step 8 — Level 8: Platform and Integration Services

### Context
Harden API, storage, queues, exports, notifications, deployment, and observability around the completed detection workflow.

### Current implementation (2026-11-18)
The truthful software boundary is implemented. `GET /api/v1/platform/status` publishes the typed `platform-integration/1.0` contract with twelve production activation gates, Level 7 dependency state, six durable-delivery lifecycle states, eight explicit exit-budget fields, capabilities, and safety invariants. `GET /api/v1/platform/exports/wazuh/alerts/{alert_id}` renders a read-only `xhnids-wazuh-alert/1.0` preview that preserves the original alert's sensor, signature/model identity, severity, origin, timestamps, flow reference, and raw evidence hash while explicitly reporting `preview`, zero attempts, and no delivery timestamp. The dashboard exposes the same state in a dedicated Platform Services workspace and System Readiness. The production exit gate remains open: external SIEM delivery, durable tracking/retries, PostgreSQL backup/restore evidence, bounded queues, analyst RBAC, TLS/external secrets, deployment observability, non-privileged service isolation proof, and measured budgets are not available and are not manufactured.

### Work
- Harden and scale the Level 2 authentication/idempotency prerequisite; do not re-own its task IDs.
- Harden and scale the Level 6 durable queue and Level 7 identity/RBAC prerequisites.
- `SOC-002`: Schema-preserving Wazuh/SIEM export with delivery state.
- Add durable queues, separate inference/XAI workers, retention, backup/restore tests, TLS, secrets, and production deployment controls.

### Verification
- PostgreSQL migration, backup/restore, authentication, load, retry, queue recovery, and export tests pass.
- Production services run without privileged packet capture in the web/API containers.

### Exit gate
The platform is observable, recoverable, authenticated, and deployable on the specified hardware. Payload, throughput, p95/p99 latency, event-loss, recovery-time, retention, and restore-time budgets must be recorded before the gate closes; values may remain `TBD` only while the gate is open.

### Rollback
Use versioned contracts/configuration, forward-fix database migrations unless a tested downgrade is explicitly safe, durable queue draining, retained evidence, and a service-by-service post-rollback verification command.

---

## Step 9 — Level 9: Offline Research, Governance, and Continuous Improvement

### Context
Complete the original research workflow and the reviewed feedback loop. This level owns training and promotion; production alerts do not.

### Current implementation (2026-11-23)
The governance foundation is implemented and deliberately evidence-driven. `GET /api/v1/research/status` publishes the typed `research-governance/1.0` contract with twelve gates, reviewed-label quarantine counts, candidate lifecycle states, required artifacts, and safety invariants. `contracts/research_run.schema.json` defines the `research-run/1.0` manifest: dataset snapshot and hash, immutable group-safe locked-test split, code/config/feature hashes, metrics, holdout and error-analysis references, approval identity, and rollback evidence. The dashboard exposes the same state in Research Governance and System Readiness. Official UNSW lineage, exact 13 formulas and ordered features, reproducible branch/OOF/calibration training, benchmark reconciliation, independent holdout, security approval, and rollback-drill evidence are absent, so no scientific metric or promotion is claimed.

### Work
- `RESEARCH-000`: Verify official UNSW-NB15 partitions, dataset hashes, group identities, label map, and immutable lineage.
- `RESEARCH-004`: Implement deterministic 13-feature computation and fold-local impute/clip/scale/encode pipelines.
- `RESEARCH-005`: Implement and measure ANOVA, mutual information, RF importance, and XGBoost-SHAP feature-selection stability inside grouped development folds.
- `RESEARCH-006`: Train all three named branches and document branch mixing logic, seeds, dependencies, and class order.
- `RESEARCH-007`: Generate group-safe OOF meta-features, train CatBoost, and fit calibration only on held-out development data.
- `MODEL-005`: Reproduce the canonical benchmark and reconcile published metrics.
- `RESEARCH-001`: Branch/sensor ablations using a locked design.
- `RESEARCH-002`: Distribution shift, calibration, class failure, and operational metrics.
- `ML-001`: Quarantine reviewed labels; perform dedupe, QA, group splitting, candidate training, shadow tests, approval, and rollback.
- `RESEARCH-003`: Publish reproducibility artifacts, checksums, diagrams, evidence, and limitations.

### Verification
- Dataset lineage and splits are immutable and leakage-audited.
- Candidate promotion requires independent holdout results, security review, human approval, and rollback proof.
- Poisoned, unreviewed, duplicate, or provenance-incomplete records are rejected.

### Exit gate
A reproducible research report and an approved, rollback-tested lifecycle exist. No metric is claimed without an artifact.

### Rollback
Retire the candidate, restore the previous approved bundle/contract/deployment version, retain the failed evaluation and dataset lineage, run golden/shadow verification, and investigate without modifying source evidence.

---

## Step 10 — Level 10: Network Intelligence and Threat Visualization

### Context
Provide analysts with six coordinated visual views of the same trustworthy evidence: network topology, directional traffic flow, threat relationships, attack timeline, traffic heatmap, and live traffic/anomaly trends. Level 10 is a read-oriented projection and investigation layer; it does not replace collection, detection, case management, or research governance.

### Work
- `VIS-001`: Build a bounded graph projection from normalized flow records with stable node/edge IDs and source evidence references.
- `VIS-002`: Add time, source, protocol, sensor, and investigation filters shared across visualizations.
- `VIS-003`: Add topology and traffic-flow views with zoom, pan, keyboard-accessible selection, and evidence inspection.
- `VIS-004`: Correlate DNS and Suricata evidence using documented identifiers and explicit confidence/correlation rules.
- `VIS-005`: Add investigation relationships and an ordered evidence timeline linked to cases and analyst reviews.
- `VIS-006`: Add host/port/protocol heatmaps and traffic/detection trend charts from reproducible aggregates.
- `VIS-007`: Add authenticated, sequenced live updates with bounded memory, deduplication, reconnect recovery, and snapshot fallback.
- `VIS-008`: Display verified Level 3–5 model predictions only after their gates pass, visually separate from signature evidence and analyst-confirmed findings.

### Phased delivery
1. PCAP topology from existing normalized flows; every edge opens its original flow evidence.
2. Traffic intelligence: direction, volume, top talkers, Sankey-style flow, heatmaps, and trends.
3. DNS and signature evidence with traceable correlation.
4. Investigation graph, event timeline, case links, and evidence export.
5. Live graph updates with sequence recovery and sensor-health state.
6. Verified hybrid-AI and isolated-simulation overlays only after their prerequisite gates pass.

### Verification
- Every node, edge, aggregate, alert relationship, and timeline item traces to stored source evidence.
- Projection totals match database queries for the same source and time range.
- Duplicate events, direction reversal, IPv4/IPv6 normalization, missing byte counts, and cross-source identity are tested.
- Large graphs are bounded or progressively summarized; UI interaction remains responsive and keyboard usable.
- Streaming tests cover duplicate/out-of-order messages, disconnect/reconnect, missed-sequence recovery, and snapshot replacement.
- Visual encodings explicitly distinguish observed traffic, signature evidence, model prediction, and analyst verdict.

### Exit gate
Level 10 is complete only when all six views use real repository evidence, their aggregates reconcile with source records, clickable lineage works, accessibility/performance budgets pass, and live recovery is verified. A synthetic demo or reference-component test is never evidence of integrated completion.

### Rollback
Disable graph projection and streaming independently, retain the underlying immutable telemetry/cases, remove the Level 10 navigation feature switch, and confirm Levels 1–9 remain unaffected.

Detailed scope and graph-readiness rules are recorded in `docs/level-10-network-intelligence/README.md`.

---

## Parallel work rules
- Documentation and UI mockups may proceed early but cannot claim a level gate.
- Level 9A artifact auditing may run alongside Levels 1–3 after artifacts are supplied.
- Level 7 read-only/basic case UX may proceed after Level 5; its final explanation-integrated gate depends on Level 6.
- Level 8 observability/security can be added incrementally; its final gate follows Level 7.
- Level 10 phases 1–2 may begin from verified Level 2 evidence; investigation views depend on Level 7, live streaming hardening depends on Level 8, and model overlays depend on verified Levels 3–5.

## Anti-patterns
- Declaring a level complete from scaffolding, fixtures, screenshots, or unit tests alone.
- Loading untrusted pickle/joblib files to “inspect” them.
- Inventing UNSW feature mappings from similarly named Zeek fields.
- Computing OOF predictions during online inference.
- Feeding Suricata directly into CatBoost without retraining and a new contract.
- Treating alerts or simulations as ground truth without provenance and review.
- Performing automatic retraining/promotion from production detections.
- Building an arbitrary-command attack launcher or allowing public targets.

## Non-functional budget rule
Before any operational gate closes, store measured hardware-specific budgets for maximum request size, accepted parser throughput, event-loss/drop rate, API/inference p95 and p99, XAI queue delay, recovery time, retention duration, and backup restore time. Until benchmark hardware exists, each value is explicitly `TBD — gate open`, never assumed.

## Plan mutation protocol
When new evidence changes the plan: record the reason in `STATUS.md`; split or insert tasks without reusing completed IDs; update dependency and exit gates; rerun affected predecessor tests; and never retroactively mark an unverified claim complete.

## Per-level completion record
For each level, update `STATUS.md` with: completed task IDs, commands and outputs, evidence paths, unresolved risks, external blockers, and the next active task.
