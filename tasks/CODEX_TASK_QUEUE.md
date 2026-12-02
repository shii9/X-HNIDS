# Codex tasks — level-by-level execution board

## Working rule
Execute the first incomplete level gate in `plans/LEVEL_BY_LEVEL_IMPLEMENTATION.md`. A task is complete only when implementation, negative-path tests, documentation, and verification evidence exist. Partial scaffolding does not complete a level.

## Foundation — completed or cross-cutting
- [x] `ENG-001` Alembic migrations and DB constraints; clean SQLite upgrade/rollback verified (2026-10-26).
- [x] `GOV-001` Strict model manifest schema, artifact confinement, SHA-256 verification, and unsafe serialization rejection.
- [x] `BUILD-001` Backend tests, frontend production build, dependency audit, structure validation, and checksum refresh.
- [x] `PIPE-001` Unified Levels 1–6 readiness contract/API/UI with ordered dependency links, operational-versus-downstream semantics, live-machine evidence, and fail-closed integration tests (2026-11-18).

## ACTIVE — Level 1: Data Sources and Traffic Input
- [x] `L1-001` Add source/capture/scenario provenance contracts and stable IDs (2026-10-27).
- [x] `L1-002` Require flows and signature evidence to reference registered provenance (2026-10-27).
- [x] `L1-003` Validate PCAP metadata, hashes, capture clocks, and retention without parsing in the API process (2026-10-27).
- [x] `L1-004` Enforce isolated lab subnet/target allowlists and command-free scenario definitions (2026-10-27).
- [x] `L1-005` Record hardware evidence for SPAN visibility, isolation, and UTC synchronization (2026-10-27).
- [x] `LAB-001` Command-free approved PCAP replay with mandatory isolation/allowlist; operational verification consumes Level 2 observations (2026-10-27).

## ACTIVE — Level 2: Traffic Collection and Observability
- [x] `SENSOR-001` Zeek `conn.log` JSON adapter with identity, UID, time, tuple, direction, and unit tests (2026-10-27).
- [x] `SENSOR-002` Persistent bounded Suricata EVE tailer preserving source/rule metadata (software verified 2026-10-27).
- [x] `PLATFORM-PRE-01` Minimum collector security: keyed-digest bearer credentials, admin controls, limits, structured errors/request IDs, queue retry/idempotency, health, and nullable drop counters (single-process software verified 2026-10-27; distributed identity/mTLS remains `PLATFORM-003`).
- [x] `ENG-004` Verified provenance transitions; receipt creates/updates only `unverified` sensor records and never proves a sensor live/verified (2026-10-27).
- [x] `L2-OPS-001` Actual Zeek 8.0.10 run against the host capture with version, `conn.log` hash/counts, zero parser errors, and database ingest evidence (2026-10-28).
- [x] `L2-OPS-002` Actual Suricata 8.0.3 run against the same capture with rules/config hashes, EVE event-type counts, and database ingest evidence (2026-10-28).
- [x] `L2-OPS-003` Bounded `Ethernet 3` capture window: 406 packets received/captured, 0 capture drops; interface errors/discards snapshot retained (2026-10-28).

## Level 3: Feature Integrity and Preprocessing
- [ ] `MODEL-002` Exact selected-feature order, preprocessing, categorical mapping, and 13 formulas.
- [ ] `SENSOR-003` Side-by-side PCAP feature parity; no parity means no ML serving.
- [x] `FEATURE-001` Contract/type/range/unit/missing/dependency test matrix (software verified 2026-11-10).
- [x] `FEATURE-002` Separate fail-closed `benchmark_compat` and operational `neutral_live` contracts (2026-11-10).
- [x] `FEATURE-003` Preserve Suricata flow duration, expose compatible-only extraction and measured Level 2 coverage, and verify real sensor flow extraction end-to-end (2026-11-10).

## Level 4: Hybrid Detection Engine
- [ ] `MODEL-001` Inspect supplied model files in isolation; verify hashes, formats, dependencies, and lineage.
- [x] `MODEL-003P` Fail-closed Level 4 readiness API/UI with eight-artifact inventory and explicit hash, lifecycle, feature-parity, golden-vector, calibration, approval, and runtime gates (2026-11-11).
- [ ] `MODEL-003` Safe bundle runtime plus three-branch class/shape/golden-output consistency tests.
- [ ] `MODEL-003A` Prove DT+IF binary evidence cannot be treated as a 10-class map.

## Level 5: Fusion, Calibration, and Decision
- [x] `MODEL-004P` Fail-closed Level 5 readiness contract/API/UI with typed decision fields, eight activation gates, explicit analyst display states, and independent evidence semantics (2026-11-15).
- [x] `MODEL-004S` Immutable decision-snapshot foundation with reversible migration, strict semantic validation, content-addressed idempotency, append-only ORM enforcement, read-only APIs, and dashboard status (2026-11-18).
- [x] `MODEL-004C` Strict `decision-policy/1.0` bundle contract with confined JSON artifacts, SHA-256 validation, Level 4 manifest/meta-feature binding, offline calibration/abstention/correlation checks, ten golden decisions, approval evidence, API inventory, and bypass tests (2026-11-18).
- [ ] `MODEL-004` Rebuild offline group-safe OOF layout and verify fixed online meta-feature ordering.
- [ ] `MODEL-006` Approved frozen CatBoost inference, calibration, confidence, abstention, and latency.
- [ ] `SOC-001` Evidence correlation and traceable suppression without erasing false positives.

## Level 6: Explainability and Robustness
- [x] `XAI-000P` Fail-closed Level 6 readiness contract/API/UI with immutable result fields, three planned explainers, durable job states, robustness dimensions, ten activation gates, and explicit interpretation caveats (2026-11-18).
- [ ] `PLATFORM-PRE-02` Minimum durable bounded XAI job queue with retry, timeout, and recovery semantics.
- [ ] `XAI-001` Asynchronous Permutation SHAP/repeated LIME/surrogate jobs with immutable snapshots and bounded compute.
- [ ] `XAI-002` Dependent-feature perturbation, stability, drift, uncertainty, and error analysis.

## Level 7: Analyst Operations and Response Support
- [x] `L7-000P` Typed Level 7 readiness contract/API/UI separating the operational evidence-driven core from production identity and upstream enrichment gates (2026-11-18).
- [ ] `PLATFORM-PRE-03` Minimum analyst/reviewer/approver identity and RBAC before case mutations.
- [x] `ENG-005` Alert detail, linked cases, review form, timestamp/source filters, and audit timeline (2026-11-18).
- [ ] `SOC-003` Separate model score, signature evidence, severity, ground truth, and analyst verdict in UI/API.
- [ ] `SOC-004` Analyst/reviewer/approver RBAC and read-only failure mode.

## Level 8: Platform and Integration Services
- [x] `L8-000P` Typed Level 8 readiness contract/API/UI plus read-only schema-preserving Wazuh alert preview and explicit delivery-state contract (2026-11-18).
- [ ] `SOC-002` Wazuh/SIEM schema-preserving export and delivery metrics.
- [ ] `PLATFORM-001` Scale/harden the Level 6 durable queue and separate inference/XAI workers.
- [ ] `PLATFORM-002` PostgreSQL migration, backup/restore, retention, TLS/secrets, and load validation.
- [ ] `PLATFORM-003` Scale/harden Level 2 collector security and Level 7 identity; add notifications, reports, WebSocket fan-out, and deployment observability.

## Level 9: Offline Research, Governance, and Continuous Improvement
- [x] `L9-000P` Typed Level 9 research-governance readiness API/UI, strict reproducible-run manifest contract, lifecycle states, and fail-closed promotion controls (2026-11-23).
- [ ] `RESEARCH-000` Verify official partitions, dataset hashes, group identities, label map, and lineage.
- [ ] `RESEARCH-004` Deterministic 13-feature computation and fold-local preprocessing.
- [ ] `RESEARCH-005` Grouped-fold ANOVA/MI/RF/XGBoost-SHAP feature-selection stability.
- [ ] `RESEARCH-006` Train all three named branches and document mixing, seeds, dependencies, and class order.
- [ ] `RESEARCH-007` Group-safe OOF meta-features, CatBoost training, and held-out development calibration.
- [ ] `MODEL-005` Canonical benchmark verification and published-metric reconciliation.
- [ ] `ML-001` Reviewed-label quarantine, QA, manual promotion, shadow test, and rollback.
- [ ] `RESEARCH-001` Locked branch/sensor ablation design and execution.
- [ ] `RESEARCH-002` Distribution shift, calibration, class failure, and operational metrics.
- [ ] `RESEARCH-003` Reproducibility report, diagrams, evidence checksums, and limitations.
- [ ] `LAB-002` Independent scenario ground truth and detection/latency matching report consuming Levels 2 and 5 evidence.

## External blockers
- Trusted trained branch/CatBoost artifacts, exact feature contract, dependencies, and golden predictions have not been supplied.
- The supplied paper describes engineered-feature categories but omits the supplementary ordered 25-feature list, exact 13 formulas, frozen preprocessing values, and golden vectors required to complete `MODEL-002` and `SENSOR-003`; these are never guessed.
- SPAN coverage beyond this host, Docker/PostgreSQL, and isolated multi-VM lab evidence still require their target environments. Local `Ethernet 3` collection is operationally verified.

**Done means:** implementation, tests, specification update, security review, and evidence of actual behavior. Never mark a level complete solely because scaffolding exists.
- [x] `COLLECT-009` Derive Level 2 operational status from the active local packet sensor and completed Zeek/Suricata evidence; reject malformed captures as validation errors and quarantine them without deleting evidence (2026-11-15).
