# 06 — Level-by-Level Implementation Plan

## Authoritative execution model
The complete cold-start construction plan is `plans/LEVEL_BY_LEVEL_IMPLEMENTATION.md`; the executable task board is `tasks/CODEX_TASK_QUEUE.md`. Work begins at the first incomplete gate and does not skip a failed dependency.

Architecture flow:

`Level 1 Sources → Level 2 Collection → Level 3 Features → Level 4 Detection → Level 5 Fusion/Decision → Level 6 XAI/Robustness → Level 7 Analyst Operations → Level 8 Platform Integration → Level 9 Research/Governance → Level 10 Network Intelligence/Visualization`

Construction prerequisites are documented in ADR 0002:

- minimum collector authentication and limits before Level 2;
- Level 9A artifact trust/approval before Levels 4–5;
- a durable bounded job queue before Level 6;
- minimum identity/RBAC before mutable Level 7 workflows.

These prerequisites do not change the visible research/operations architecture. They prevent unsafe implementation order.

## Gate states
- `software_ready`: contracts, code, negative tests, and fixture/simulated evidence pass.
- `operationally_verified`: approved hardware, live sensors or labeled replay, and measured evidence pass.

Only `operationally_verified` permits a live/SPAN, sensor, inference, latency, or deployment claim.

## Level summary
| Step | Level | Required outcome |
|---|---|---|
| 1 | Data sources and traffic input | Authorized, hashed, provenance-preserving live/PCAP/lab source manifests |
| 2 | Traffic collection and observability | Authenticated Zeek/Suricata telemetry with health, drop, and dedupe evidence |
| 3 | Feature integrity and preprocessing | Exact formulas/order/transforms and measured train/live parity |
| 4 | Hybrid detection engine | Frozen DT+IF, XGB+RF+ET, and ResMLP+TabNet golden parity |
| 5 | Fusion, calibration, and decision | Correct online meta-layout, CatBoost, calibration, abstention, and evidence correlation |
| 6 | Explainability and robustness | Async Permutation SHAP, repeated LIME, surrogate fidelity, stability, and drift evidence |
| 7 | Analyst operations | Traceable alerts, investigations, cases, reviewed labels, roles, and audit |
| 8 | Platform integrations | Recoverable/authenticated services, storage, queues, SIEM, notifications, and deployment |
| 9 | Offline research and governance | Reproducible original training workflow, evaluation, registry, review loop, and rollback |
| 10 | Network intelligence and threat visualization | Evidence-linked topology, traffic flow, investigation relationships, timeline, heatmap, trends, and recoverable live updates |

## Current position
Foundation hardening is complete and Level 2 is operationally verified on this machine. Level 3 feature parity is the next active gate. Levels 4–6 remain fail-closed until the user supplies trusted trained artifacts, exact preprocessing/feature contracts, dependencies, class order, golden vectors, calibration, explanation evidence, and human approval. Levels 8–9 remain software-boundary/research-governance surfaces until production PostgreSQL, durable queues, RBAC, TLS/secrets, recovery, deployment evidence, and authoritative research artifacts are available. Level 10 now has a Phase 1 PCAP/live-flow-backed topology slice; threat correlation, streaming recovery, timelines, heatmaps, and model overlays remain separately gated.

## Definition of done
A task is Done only when implementation exists, success and failure tests pass, contracts/docs are aligned, security/research invariants are reviewed, and command output/evidence is recorded. A level requiring real hardware has separate software-ready and operational-verification records. Fixtures and screenshots are never proof of live intrusion detection.

## Required verification baseline

```text
python -m pytest backend/tests -q
python scripts/validate_structure.py
cd frontend && npm ci && npm run build && npm audit --audit-level=high
```

Add level-specific commands and sanitized evidence hashes to `STATUS.md`. Keep raw environment evidence under ignored `evidence/` storage.

## External blockers
- Trusted model/preprocessor/calibration artifacts and exact golden references are absent.
- Live/SPAN, Zeek/Suricata, Docker/PostgreSQL, isolated lab, and labeled PCAP operational evidence require suitable user hardware.
- Do not bypass these blockers with guessed mappings, synthetic metrics, or untrusted deserialization.
