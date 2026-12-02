# ADR 0002 — Architectural Flow vs Construction Dependencies

## Status
Accepted — 2026-10-26

## Context
The visible X-HNIDS architecture flows from Level 1 traffic sources through Level 9 offline governance. A literal implementation of Levels 1 through 9 would attempt to load and execute models at Levels 4–5 before the trust, lineage, approval, and rollback controls shown at Level 9 exist. Earlier levels also require minimum authentication, durable-job, and identity services that are hardened fully at Level 8.

## Decision
Keep Levels 1→9 as the user-facing data and responsibility flow. Use explicit construction prerequisites:

1. Minimum sensor authentication and request limits before external Level 2 ingestion.
2. Level 9A artifact trust, lineage, golden-vector, approval, and rollback controls before Levels 4–5.
3. A minimum durable bounded job queue before Level 6 XAI.
4. Minimum identity/RBAC before mutable Level 7 analyst workflows.
5. Level 8 owns production hardening and scaling of those prerequisites, not their first introduction.

Hardware-dependent levels expose separate `software_ready` and `operationally_verified` gates. Dependent software may proceed from `software_ready`, but operational claims require the second gate.

## Alternatives considered
- **Strict numeric construction order:** rejected because it would execute untrusted models and expose unauthenticated collectors before their safety controls.
- **Move governance and platform to Levels 0–1:** rejected because it would distort the research/operations architecture supplied for the thesis.
- **Treat all platform work as a parallel stream:** rejected because dependencies and completion ownership would remain ambiguous.

## Consequences
- The diagram remains understandable as Levels 1–9.
- The construction plan includes prerequisite gates and one authoritative owner for each task.
- Level 9A does not replace the complete Level 9 reproducible training and continuous-improvement workflow.
- Status reports must distinguish software readiness from operational verification.
