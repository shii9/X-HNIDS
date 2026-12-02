# Level 10 — Network Intelligence and Threat Visualization

## Status

Phase 1 is operational in the dashboard: a bounded, read-only topology projection is derived from verified non-fixture flow records, with selectable edges and a tabular evidence alternative. Threat correlation, streaming recovery, and model overlays remain gated work for later phases.

## Purpose

Level 10 turns existing X-HNIDS evidence into coordinated visual investigation tools. It is a derived read/projection layer over Levels 1–9, not a new traffic sensor or detection engine.

The six target views are being delivered in phases:

| Module | View | Analyst purpose |
|---|---|---|
| 10.1 | Network topology | Map observed IP/host entities and their real connections |
| 10.2 | Traffic flow | Show direction, volume, protocol, source, and top talkers |
| 10.3 | Threat investigation graph | Connect alerts, flows, DNS evidence, cases, and reviewed findings |
| 10.4 | Attack/evidence timeline | Reconstruct the ordered sequence of observed and reviewed activity |
| 10.5 | Traffic heatmap | Compare hosts, ports, protocols, and time buckets |
| 10.6 | Live traffic and anomaly trends | Track measured changes in traffic and verified detection evidence |

These are six views of shared evidence contracts, not six independent monitoring systems.

## Evidence rules

1. Never invent attacker identity, hostname, device role, threat class, or relationship.
2. Every graph edge and investigation relationship must carry source evidence IDs.
3. Keep observed flows, Suricata signatures, model predictions, correlation results, and analyst verdicts visually and structurally separate.
4. An inferred/correlated relationship must state its rule and confidence; it must not be rendered as observed fact.
5. Synthetic/demo records must be visibly labeled and excluded from operational claims.
6. Graph filters and aggregates must be reproducible from the same stored records and time bounds.
7. Model overlays remain hidden until the corresponding Level 3–5 gates are verified.

## Graph-ready data requirements from now on

New telemetry, alert, case, and API work should preserve these fields where applicable:

- stable event, flow, source, sensor, alert, case, and review identifiers;
- normalized UTC timestamps plus original source timestamp when available;
- source and destination IP/port, protocol, direction, and byte/packet counts;
- source-native identity such as Zeek UID or Suricata flow/signature ID;
- provenance origin, capture/source ID, sensor ID, raw hash, and schema version;
- explicit entity type and scope so identical addresses from different sources are not merged silently;
- evidence links between alerts, flows, DNS records, cases, reviews, and verified predictions;
- sequence number/idempotency key for future streaming and reconnect recovery.

No write path should be changed only for visualization convenience if doing so weakens source fidelity.

## Planned architecture

Initial implementation should use the existing relational database and a bounded derived graph projection. A dedicated graph database is not required for the first vertical slice.

Planned destinations:

```text
backend/app/graph/
  router.py
  schemas.py
  projection.py
  repository.py
  streaming.py

frontend/src/features/network-intelligence/
  NetworkIntelligencePage.tsx
  TopologyGraph.tsx
  TrafficFlow.tsx
  ThreatEvidenceGraph.tsx
  AttackTimeline.tsx
  TrafficHeatmap.tsx
  TrafficTrends.tsx
```

Visualization libraries are implementation candidates, not locked dependencies. Before adoption, validate maintenance status, accessibility, bundle size, rendering limits, license, and compatibility with the current React/Vite stack. The existing chart library should be reused for ordinary time-series views where it meets the requirement.

The Phase 1 implementation lives in `frontend/src/DashboardApp.tsx` and uses accessible SVG plus the existing flow API. It deliberately avoids introducing a graph database or an unbounded client-side projection. The remaining views stay gated until their evidence contracts and recovery tests are implemented.

## Smallest implementable milestone

Open the **Network Intelligence** workspace, select a time range, display real communicating IP addresses as nodes and directional flow edges, then select an edge and inspect the exact stored flow evidence that created it.

Acceptance criteria:

- source/time filters are explicit;
- node and edge IDs are stable and scope-aware;
- every edge opens timestamp, endpoints, ports, protocol, byte counts, sensor/source, native event ID, and provenance;
- displayed node/edge totals reconcile with a database/API query;
- graph output is bounded and reports truncation/summarization;
- keyboard selection and a non-graph tabular alternative are available;
- no synthetic, signature, model, or analyst evidence is mislabeled as observed flow.

## Delivery phases and gates

1. PCAP topology — every edge traces to a real flow.
2. Traffic intelligence — all displayed aggregates match underlying records.
3. DNS/signature evidence — every security relationship has traceable evidence and a documented correlation rule.
4. Threat investigation — an analyst can reconstruct a case from saved evidence.
5. Live updates — state remains consistent after duplicate messages and disconnect/reconnect.
6. AI/simulation overlays — every prediction maps to an immutable verified inference record; simulation remains clearly isolated and labeled.

## Verification record

Future implementation must add projection unit tests, API contract tests, aggregate reconciliation tests, browser interaction/accessibility tests, performance budgets, streaming recovery tests, and sanitized evidence hashes under `evidence/level-10/`. Reference or demo tests from outside this repository do not satisfy the integrated Level 10 gate.
