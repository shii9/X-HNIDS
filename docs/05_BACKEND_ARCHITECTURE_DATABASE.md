# 05 — Backend Architecture & Database Schema

## 1. Backend service boundaries
- **Sensor adapters** ingest Zeek/NFStream and Suricata EVE. Verify identity and provenance before accepting live traffic.
- **Event normalizer** validates timestamps and network tuples, stores exact raw reference and canonical fields, never coerces missing values to zero.
- **Feature contract service** enforces user-provided UNSW-compatible feature order, formulas, units, dependency and availability timing; a mismatch disables ML scoring.
- **Model runtime** loads a vetted, pinned bundle; executes frozen preprocessing, branch inference, pre-trained fusion and calibration; emits model provenance and uncertainty.
- **Evidence correlation** correlates signature results, flows, novelty and temporal context by explicit matching rules; does not modify CatBoost input unless retrained.
- **Alert/case service** persists detections, lifecycle, analyst annotation, reviewed labels and immutable audit records.
- **Async XAI service** generates on-demand/bounded explanations for a snapshot with exact model version.
- **Experiment service** manages lab-only replay and truth matching; cannot execute arbitrary commands.
- **Governance service** handles offline retraining, registry approvals, shadow runs and rollback.
- **Integration service** emits normalized alerts to Wazuh or other SIEM once configured.

### Deployment topology
MVP: API + database + React in Docker Compose; a single API process, no direct sniffing or model. Next: separate sensor VM, Redis stream, inference process, XAI worker, metrics and auth gateway. Deployment diagrams live in `docs/architecture`.

## 2. Data entities and relationships
```mermaid
erDiagram
  SENSOR ||--o{ FLOW : observes
  SENSOR ||--o{ ALERT : reports
  FLOW |o--o{ ALERT : supports
  ALERT ||--o{ CASE_ALERT : linked
  CASE ||--o{ CASE_ALERT : contains
  CASE ||--o{ REVIEWED_LABEL : reviewed
  CASE ||--o{ AUDIT_EVENT : tracked
  SIMULATION_RUN |o--o{ ALERT : correlates
  MODEL_VERSION |o--o{ ALERT : inferred_by
```
Core tables in MVP: `sensors`, `flows`, `alerts`, `cases`, `case_alerts`, `reviewed_labels`, `audit_events`, `simulation_runs`, `model_versions`. See `database/schema.sql` (PostgreSQL reference), `backend/app/db.py` (runtime ORM), and `backend/alembic/versions/` (authoritative migration history). Application startup does not create tables directly.

## 3. Column-level logical schema
| Table | Primary / important fields | Constraints |
|---|---|---|
| sensors | `id`, `name`, `kind`, `last_seen`, `status` | Unique id, status enum |
| flows | `id`, `event_id`, `sensor_id`, `ts`, `src_ip`, `dst_ip`, `src_port`, `dst_port`, `protocol`, `origin`, `raw_hash`, `schema_version` | Unique event_id, IP and port parsing, nullable feature fields |
| alerts | `id`, `sensor_id`, `flow_id?`, `source_type`, `signature_id?`, `title`, `severity`, `status`, `origin`, `model_version?`, `event_time`, `created_at`, `raw_hash` | source_type explicit; no fabricated model result |
| cases | `id`, `title`, `status`, `priority`, `owner?`, `created_at`, `updated_at` | status lifecycle guard |
| case_alerts | `case_id`, `alert_id` | Unique pair, foreign keys |
| reviewed_labels | `id`, `case_id`, `label`, `reviewer`, `notes`, `reviewed_at`, `approved_for_dataset` | Review does not mean production re-training |
| audit_events | `id`, `entity_type`, `entity_id`, `action`, `actor`, `at`, `details_json` | Append-only at application layer |
| simulation_runs | `id`, `scenario_id`, `mode`, `allowed_target`, `started`, `status`, `ground_truth_ref` | Approved isolated targets only |
| model_versions | `id`, `name`, `version`, `status`, `sha256`, `contract_hash`, `class_order_json`, `approved_by?` | Unique model identity/version; immutable checksum |

**Future production DB additions:** partitioned time-series tables, evidence-store URIs, `xai_jobs`, `model_predictions`, `sensor_health_events`, `correlation_edges`, `ingest_dead_letter`, `retention_policies`, `api_identities`, `notification_deliveries`, `training_dataset_versions`. Keep raw PCAP outside RDBMS with hash URI and appropriate access controls.

## 4. API contract (v1)
| Method | Endpoint | Body / behavior | MVP status |
|---|---|---|---|
| GET | `/api/v1/health` | readiness and model capability state | Implemented |
| GET | `/api/v1/stats` | flow, alert and case counts; origin visibility | Implemented |
| POST | `/api/v1/flows` | `NormalizedFlow` input, acknowledged/no fake inference | Implemented |
| POST | `/api/v1/suricata` | one EVE JSON object; stores `event_type=alert` | Implemented |
| GET | `/api/v1/alerts` | recent alerts, origin and source distinguish | Implemented |
| POST | `/api/v1/cases` | new case tied to optional alert | Implemented |
| GET | `/api/v1/cases` | list review cases | Implemented |
| PATCH | `/api/v1/cases/{id}` | status and owner updates | Implemented |
| POST | `/api/v1/cases/{id}/labels` | human review verdict, never training | Implemented |
| GET | `/api/v1/models/active` | readiness & artifact limitations | Planned |
| POST | `/api/v1/replays` | authenticated scoped replay job | Planned |
| GET | `/api/v1/explanations/{alert_id}` | async explanation object | Planned |
| GET | `/api/v1/sensors/health` | health/drop counters | Planned |
| WS | `/api/v1/ws/alerts` | streaming push across workers | Planned |

Error shape target: `{ "error": "feature_incompatible", "message": "...", "trace_id": "..." }`. API time UTC ISO-8601. OpenAPI is generated by FastAPI `/docs` for implemented endpoints.

## 5. Event ordering and correlation
Flow/event `event_time` is the sensor time; `received_at` is server time. Dedup key from source-native UID + sensor_id where available, or content hash + bounded capture session. Suricata/Zeek correlation should consider normalized tuple, direction reversal, timing tolerance and protocol; ambiguous join preserves multiple evidence candidates with uncertainty (do not assert one-to-one match). Retain raw event hash and provenance per association.

## 6. DB and retention policy
Local SQLite is acceptable for single-user tests; PostgreSQL for concurrent services. Define organization retention: aggregate flow metadata e.g. policy-driven days; alert and audit longer subject to privacy review; PCAP encrypted and expires by policy. Backups and restoration tests required before production. Sensitive data never emitted to debug logs by default.

## 7. Security boundary
Current starter has **no authentication**, intended only for localhost and test. External deployment demands OIDC, RBAC, signed sensor credentials, TLS/mTLS or trusted VPN, CSRF/CORS hardening, ingestion rate limits, bounded payload sizes, uploaded PCAP scanning, secret management, append-only audit semantics and object-store access policies. Privileged network packet capture must live outside web/API containers.

## 8. Scale roadmap
Single process → API queue (Redis Streams) → idempotent collectors → autoscaled inference workers → separate XAI workers → durable events → metrics/export workers. Measure throughput/latency before adopting Kafka or Kubernetes. Persistent multi-worker fan-out requires broker, not in-memory WebSocket broadcast.
