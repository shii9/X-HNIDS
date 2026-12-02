-- PostgreSQL reference schema for X-HNIDS. Alembic is authoritative for migrations;
-- keep this readable reference aligned with backend/alembic/versions/.
CREATE TABLE IF NOT EXISTS sensors (
 id VARCHAR(80) PRIMARY KEY, name VARCHAR(120) NOT NULL, kind VARCHAR(40) NOT NULL,
 status VARCHAR(30) NOT NULL DEFAULT 'unknown', last_seen TIMESTAMPTZ
);
CREATE TABLE IF NOT EXISTS flows (
 id BIGSERIAL PRIMARY KEY, event_id VARCHAR(120) UNIQUE NOT NULL,
 sensor_id VARCHAR(80) NOT NULL REFERENCES sensors(id), ts TIMESTAMPTZ NOT NULL,
 flow_id VARCHAR(120), src_ip VARCHAR(45) NOT NULL, dst_ip VARCHAR(45) NOT NULL,
 src_port INTEGER NOT NULL CHECK(src_port BETWEEN 0 AND 65535),
 dst_port INTEGER NOT NULL CHECK(dst_port BETWEEN 0 AND 65535),
 protocol VARCHAR(20) NOT NULL, duration_s DOUBLE PRECISION,
 bytes_orig BIGINT, bytes_resp BIGINT, pkts_orig BIGINT, pkts_resp BIGINT,
 service VARCHAR(80), origin VARCHAR(20) NOT NULL CHECK(origin IN('sensor','pcap','fixture')),
 raw_hash VARCHAR(64), schema_version VARCHAR(20) NOT NULL DEFAULT '1.0',
 received_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_flows_ts ON flows(ts DESC);
CREATE INDEX IF NOT EXISTS idx_flows_sensor_ts ON flows(sensor_id,ts DESC);
CREATE TABLE IF NOT EXISTS alerts (
 id BIGSERIAL PRIMARY KEY, sensor_id VARCHAR(80) NOT NULL REFERENCES sensors(id),
 flow_id BIGINT REFERENCES flows(id), event_time TIMESTAMPTZ NOT NULL,
 created_at TIMESTAMPTZ NOT NULL DEFAULT now(), source_type VARCHAR(40) NOT NULL,
 title VARCHAR(350) NOT NULL, severity VARCHAR(20) NOT NULL,
 status VARCHAR(25) NOT NULL DEFAULT 'new', origin VARCHAR(20) NOT NULL,
 signature_id VARCHAR(50), model_version VARCHAR(100), raw_hash VARCHAR(64) NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_alerts_event_time ON alerts(event_time DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_origin ON alerts(origin,source_type);
CREATE TABLE IF NOT EXISTS cases (
 id BIGSERIAL PRIMARY KEY, title VARCHAR(200) NOT NULL,
 status VARCHAR(30) NOT NULL DEFAULT 'open', priority VARCHAR(20) NOT NULL DEFAULT 'medium',
 owner VARCHAR(100), created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS case_alerts (
 case_id BIGINT NOT NULL REFERENCES cases(id), alert_id BIGINT NOT NULL REFERENCES alerts(id),
 PRIMARY KEY(case_id,alert_id)
);
CREATE TABLE IF NOT EXISTS reviewed_labels (
 id BIGSERIAL PRIMARY KEY, case_id BIGINT NOT NULL REFERENCES cases(id),
 label VARCHAR(50) NOT NULL, reviewer VARCHAR(100) NOT NULL,
 notes TEXT NOT NULL, reviewed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
 approved_for_dataset BOOLEAN NOT NULL DEFAULT false
);
CREATE TABLE IF NOT EXISTS audit_events (
 id BIGSERIAL PRIMARY KEY, entity_type VARCHAR(50) NOT NULL, entity_id VARCHAR(60) NOT NULL,
 action VARCHAR(60) NOT NULL, actor VARCHAR(100) NOT NULL, at TIMESTAMPTZ NOT NULL DEFAULT now(),
 details_json TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS simulation_runs (
 id BIGSERIAL PRIMARY KEY, scenario_id VARCHAR(100) NOT NULL,
 mode VARCHAR(30) NOT NULL DEFAULT 'design_only', allowed_target VARCHAR(100),
 started TIMESTAMPTZ, status VARCHAR(30) NOT NULL DEFAULT 'not_started',
 ground_truth_ref VARCHAR(300)
);
CREATE TABLE IF NOT EXISTS model_versions (
 id BIGSERIAL PRIMARY KEY, name VARCHAR(100) NOT NULL, version VARCHAR(100) NOT NULL,
 status VARCHAR(30) NOT NULL DEFAULT 'uploaded_untrusted'
  CHECK(status IN('uploaded_untrusted','hash_verified','golden_validated','approved','shadow','active','retired')),
 sha256 VARCHAR(64) NOT NULL,
 contract_hash VARCHAR(64) NOT NULL, class_order_json TEXT NOT NULL, approved_by VARCHAR(100),
 UNIQUE(name,version)
);
-- Production: add auth/RBAC, immutable evidence URI/hash, sensor credentials,
-- migrations, high-volume partitioning, retention and proper source verification.
