import os
from datetime import datetime, timezone
from sqlalchemy import (Boolean, CheckConstraint, Column, DateTime, Float,
                        ForeignKey, Index, Integer, String, Text,
                        UniqueConstraint, create_engine, event)
from sqlalchemy.orm import DeclarativeBase, sessionmaker
from sqlalchemy.pool import StaticPool


def utcnow():
    return datetime.now(timezone.utc)

class Base(DeclarativeBase):
    pass

from pathlib import Path

_repo_root = Path(__file__).resolve().parents[2]
_default_sqlite = f"sqlite:///{(_repo_root / 'xhnids.db').as_posix()}"
DB_URL = os.getenv('DATABASE_URL', _default_sqlite)
if DB_URL.startswith('sqlite'):
    if DB_URL in ('sqlite://', 'sqlite:///:memory:'):
        engine = create_engine(DB_URL, connect_args={'check_same_thread': False}, poolclass=StaticPool)
    else:
        engine = create_engine(DB_URL, connect_args={'check_same_thread': False, 'timeout': 30.0})
        @event.listens_for(engine, "connect")
        def set_sqlite_pragma(dbapi_connection, connection_record):
            try:
                cursor = dbapi_connection.cursor()
                cursor.execute("PRAGMA journal_mode=WAL")
                cursor.execute("PRAGMA synchronous=NORMAL")
                cursor.execute("PRAGMA busy_timeout=30000")
                cursor.close()
            except Exception:
                pass
else:
    engine = create_engine(DB_URL, pool_pre_ping=True)
SessionLocal = sessionmaker(bind=engine, expire_on_commit=False)

class Sensor(Base):
    __tablename__ = 'sensors'
    id = Column(String(80), primary_key=True)
    name = Column(String(120), nullable=False)
    kind = Column(String(40), nullable=False, default='unknown')
    status = Column(String(30), nullable=False, default='unknown')
    last_seen = Column(DateTime(timezone=True), nullable=True)

class Flow(Base):
    __tablename__ = 'flows'
    id = Column(Integer, primary_key=True, autoincrement=True)
    event_id = Column(String(120), nullable=False, unique=True)
    sensor_id = Column(String(80), ForeignKey('sensors.id'), nullable=False)
    ts = Column(DateTime(timezone=True), nullable=False)
    flow_id = Column(String(120), nullable=True)
    src_ip = Column(String(45), nullable=False)
    dst_ip = Column(String(45), nullable=False)
    src_port = Column(Integer, nullable=False)
    dst_port = Column(Integer, nullable=False)
    protocol = Column(String(20), nullable=False)
    duration_s = Column(Float, nullable=True)
    bytes_orig = Column(Integer, nullable=True)
    bytes_resp = Column(Integer, nullable=True)
    pkts_orig = Column(Integer, nullable=True)
    pkts_resp = Column(Integer, nullable=True)
    service = Column(String(80), nullable=True)
    origin = Column(String(20), nullable=False)
    raw_hash = Column(String(64), nullable=True)
    schema_version = Column(String(20), nullable=False, default='1.0')
    received_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    __table_args__ = (
        CheckConstraint('src_port BETWEEN 0 AND 65535', name='ck_flows_src_port'),
        CheckConstraint('dst_port BETWEEN 0 AND 65535', name='ck_flows_dst_port'),
        CheckConstraint("origin IN ('sensor','pcap','fixture')", name='ck_flows_origin'),
        CheckConstraint('duration_s IS NULL OR duration_s >= 0', name='ck_flows_duration'),
        CheckConstraint('bytes_orig IS NULL OR bytes_orig >= 0', name='ck_flows_bytes_orig'),
        CheckConstraint('bytes_resp IS NULL OR bytes_resp >= 0', name='ck_flows_bytes_resp'),
        CheckConstraint('pkts_orig IS NULL OR pkts_orig >= 0', name='ck_flows_pkts_orig'),
        CheckConstraint('pkts_resp IS NULL OR pkts_resp >= 0', name='ck_flows_pkts_resp'),
        Index('ix_flows_ts', 'ts'),
        Index('ix_flows_sensor_ts', 'sensor_id', 'ts'),
    )

class Alert(Base):
    __tablename__ = 'alerts'
    id = Column(Integer, primary_key=True, autoincrement=True)
    sensor_id = Column(String(80), ForeignKey('sensors.id'), nullable=False)
    flow_id = Column(Integer, ForeignKey('flows.id'), nullable=True)
    event_time = Column(DateTime(timezone=True), nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    source_type = Column(String(40), nullable=False)  # suricata or model
    title = Column(String(350), nullable=False)
    severity = Column(String(20), nullable=False)
    status = Column(String(25), nullable=False, default='new')
    origin = Column(String(20), nullable=False)
    signature_id = Column(String(50), nullable=True)
    model_version = Column(String(100), nullable=True)
    raw_hash = Column(String(64), nullable=False)
    __table_args__ = (
        CheckConstraint("source_type IN ('suricata','model')", name='ck_alerts_source_type'),
        CheckConstraint("severity IN ('low','medium','high','critical')", name='ck_alerts_severity'),
        CheckConstraint("origin IN ('sensor','pcap','fixture')", name='ck_alerts_origin'),
        UniqueConstraint('sensor_id', 'source_type', 'raw_hash', name='uq_alert_evidence'),
        Index('ix_alerts_event_time', 'event_time'),
        Index('ix_alerts_origin_source', 'origin', 'source_type'),
    )

class Case(Base):
    __tablename__ = 'cases'
    id = Column(Integer, primary_key=True, autoincrement=True)
    title = Column(String(200), nullable=False)
    status = Column(String(30), nullable=False, default='open')
    priority = Column(String(20), nullable=False, default='medium')
    owner = Column(String(100), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    __table_args__ = (
        CheckConstraint("status IN ('open','investigating','closed')", name='ck_cases_status'),
        CheckConstraint("priority IN ('low','medium','high','critical')", name='ck_cases_priority'),
    )

class CaseAlert(Base):
    __tablename__ = 'case_alerts'
    case_id = Column(Integer, ForeignKey('cases.id'), primary_key=True)
    alert_id = Column(Integer, ForeignKey('alerts.id'), primary_key=True)

class ReviewedLabel(Base):
    __tablename__ = 'reviewed_labels'
    id = Column(Integer, primary_key=True, autoincrement=True)
    case_id = Column(Integer, ForeignKey('cases.id'), nullable=False)
    label = Column(String(50), nullable=False)
    reviewer = Column(String(100), nullable=False)
    notes = Column(Text, nullable=False)
    reviewed_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    approved_for_dataset = Column(Boolean, default=False, nullable=False)
    __table_args__ = (
        CheckConstraint(
            "label IN ('true_positive','false_positive','insufficient_evidence')",
            name='ck_reviewed_labels_label',
        ),
    )

class AuditEvent(Base):
    __tablename__ = 'audit_events'
    id = Column(Integer, primary_key=True, autoincrement=True)
    entity_type = Column(String(50), nullable=False)
    entity_id = Column(String(60), nullable=False)
    action = Column(String(60), nullable=False)
    actor = Column(String(100), nullable=False)
    at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    details_json = Column(Text, nullable=False, default='{}')

class SimulationRun(Base):
    __tablename__ = 'simulation_runs'
    id = Column(Integer, primary_key=True, autoincrement=True)
    scenario_id = Column(String(100), nullable=False)
    mode = Column(String(30), nullable=False, default='design_only')
    allowed_target = Column(String(100), nullable=True)
    started = Column(DateTime(timezone=True), nullable=True)
    status = Column(String(30), nullable=False, default='not_started')
    ground_truth_ref = Column(String(300), nullable=True)

class ModelVersion(Base):
    __tablename__ = 'model_versions'
    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(100), nullable=False)
    version = Column(String(100), nullable=False)
    status = Column(String(30), nullable=False, default='uploaded_untrusted')
    sha256 = Column(String(64), nullable=False)
    contract_hash = Column(String(64), nullable=False)
    class_order_json = Column(Text, nullable=False)
    approved_by = Column(String(100), nullable=True)
    __table_args__ = (
        UniqueConstraint('name', 'version', name='uq_model_name_version'),
        CheckConstraint(
            "status IN ('uploaded_untrusted','hash_verified','golden_validated','approved','shadow','active','retired')",
            name='ck_model_versions_status',
        ),
    )


class DecisionSnapshot(Base):
    __tablename__ = 'decision_snapshots'
    snapshot_id = Column(String(35), primary_key=True)
    content_sha256 = Column(String(64), nullable=False, unique=True)
    contract_version = Column(String(40), nullable=False)
    model_bundle_id = Column(String(160), nullable=False)
    model_contract_hash = Column(String(64), nullable=False)
    feature_contract_hash = Column(String(64), nullable=False)
    input_hash = Column(String(64), nullable=False)
    source_refs_json = Column(Text, nullable=False)
    branch_evidence_json = Column(Text, nullable=False)
    decision_payload_json = Column(Text, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    __table_args__ = (
        CheckConstraint("contract_version = 'decision-snapshot/1.0'", name='ck_decision_snapshots_contract'),
        CheckConstraint('length(content_sha256) = 64', name='ck_decision_snapshots_content_hash'),
        CheckConstraint('length(model_contract_hash) = 64', name='ck_decision_snapshots_model_hash'),
        CheckConstraint('length(feature_contract_hash) = 64', name='ck_decision_snapshots_feature_hash'),
        CheckConstraint('length(input_hash) = 64', name='ck_decision_snapshots_input_hash'),
        Index('ix_decision_snapshots_created_at', 'created_at'),
        Index('ix_decision_snapshots_model_bundle', 'model_bundle_id'),
    )


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
