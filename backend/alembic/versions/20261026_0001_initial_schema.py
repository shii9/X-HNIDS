"""Create the initial constrained X-HNIDS schema."""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = '20261026_0001'
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        'sensors',
        sa.Column('id', sa.String(80), primary_key=True),
        sa.Column('name', sa.String(120), nullable=False),
        sa.Column('kind', sa.String(40), nullable=False, server_default='unknown'),
        sa.Column('status', sa.String(30), nullable=False, server_default='unknown'),
        sa.Column('last_seen', sa.DateTime(timezone=True)),
    )
    op.create_table(
        'flows',
        sa.Column('id', sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column('event_id', sa.String(120), nullable=False, unique=True),
        sa.Column('sensor_id', sa.String(80), sa.ForeignKey('sensors.id'), nullable=False),
        sa.Column('ts', sa.DateTime(timezone=True), nullable=False),
        sa.Column('flow_id', sa.String(120)),
        sa.Column('src_ip', sa.String(45), nullable=False),
        sa.Column('dst_ip', sa.String(45), nullable=False),
        sa.Column('src_port', sa.Integer(), nullable=False),
        sa.Column('dst_port', sa.Integer(), nullable=False),
        sa.Column('protocol', sa.String(20), nullable=False),
        sa.Column('duration_s', sa.Float()),
        sa.Column('bytes_orig', sa.Integer()),
        sa.Column('bytes_resp', sa.Integer()),
        sa.Column('pkts_orig', sa.Integer()),
        sa.Column('pkts_resp', sa.Integer()),
        sa.Column('service', sa.String(80)),
        sa.Column('origin', sa.String(20), nullable=False),
        sa.Column('raw_hash', sa.String(64)),
        sa.Column('schema_version', sa.String(20), nullable=False, server_default='1.0'),
        sa.Column('received_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.CheckConstraint('src_port BETWEEN 0 AND 65535', name='ck_flows_src_port'),
        sa.CheckConstraint('dst_port BETWEEN 0 AND 65535', name='ck_flows_dst_port'),
        sa.CheckConstraint("origin IN ('sensor','pcap','fixture')", name='ck_flows_origin'),
        sa.CheckConstraint('duration_s IS NULL OR duration_s >= 0', name='ck_flows_duration'),
        sa.CheckConstraint('bytes_orig IS NULL OR bytes_orig >= 0', name='ck_flows_bytes_orig'),
        sa.CheckConstraint('bytes_resp IS NULL OR bytes_resp >= 0', name='ck_flows_bytes_resp'),
        sa.CheckConstraint('pkts_orig IS NULL OR pkts_orig >= 0', name='ck_flows_pkts_orig'),
        sa.CheckConstraint('pkts_resp IS NULL OR pkts_resp >= 0', name='ck_flows_pkts_resp'),
    )
    op.create_index('ix_flows_ts', 'flows', ['ts'])
    op.create_index('ix_flows_sensor_ts', 'flows', ['sensor_id', 'ts'])
    op.create_table(
        'alerts',
        sa.Column('id', sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column('sensor_id', sa.String(80), sa.ForeignKey('sensors.id'), nullable=False),
        sa.Column('flow_id', sa.Integer(), sa.ForeignKey('flows.id')),
        sa.Column('event_time', sa.DateTime(timezone=True), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column('source_type', sa.String(40), nullable=False),
        sa.Column('title', sa.String(350), nullable=False),
        sa.Column('severity', sa.String(20), nullable=False),
        sa.Column('status', sa.String(25), nullable=False, server_default='new'),
        sa.Column('origin', sa.String(20), nullable=False),
        sa.Column('signature_id', sa.String(50)),
        sa.Column('model_version', sa.String(100)),
        sa.Column('raw_hash', sa.String(64), nullable=False),
        sa.CheckConstraint("source_type IN ('suricata','model')", name='ck_alerts_source_type'),
        sa.CheckConstraint("severity IN ('low','medium','high','critical')", name='ck_alerts_severity'),
        sa.CheckConstraint("origin IN ('sensor','pcap','fixture')", name='ck_alerts_origin'),
        sa.UniqueConstraint('sensor_id', 'source_type', 'raw_hash', name='uq_alert_evidence'),
    )
    op.create_index('ix_alerts_event_time', 'alerts', ['event_time'])
    op.create_index('ix_alerts_origin_source', 'alerts', ['origin', 'source_type'])
    op.create_table(
        'cases',
        sa.Column('id', sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column('title', sa.String(200), nullable=False),
        sa.Column('status', sa.String(30), nullable=False, server_default='open'),
        sa.Column('priority', sa.String(20), nullable=False, server_default='medium'),
        sa.Column('owner', sa.String(100)),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.CheckConstraint("status IN ('open','investigating','closed')", name='ck_cases_status'),
        sa.CheckConstraint("priority IN ('low','medium','high','critical')", name='ck_cases_priority'),
    )
    op.create_table(
        'case_alerts',
        sa.Column('case_id', sa.Integer(), sa.ForeignKey('cases.id'), primary_key=True),
        sa.Column('alert_id', sa.Integer(), sa.ForeignKey('alerts.id'), primary_key=True),
    )
    op.create_table(
        'reviewed_labels',
        sa.Column('id', sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column('case_id', sa.Integer(), sa.ForeignKey('cases.id'), nullable=False),
        sa.Column('label', sa.String(50), nullable=False),
        sa.Column('reviewer', sa.String(100), nullable=False),
        sa.Column('notes', sa.Text(), nullable=False),
        sa.Column('reviewed_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column('approved_for_dataset', sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.CheckConstraint(
            "label IN ('true_positive','false_positive','insufficient_evidence')",
            name='ck_reviewed_labels_label',
        ),
    )
    op.create_table(
        'audit_events',
        sa.Column('id', sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column('entity_type', sa.String(50), nullable=False),
        sa.Column('entity_id', sa.String(60), nullable=False),
        sa.Column('action', sa.String(60), nullable=False),
        sa.Column('actor', sa.String(100), nullable=False),
        sa.Column('at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.Column('details_json', sa.Text(), nullable=False, server_default='{}'),
    )
    op.create_table(
        'simulation_runs',
        sa.Column('id', sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column('scenario_id', sa.String(100), nullable=False),
        sa.Column('mode', sa.String(30), nullable=False, server_default='design_only'),
        sa.Column('allowed_target', sa.String(100)),
        sa.Column('started', sa.DateTime(timezone=True)),
        sa.Column('status', sa.String(30), nullable=False, server_default='not_started'),
        sa.Column('ground_truth_ref', sa.String(300)),
    )
    op.create_table(
        'model_versions',
        sa.Column('id', sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column('name', sa.String(100), nullable=False),
        sa.Column('version', sa.String(100), nullable=False),
        sa.Column('status', sa.String(30), nullable=False, server_default='uploaded_untrusted'),
        sa.Column('sha256', sa.String(64), nullable=False),
        sa.Column('contract_hash', sa.String(64), nullable=False),
        sa.Column('class_order_json', sa.Text(), nullable=False),
        sa.Column('approved_by', sa.String(100)),
        sa.UniqueConstraint('name', 'version', name='uq_model_name_version'),
        sa.CheckConstraint(
            "status IN ('uploaded_untrusted','hash_verified','golden_validated','approved','shadow','active','retired')",
            name='ck_model_versions_status',
        ),
    )


def downgrade() -> None:
    for table in (
        'model_versions', 'simulation_runs', 'audit_events', 'reviewed_labels',
        'case_alerts', 'cases', 'alerts', 'flows', 'sensors',
    ):
        op.drop_table(table)
