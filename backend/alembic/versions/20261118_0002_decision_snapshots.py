"""Add immutable Level 5 decision snapshots."""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = '20261118_0002'
down_revision: Union[str, None] = '20261026_0001'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        'decision_snapshots',
        sa.Column('snapshot_id', sa.String(35), primary_key=True),
        sa.Column('content_sha256', sa.String(64), nullable=False, unique=True),
        sa.Column('contract_version', sa.String(40), nullable=False),
        sa.Column('model_bundle_id', sa.String(160), nullable=False),
        sa.Column('model_contract_hash', sa.String(64), nullable=False),
        sa.Column('feature_contract_hash', sa.String(64), nullable=False),
        sa.Column('input_hash', sa.String(64), nullable=False),
        sa.Column('source_refs_json', sa.Text(), nullable=False),
        sa.Column('branch_evidence_json', sa.Text(), nullable=False),
        sa.Column('decision_payload_json', sa.Text(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False, server_default=sa.func.now()),
        sa.CheckConstraint("contract_version = 'decision-snapshot/1.0'", name='ck_decision_snapshots_contract'),
        sa.CheckConstraint('length(content_sha256) = 64', name='ck_decision_snapshots_content_hash'),
        sa.CheckConstraint('length(model_contract_hash) = 64', name='ck_decision_snapshots_model_hash'),
        sa.CheckConstraint('length(feature_contract_hash) = 64', name='ck_decision_snapshots_feature_hash'),
        sa.CheckConstraint('length(input_hash) = 64', name='ck_decision_snapshots_input_hash'),
    )
    op.create_index('ix_decision_snapshots_created_at', 'decision_snapshots', ['created_at'])
    op.create_index('ix_decision_snapshots_model_bundle', 'decision_snapshots', ['model_bundle_id'])


def downgrade() -> None:
    op.drop_index('ix_decision_snapshots_model_bundle', table_name='decision_snapshots')
    op.drop_index('ix_decision_snapshots_created_at', table_name='decision_snapshots')
    op.drop_table('decision_snapshots')
