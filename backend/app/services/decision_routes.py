from datetime import datetime
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..db import DecisionSnapshot, get_db
from .decision_fusion import decision_readiness
from .decision_snapshots import serialize_snapshot


router = APIRouter(prefix="/api/v1/decisions", tags=["decision-fusion-level5"])


class DecisionUpstream(BaseModel):
    level: Literal[4]
    status: str
    serving_enabled: bool
    bundle_id: str | None


class DecisionGates(BaseModel):
    level_4_serving_enabled: bool
    meta_feature_order_validated: bool
    catboost_hash_verified: bool
    calibration_validated: bool
    abstention_policy_validated: bool
    correlation_policy_validated: bool
    golden_decisions_validated: bool
    human_approved: bool


class DecisionField(BaseModel):
    name: str
    type: str
    nullable: bool
    description: str


class DisplayState(BaseModel):
    value: Literal["known_attack", "suspicious", "unknown"]
    description: str


class SnapshotContractInfo(BaseModel):
    contract_version: Literal["decision-snapshot/1.0"]
    storage_ready: bool
    append_only: bool
    content_addressed: bool
    write_mode: Literal["approved_pipeline_only"]


class DecisionReadinessResponse(BaseModel):
    level: Literal[5]
    contract_version: Literal["decision-fusion/1.0"]
    status: Literal["blocked_level_4", "fusion_not_configured", "ready"]
    reason: str
    decision_enabled: bool
    policy_id: str | None
    lifecycle_status: str
    artifact_count: int
    required_artifact_count: int
    policy_error: str | None
    snapshot_contract: SnapshotContractInfo
    upstream: DecisionUpstream
    gates: DecisionGates
    decision_fields: list[DecisionField]
    display_states: list[DisplayState]
    correlation_sources: list[Literal["model", "anomaly", "suricata", "context"]]
    safety_invariants: list[str]


class DecisionSnapshotStatus(BaseModel):
    contract_version: Literal["decision-snapshot/1.0"]
    storage_ready: Literal[True]
    append_only: Literal[True]
    content_addressed: Literal[True]
    public_write_enabled: Literal[False]
    snapshot_count: int


class DecisionSnapshotRecord(BaseModel):
    snapshot_id: str
    content_sha256: str
    contract_version: Literal["decision-snapshot/1.0"]
    model_bundle_id: str
    model_contract_hash: str
    feature_contract_hash: str
    input_hash: str
    source_refs: list[str]
    branch_evidence: dict[str, Any]
    decision: dict[str, Any]
    created_at: datetime


@router.get("/status", response_model=DecisionReadinessResponse)
def get_decision_status():
    return decision_readiness()


@router.get("/snapshots/status", response_model=DecisionSnapshotStatus)
def get_snapshot_status(db: Session = Depends(get_db)):
    return {
        "contract_version": "decision-snapshot/1.0",
        "storage_ready": True,
        "append_only": True,
        "content_addressed": True,
        "public_write_enabled": False,
        "snapshot_count": db.scalar(select(func.count()).select_from(DecisionSnapshot)) or 0,
    }


@router.get("/snapshots", response_model=list[DecisionSnapshotRecord])
def list_decision_snapshots(
    limit: int = Query(default=50, ge=1, le=100),
    db: Session = Depends(get_db),
):
    snapshots = db.scalars(
        select(DecisionSnapshot)
        .order_by(DecisionSnapshot.created_at.desc(), DecisionSnapshot.snapshot_id.desc())
        .limit(limit)
    ).all()
    return [serialize_snapshot(snapshot) for snapshot in snapshots]


@router.get("/snapshots/{snapshot_id}", response_model=DecisionSnapshotRecord)
def get_decision_snapshot(snapshot_id: str, db: Session = Depends(get_db)):
    snapshot = db.get(DecisionSnapshot, snapshot_id)
    if snapshot is None:
        raise HTTPException(status_code=404, detail="Decision snapshot not found")
    return serialize_snapshot(snapshot)
