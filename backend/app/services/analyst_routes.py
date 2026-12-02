from typing import Literal

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy.orm import Session

from ..db import get_db
from .analyst_readiness import analyst_readiness


router = APIRouter(prefix="/api/v1/analyst", tags=["analyst-operations-level7"])


class AnalystGates(BaseModel):
    case_lifecycle_implemented: bool
    linked_evidence_provenance: bool
    review_history_implemented: bool
    append_only_audit_api: bool
    no_auto_training_enforced: bool
    analyst_identity_and_rbac: bool
    level_5_decisions_integrated: bool
    level_6_explanations_integrated: bool


class AnalystInventory(BaseModel):
    cases: int
    open_cases: int
    linked_evidence: int
    reviewed_verdicts: int
    case_audit_events: int


class AnalystUpstream(BaseModel):
    level_5_status: str
    level_5_decision_enabled: bool
    level_6_status: str
    level_6_explanation_enabled: bool


class AnalystReadinessResponse(BaseModel):
    level: Literal[7]
    contract_version: Literal["analyst-operations/1.0"]
    status: Literal["core_not_ready", "operational_core_upstream_gated", "ready"]
    reason: str
    core_enabled: bool
    fully_enabled: bool
    gates: AnalystGates
    inventory: AnalystInventory
    upstream: AnalystUpstream
    capabilities: list[str]
    safety_invariants: list[str]


@router.get("/status", response_model=AnalystReadinessResponse)
def get_analyst_status(db: Session = Depends(get_db)):
    return analyst_readiness(db)

