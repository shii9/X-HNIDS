from typing import Literal

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy.orm import Session

from ..db import get_db
from .research_governance import research_readiness


router = APIRouter(prefix="/api/v1/research", tags=["research-governance-level9"])


class ResearchSummary(BaseModel):
    passed_gates: int
    total_gates: int
    reviewed_labels: int
    dataset_approved_labels: int
    registered_research_runs: int
    approved_model_bundles: int


class ResearchReadinessResponse(BaseModel):
    level: Literal[9]
    contract_version: Literal["research-governance/1.0"]
    status: Literal["governance_foundation_ready_artifacts_blocked", "ready"]
    reason: str
    governance_foundation_ready: bool
    fully_enabled: bool
    gates: dict[str, bool]
    summary: ResearchSummary
    lifecycle: list[str]
    required_artifacts: list[str]
    safety_invariants: list[str]


@router.get("/status", response_model=ResearchReadinessResponse)
def get_research_status(db: Session = Depends(get_db)):
    return research_readiness(db)
