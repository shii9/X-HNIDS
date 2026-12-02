from typing import Any, Literal

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy.orm import Session

from ..db import get_db
from .pipeline_readiness import pipeline_readiness


router = APIRouter(prefix="/api/v1/pipeline", tags=["pipeline-levels1-6"])


class PipelineStage(BaseModel):
    level: int
    stage_id: Literal["source", "collection", "features", "detection", "decision", "explanation"]
    title: str
    status: str
    operational: bool
    downstream_ready: bool
    reason: str
    blockers: list[str]
    metrics: dict[str, Any]


class PipelineLink(BaseModel):
    from_level: int
    to_level: int
    ready: bool
    status: Literal["ready", "blocked"]


class PipelineReadinessResponse(BaseModel):
    contract_version: Literal["pipeline-readiness/1.0"]
    overall_status: str
    fully_operational: bool
    active_through_level: int
    levels_operational: int
    levels_total: Literal[6]
    stages: list[PipelineStage]
    links: list[PipelineLink]
    safety_summary: str


@router.get("/status", response_model=PipelineReadinessResponse)
def get_pipeline_status(db: Session = Depends(get_db)):
    return pipeline_readiness(db)

