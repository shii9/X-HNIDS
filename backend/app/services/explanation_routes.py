from typing import Literal

from fastapi import APIRouter
from pydantic import BaseModel

from .explanation_readiness import explanation_readiness


router = APIRouter(prefix="/api/v1/explanations", tags=["explainability-level6"])


class ExplanationUpstream(BaseModel):
    level: Literal[5]
    status: str
    decision_enabled: bool
    contract_version: str


class ExplanationGates(BaseModel):
    level_5_decision_enabled: bool
    immutable_snapshot_contract_validated: bool
    durable_bounded_queue_ready: bool
    explainer_artifacts_verified: bool
    dependent_feature_recompute_validated: bool
    fidelity_thresholds_validated: bool
    stability_thresholds_validated: bool
    timeout_recovery_validated: bool
    ingestion_isolation_verified: bool
    human_approved: bool


class ExplainerStatus(BaseModel):
    method_id: Literal["permutation_shap", "repeated_lime", "surrogate"]
    title: str
    purpose: str
    status: Literal["planned"]


class ExplanationField(BaseModel):
    name: str
    type: str
    nullable: bool
    description: str


class JobState(BaseModel):
    value: Literal["queued", "running", "completed", "failed", "timed_out", "cancelled"]
    description: str


class ExplanationReadinessResponse(BaseModel):
    level: Literal[6]
    contract_version: Literal["explainability-readiness/1.0"]
    status: Literal["blocked_level_5", "infrastructure_not_configured", "ready"]
    reason: str
    explanation_enabled: bool
    upstream: ExplanationUpstream
    gates: ExplanationGates
    explainers: list[ExplainerStatus]
    explanation_fields: list[ExplanationField]
    job_states: list[JobState]
    robustness_dimensions: list[
        Literal[
            "drift",
            "uncertainty",
            "minority_class_error",
            "low_confidence",
            "explanation_stability",
        ]
    ]
    safety_invariants: list[str]


@router.get("/status", response_model=ExplanationReadinessResponse)
def get_explanation_status():
    return explanation_readiness()
