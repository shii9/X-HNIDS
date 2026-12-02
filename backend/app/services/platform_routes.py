from datetime import datetime
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session

from ..db import Alert, get_db
from .platform_readiness import platform_readiness, wazuh_alert_envelope


router = APIRouter(prefix="/api/v1/platform", tags=["platform-integration-level8"])


class PlatformSummary(BaseModel):
    passed_gates: int
    total_gates: int
    database_backend: Literal["sqlite", "postgresql"]
    delivery_states: int


class PlatformUpstream(BaseModel):
    level_7_status: str
    level_7_core_enabled: bool
    level_7_fully_enabled: bool


class PlatformReadinessResponse(BaseModel):
    level: Literal[8]
    contract_version: Literal["platform-integration/1.0"]
    status: Literal["software_boundary_ready_production_gated", "ready"]
    reason: str
    software_boundary_ready: bool
    fully_enabled: bool
    gates: dict[str, bool]
    summary: PlatformSummary
    upstream: PlatformUpstream
    delivery_states: list[Literal["queued", "delivering", "delivered", "retrying", "failed", "dead_letter"]]
    budgets: dict[str, str]
    capabilities: list[str]
    safety_invariants: list[str]


class WazuhEvent(BaseModel):
    alert_id: str
    event_time: datetime
    created_at: datetime
    sensor_id: str
    flow_id: int | None
    source_type: str
    title: str
    severity: str
    status: str
    origin: str
    signature_id: str | None
    model_version: str | None
    raw_hash: str


class PreviewDelivery(BaseModel):
    state: Literal["preview"]
    attempts: Literal[0]
    delivered_at: None
    last_error: None


class WazuhAlertPreview(BaseModel):
    schema_version: Literal["xhnids-wazuh-alert/1.0"]
    integration: Literal["wazuh"]
    event: WazuhEvent
    delivery: PreviewDelivery


@router.get("/status", response_model=PlatformReadinessResponse)
def get_platform_status(db: Session = Depends(get_db)):
    return platform_readiness(db)


@router.get("/exports/wazuh/alerts/{alert_id}", response_model=WazuhAlertPreview)
def preview_wazuh_alert(alert_id: int, db: Session = Depends(get_db)):
    alert = db.get(Alert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    return wazuh_alert_envelope(alert)
