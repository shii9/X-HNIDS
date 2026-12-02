from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..db import Flow, get_db
from .feature_integrity import FeatureContractError, extract_features, feature_status


router = APIRouter(prefix="/api/v1/features", tags=["feature-integrity-level3"])


class FeatureValidationRequest(BaseModel):
    contract_id: Literal["neutral_live", "benchmark_compat"] = "neutral_live"
    record: dict[str, Any] = Field(description="Normalized Level 2 flow fields.")


def _flow_record(flow: Flow) -> dict[str, Any]:
    return {
        "protocol": flow.protocol,
        "duration_s": flow.duration_s,
        "bytes_orig": flow.bytes_orig,
        "bytes_resp": flow.bytes_resp,
        "pkts_orig": flow.pkts_orig,
        "pkts_resp": flow.pkts_resp,
    }


def _sensor_decoder(sensor_id: str) -> str:
    normalized = sensor_id.lower()
    if "zeek" in normalized:
        return "Zeek conn.log"
    if "suricata" in normalized:
        return "Suricata EVE flow"
    return "Normalized flow"


def _compatible_flow_query():
    return select(Flow).where(
        Flow.duration_s.is_not(None),
        Flow.bytes_orig.is_not(None),
        Flow.bytes_resp.is_not(None),
        Flow.pkts_orig.is_not(None),
        Flow.pkts_resp.is_not(None),
    )


def _level_2_integration(db: Session, sample_size: int = 100) -> dict[str, Any]:
    recent_flows = db.scalars(
        select(Flow).order_by(Flow.ts.desc()).limit(sample_size)
    ).all()
    sample_results = [extract_features(_flow_record(flow), "neutral_live") for flow in recent_flows]
    sample_compatible = sum(result.compatible for result in sample_results)
    latest = db.scalars(_compatible_flow_query().order_by(Flow.ts.desc()).limit(1)).first()
    return {
        "input_schema": "normalized-flow/1.0",
        "sample_size": len(recent_flows),
        "sample_compatible": sample_compatible,
        "sample_incompatible": len(recent_flows) - sample_compatible,
        "latest_compatible_flow": (
            {
                "event_id": latest.event_id,
                "sensor_id": latest.sensor_id,
                "timestamp": latest.ts,
                "origin": latest.origin,
            }
            if latest is not None
            else None
        ),
    }


@router.get("/status")
def get_feature_status(db: Session = Depends(get_db)):
    try:
        return {**feature_status(), "level_2_integration": _level_2_integration(db)}
    except FeatureContractError as exc:
        raise HTTPException(503, detail={"code": "feature_contract_invalid", "message": str(exc)}) from exc


@router.post("/validate")
def validate_feature_record(payload: FeatureValidationRequest):
    try:
        return extract_features(payload.record, payload.contract_id).as_dict()
    except FeatureContractError as exc:
        raise HTTPException(503, detail={"code": "feature_contract_invalid", "message": str(exc)}) from exc


@router.get("/recent")
def recent_feature_results(
    limit: int = Query(default=25, ge=1, le=100),
    compatible_only: bool = Query(default=False),
    db: Session = Depends(get_db),
):
    query = _compatible_flow_query() if compatible_only else select(Flow)
    flows = db.scalars(query.order_by(Flow.ts.desc()).limit(limit)).all()
    results = []
    for flow in flows:
        result = extract_features(_flow_record(flow), "neutral_live")
        results.append({
            "flow_id": flow.id,
            "event_id": flow.event_id,
            "timestamp": flow.ts,
            "sensor_id": flow.sensor_id,
            "decoder": _sensor_decoder(flow.sensor_id),
            "origin": flow.origin,
            "flow": {
                "src_ip": flow.src_ip,
                "src_port": flow.src_port,
                "dst_ip": flow.dst_ip,
                "dst_port": flow.dst_port,
                **_flow_record(flow),
            },
            **result.as_dict(),
        })
    return {"count": len(results), "results": results}
