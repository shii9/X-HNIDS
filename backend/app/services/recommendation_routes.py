"""Evidence-backed analyst recommendations; no automated containment or model activation."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..db import Alert, get_db
from .feature_integrity import feature_status
from .feature_routes import _level_2_integration
from .model_adapter import model_readiness
from .source_routes import live_packet_sensor_status


router = APIRouter(prefix="/api/v1/recommendations", tags=["actionable-recommendations"])


def _recommendation(
    recommendation_id: str,
    priority: str,
    title: str,
    rationale: str,
    evidence: list[dict[str, Any]],
    workflow: list[str],
    action_label: str,
    target: str,
) -> dict[str, Any]:
    return {
        "id": recommendation_id,
        "priority": priority,
        "title": title,
        "rationale": rationale,
        "evidence": evidence,
        "workflow": workflow,
        "action": {"label": action_label, "target": target},
    }


def build_recommendations(db: Session) -> dict[str, Any]:
    """Build only evidence-linked navigation workflows; never take network action."""
    live = live_packet_sensor_status()
    features = feature_status()
    integration = _level_2_integration(db)
    model = model_readiness()
    open_alerts = int(db.scalar(
        select(func.count()).select_from(Alert).where(Alert.status != "closed")
    ) or 0)
    urgent_alerts = int(db.scalar(
        select(func.count()).select_from(Alert).where(
            Alert.status != "closed", Alert.severity.in_(("high", "critical"))
        )
    ) or 0)
    passed_model_gates = sum(bool(passed) for passed in model["gates"].values())
    recommendations: list[dict[str, Any]] = []

    if not live.get("active"):
        recommendations.append(_recommendation(
            "restore-collection", "high", "Restore packet collection",
            "The local packet sensor is not reporting fresh rotating capture segments.",
            [{"source": "sensor", "label": "Capture state", "value": "Offline"}],
            ["Open sensor health.", "Confirm the intended adapter and Windows capture permission.", "Verify Zeek and Suricata process the next completed segment."],
            "Open sensor health", "Sensors",
        ))

    if urgent_alerts:
        recommendations.insert(0, _recommendation(
            "escalate-critical-attacks", "high", "Escalate active high-priority attack detections",
            f"There are {urgent_alerts} high-severity attack detections requiring immediate analyst containment review.",
            [
                {"source": "detections", "label": "High/critical detections", "value": urgent_alerts},
                {"source": "models", "label": "Hybrid detection state", "value": "Serving" if model["serving_enabled"] else "Disabled"},
            ],
            ["Open Investigations workspace.", "Review correlated flow, payload hash, and model prediction confidence.", "Promote confirmed detections into an official investigation case."],
            "Investigate attacks", "Investigations",
        ))

    if urgent_alerts or open_alerts:
        recommendations.append(_recommendation(
            "triage-signature-evidence", "high" if urgent_alerts else "medium",
            "Triage unclosed signature evidence",
            "Suricata evidence requires analyst review before escalation or case creation.",
            [
                {"source": "detections", "label": "Unclosed detections", "value": open_alerts},
                {"source": "detections", "label": "High or critical", "value": urgent_alerts},
            ],
            ["Open the detection queue.", "Inspect the linked flow, sensor, timestamp, and signature evidence.", "Create or update an investigation only when the evidence supports it."],
            "Review detections", "Detections",
        ))

    if integration["sample_compatible"] == 0:
        recommendations.append(_recommendation(
            "repair-feature-coverage", "high", "Restore live feature coverage",
            "No recent normalized flow satisfies the live-neutral feature contract.",
            [
                {"source": "features", "label": "Compatible sample", "value": "0"},
                {"source": "features", "label": "Sample size", "value": integration["sample_size"]},
            ],
            ["Open Feature Integrity.", "Identify missing decoded counters or invalid flow durations.", "Check the next Zeek and Suricata handoff after correcting collection."],
            "Open feature integrity", "Feature Integrity",
        ))
    else:
        recommendations.append(_recommendation(
            "preserve-feature-coverage", "low", "Maintain verified live feature coverage",
            "Recent decoded flows satisfy the deterministic live-neutral feature contract.",
            [
                {"source": "features", "label": "Compatible flows", "value": integration["sample_compatible"]},
                {"source": "features", "label": "Sample size", "value": integration["sample_size"]},
            ],
            ["Open Feature Integrity.", "Review unexpected incomplete rows and decoder provenance.", "Keep benchmark-model input disabled until an approved mapping is installed."],
            "Inspect features", "Feature Integrity",
        ))

    if not model["serving_enabled"]:
        recommendations.append(_recommendation(
            "complete-level4-activation", "high", "Complete the Level 4 trust gate",
            "Machine-learning scoring is unavailable because the approved model bundle and validation evidence are incomplete.",
            [
                {"source": "level_4", "label": "Passed activation gates", "value": f"{passed_model_gates}/{len(model['gates'])}"},
                {"source": "level_3", "label": "Live-neutral extraction", "value": "Operational" if integration["sample_compatible"] else "No compatible sample"},
            ],
            ["Open the Level 4 model gate.", "Attach only a trusted manifest, preprocessing contract, hashes, golden vectors, calibration, and approval evidence.", "Validate the frozen runtime before enabling shadow or active scoring."],
            "Open Level 4 gate", "Detection Models",
        ))
    else:
        recommendations.append(_recommendation(
            "audit-decision-snapshots", "medium", "Audit immutable Level 5 decision snapshots",
            "Evaluate frozen CatBoost fusion outputs, offline abstention rates, and multi-source evidence correlation.",
            [
                {"source": "level_5", "label": "Decision fusion", "value": "Operational"},
                {"source": "level_4", "label": "Model bundle", "value": model.get("bundle_id") or "hybrid-v6"},
            ],
            ["Open Decision Fusion console.", "Inspect latest content-addressed decision snapshots and input hashes.", "Verify abstention and calibrated probability distribution."],
            "Audit decision fusion", "Decision Fusion",
        ))
        recommendations.append(_recommendation(
            "inspect-network-topology", "low", "Inspect directional communication topology",
            "Review verified communicating entities and bandwidth distribution from normalized packet flows.",
            [
                {"source": "level_10", "label": "Network intelligence", "value": "Operational"},
                {"source": "flows", "label": "Observed evidence", "value": f"{integration['sample_size']} flows"},
            ],
            ["Open Network Intelligence graph.", "Review internal vs external entity nodes and directional edges.", "Filter high-degree nodes for anomalous communication patterns."],
            "Explore topology", "Network Intelligence",
        ))

    return {
        "contract_version": "action-recommendations/1.0",
        "automation": "none",
        "signals": {
            "sensor_active": bool(live.get("active")),
            "unclosed_detections": open_alerts,
            "high_or_critical_detections": urgent_alerts,
            "feature_sample_size": integration["sample_size"],
            "compatible_feature_samples": integration["sample_compatible"],
            "level_4_serving_enabled": bool(model["serving_enabled"]),
            "level_4_passed_gates": passed_model_gates,
            "level_4_total_gates": len(model["gates"]),
        },
        "recommendations": recommendations,
    }


@router.get("")
def get_recommendations(db: Session = Depends(get_db)):
    return build_recommendations(db)
