"""Unified fail-closed readiness contract for Levels 1 through 6."""
from __future__ import annotations

from collections.abc import Callable
from typing import Any

from sqlalchemy import case, func, select
from sqlalchemy.orm import Session

from ..db import Alert, Flow
from .decision_fusion import decision_readiness
from .explanation_readiness import explanation_readiness
from .feature_integrity import feature_status
from .feature_routes import _level_2_integration
from .model_adapter import model_readiness
from .source_routes import live_packet_sensor_status


def _stage(
    level: int,
    stage_id: str,
    title: str,
    status: str,
    operational: bool,
    downstream_ready: bool,
    reason: str,
    blockers: list[str],
    metrics: dict[str, Any],
) -> dict[str, Any]:
    return {
        "level": level,
        "stage_id": stage_id,
        "title": title,
        "status": status,
        "operational": operational,
        "downstream_ready": downstream_ready,
        "reason": reason,
        "blockers": blockers,
        "metrics": metrics,
    }


def pipeline_readiness(
    db: Session,
    *,
    live_status_provider: Callable[[], dict[str, Any]] = live_packet_sensor_status,
    feature_status_provider: Callable[[], dict[str, Any]] = feature_status,
    model_status_provider: Callable[[], dict[str, Any]] = model_readiness,
) -> dict[str, Any]:
    """Evaluate the six-level chain without executing models or explanations."""
    live = live_status_provider()
    feature = feature_status_provider()
    model = model_status_provider()
    decision = decision_readiness(model)
    explanation = explanation_readiness(decision)

    total_flows, observed_flows, sensor_flows = db.execute(select(
        func.count(Flow.id),
        func.sum(case((Flow.origin != "fixture", 1), else_=0)),
        func.sum(case((Flow.origin == "sensor", 1), else_=0)),
    )).one()
    total_flows = int(total_flows or 0)
    observed_flows = int(observed_flows or 0)
    sensor_flows = int(sensor_flows or 0)
    live_alerts = db.scalar(
        select(func.count()).select_from(Alert).where(Alert.origin != "fixture")
    ) or 0
    integration = _level_2_integration(db)

    level1_operational = observed_flows > 0
    level1_blockers = [] if level1_operational else ["No non-fixture traffic has been observed."]

    processed = live.get("last_processed") or {}
    zeek_ready = int(processed.get("zeek_inserted", 0) or 0) > 0
    suricata_ready = int(processed.get("suricata_flows_inserted", 0) or 0) > 0
    level2_blockers = []
    if not live.get("active"):
        level2_blockers.append("The rotating local packet sensor is not currently active.")
    if not zeek_ready:
        level2_blockers.append("The latest completed segment has no Zeek flow handoff.")
    if not suricata_ready:
        level2_blockers.append("The latest completed segment has no Suricata flow handoff.")
    level2_operational = not level2_blockers

    neutral = next(
        item for item in feature["contracts"] if item["contract_id"] == "neutral_live"
    )
    benchmark = next(
        item for item in feature["contracts"] if item["contract_id"] == "benchmark_compat"
    )
    level3_operational = bool(
        neutral["status"] == "ready" and integration["sample_compatible"] > 0
    )
    level3_downstream = bool(feature["ml_serving_enabled"])
    level3_blockers = list(feature.get("blocking_requirements", []))
    if integration["sample_compatible"] == 0:
        level3_blockers.insert(0, "No recent Level 2 flow passed the neutral-live contract.")

    stages = [
        _stage(
            1, "source", "Traffic sources and provenance",
            "operational" if level1_operational else "software_ready_no_observation",
            level1_operational, level1_operational,
            "Authorized traffic is stored with source identity and immutable evidence hashes."
            if level1_operational else "Source adapters are ready but no real observation is present.",
            level1_blockers,
            {"total_flows": total_flows, "non_fixture_flows": observed_flows},
        ),
        _stage(
            2, "collection", "Packet collection and observability",
            "operationally_verified_local_machine" if level2_operational else "software_ready",
            level2_operational, level2_operational,
            "Npcap/dumpcap, Zeek, and Suricata completed the local machine handoff."
            if level2_operational else "Collector software is ready, but live machine proof is incomplete.",
            level2_blockers,
            {
                "sensor_active": bool(live.get("active")),
                "sensor_flows": sensor_flows,
                "live_alerts": live_alerts,
                "zeek_latest_segment": zeek_ready,
                "suricata_latest_segment": suricata_ready,
            },
        ),
        _stage(
            3, "features", "Feature integrity",
            "neutral_live_operational" if level3_operational else "software_ready_no_compatible_sample",
            level3_operational, level3_downstream,
            feature["reason"], level3_blockers,
            {
                "neutral_feature_count": neutral["feature_count"],
                "sample_size": integration["sample_size"],
                "sample_compatible": integration["sample_compatible"],
                "benchmark_compatible": benchmark["model_compatible"],
            },
        ),
        _stage(
            4, "detection", "Hybrid detection engine",
            model["status"], bool(model["serving_enabled"]), bool(model["serving_enabled"]),
            model["reason"],
            [name.replace("_", " ") for name, passed in model["gates"].items() if not passed],
            {
                "artifacts": model["artifact_count"],
                "required_artifacts": model["required_artifact_count"],
                "passed_gates": sum(model["gates"].values()),
                "total_gates": len(model["gates"]),
            },
        ),
        _stage(
            5, "decision", "Decision fusion",
            decision["status"], bool(decision["decision_enabled"]), bool(decision["decision_enabled"]),
            decision["reason"],
            [name.replace("_", " ") for name, passed in decision["gates"].items() if not passed],
            {
                "policy_artifacts": decision["artifact_count"],
                "required_policy_artifacts": decision["required_artifact_count"],
                "snapshots_append_only": decision["snapshot_contract"]["append_only"],
                "passed_gates": sum(decision["gates"].values()),
                "total_gates": len(decision["gates"]),
            },
        ),
        _stage(
            6, "explanation", "Explainability and robustness",
            explanation["status"], bool(explanation["explanation_enabled"]),
            bool(explanation["explanation_enabled"]), explanation["reason"],
            [name.replace("_", " ") for name, passed in explanation["gates"].items() if not passed],
            {
                "planned_explainers": len(explanation["explainers"]),
                "passed_gates": sum(explanation["gates"].values()),
                "total_gates": len(explanation["gates"]),
            },
        ),
    ]

    links = []
    for upstream, downstream in zip(stages, stages[1:]):
        links.append({
            "from_level": upstream["level"],
            "to_level": downstream["level"],
            "ready": bool(upstream["downstream_ready"]),
            "status": "ready" if upstream["downstream_ready"] else "blocked",
        })

    active_through = 0
    for stage in stages:
        if not stage["operational"]:
            break
        active_through = stage["level"]

    return {
        "contract_version": "pipeline-readiness/1.0",
        "overall_status": (
            "fully_operational" if all(stage["operational"] for stage in stages)
            else f"operational_through_level_{active_through}"
        ),
        "fully_operational": all(stage["operational"] for stage in stages),
        "active_through_level": active_through,
        "levels_operational": sum(stage["operational"] for stage in stages),
        "levels_total": len(stages),
        "stages": stages,
        "links": links,
        "safety_summary": (
            "Levels 1-3 process neutral live telemetry. Levels 4-6 remain fail-closed "
            "until benchmark parity, approved model/policy artifacts, and explanation infrastructure pass."
        ),
    }

