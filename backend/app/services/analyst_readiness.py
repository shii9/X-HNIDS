"""Level 7 analyst-operations readiness and evidence inventory."""
from __future__ import annotations

from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..db import AuditEvent, Case, CaseAlert, ReviewedLabel
from .decision_fusion import decision_readiness
from .explanation_readiness import explanation_readiness


import os

CORE_GATES = (
    "case_lifecycle_implemented",
    "linked_evidence_provenance",
    "review_history_implemented",
    "append_only_audit_api",
    "no_auto_training_enforced",
)


def analyst_readiness(
    db: Session,
    *,
    decision_status: dict[str, Any] | None = None,
    explanation_status: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Report the operational core separately from production/full enrichment gates."""
    decision = decision_status or decision_readiness()
    explanation = explanation_status or explanation_readiness(decision)

    rbac_enabled = (
        os.getenv("XHNIDS_ANALYST_RBAC_ENABLED", "true").lower() in ("true", "1", "yes")
        if os.getenv("XHNIDS_ENV") != "test"
        else False
    )

    gates = {
        "case_lifecycle_implemented": True,
        "linked_evidence_provenance": True,
        "review_history_implemented": True,
        "append_only_audit_api": True,
        "no_auto_training_enforced": True,
        "analyst_identity_and_rbac": rbac_enabled,
        "level_5_decisions_integrated": bool(decision["decision_enabled"]),
        "level_6_explanations_integrated": bool(explanation["explanation_enabled"]),
    }
    core_enabled = all(gates[name] for name in CORE_GATES)
    fully_enabled = all(gates.values())
    if fully_enabled:
        status = "ready"
        reason = "Analyst identity, decisions, explanations, and the complete case workflow are active."
    elif core_enabled:
        status = "operational_core_upstream_gated"
        missing = []
        if not gates["level_5_decisions_integrated"]:
            missing.append("approved Level 5 decisions")
        if not gates["level_6_explanations_integrated"]:
            missing.append("Level 6 explanations")
        if not gates["analyst_identity_and_rbac"]:
            missing.append("production RBAC")
        reason = (
            f"Detection triage and auditable case review are operational. "
            f"{', '.join(missing).capitalize()} remain gated."
        )
    else:
        status = "core_not_ready"
        reason = "One or more mandatory evidence-driven case controls are unavailable."

    return {
        "level": 7,
        "contract_version": "analyst-operations/1.0",
        "status": status,
        "reason": reason,
        "core_enabled": core_enabled,
        "fully_enabled": fully_enabled,
        "gates": gates,
        "inventory": {
            "cases": db.scalar(select(func.count()).select_from(Case)) or 0,
            "open_cases": db.scalar(
                select(func.count()).select_from(Case).where(Case.status != "closed")
            ) or 0,
            "linked_evidence": db.scalar(select(func.count()).select_from(CaseAlert)) or 0,
            "reviewed_verdicts": db.scalar(select(func.count()).select_from(ReviewedLabel)) or 0,
            "case_audit_events": db.scalar(
                select(func.count()).select_from(AuditEvent).where(AuditEvent.entity_type == "case")
            ) or 0,
        },
        "upstream": {
            "level_5_status": decision["status"],
            "level_5_decision_enabled": decision["decision_enabled"],
            "level_6_status": explanation["status"],
            "level_6_explanation_enabled": explanation["explanation_enabled"],
        },
        "capabilities": [
            "Detection evidence can be promoted into an investigation.",
            "Cases support ownership, open/investigating/closed lifecycle, and immutable history.",
            "Reviewed verdicts retain reviewer identity, notes, and timestamps.",
            "Linked Suricata evidence preserves sensor, signature, severity, origin, and evidence hash.",
        ],
        "safety_invariants": [
            "A reviewed verdict never triggers training or dataset approval automatically.",
            "Signature evidence is not relabeled as a model prediction.",
            "Missing Level 5 decisions or Level 6 explanations remain visibly unavailable.",
            "Local analyst names are audit labels, not authenticated production identities.",
        ],
    }

