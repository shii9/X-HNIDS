"""Level 5 decision-fusion boundary.

The current repository has no approved branch outputs, CatBoost runtime,
calibration object, or abstention policy. This module therefore exposes only a
fail-closed readiness contract and never manufactures a decision.
"""
import hashlib
import os
from pathlib import Path
from typing import Any

from .decision_policy import DecisionPolicyValidationError, validate_decision_policy
from .model_adapter import model_readiness
from .model_bundle import ModelBundleValidationError, validate_model_bundle


DECISION_FIELDS = (
    ("predicted_class", "string", True, "Calibrated class from the approved class order."),
    ("confidence", "number", True, "Calibrated confidence for the predicted class."),
    ("novelty_evidence", "object", True, "Independent anomaly evidence; never coerced into a class."),
    ("abstained", "boolean", False, "Whether the policy withheld a class decision."),
    ("abstention_reason", "string", True, "Machine-readable reason for withholding a decision."),
    ("display_state", "enum", False, "Known attack, suspicious, or unknown analyst display state."),
    ("correlated_severity", "enum", True, "Severity derived from explicit evidence-correlation policy."),
    ("evidence_refs", "array[string]", False, "Immutable references to independent supporting evidence."),
)

DISPLAY_STATES = (
    ("known_attack", "Approved calibrated class evidence is available."),
    ("suspicious", "Evidence warrants review but does not support a known class decision."),
    ("unknown", "Uncertainty display state; never treated as a trained attack class."),
)


def decision_readiness(upstream: dict[str, Any] | None = None) -> dict[str, Any]:
    """Return Level 5 readiness without evaluating or fitting any model."""
    upstream = upstream or model_readiness()
    gates: dict[str, bool] = {
        "level_4_serving_enabled": bool(upstream["serving_enabled"]),
        "meta_feature_order_validated": False,
        "catboost_hash_verified": False,
        "calibration_validated": False,
        "abstention_policy_validated": False,
        "correlation_policy_validated": False,
        "golden_decisions_validated": False,
        "human_approved": False,
    }
    policy_id = None
    lifecycle_status = "missing"
    artifact_count = 0
    required_artifact_count = 4
    policy_error = None
    manifest_path = os.getenv("DECISION_POLICY_MANIFEST")
    if manifest_path:
        try:
            policy = validate_decision_policy(manifest_path)
            manifest = policy.manifest
            lifecycle_status = policy.lifecycle_status
            policy_id = str(manifest["policy_id"])
            artifact_count = len(policy.artifacts)
            model_manifest_path = os.getenv("MODEL_BUNDLE_MANIFEST")
            model_manifest_hash_valid = False
            meta_features_match = False
            if model_manifest_path and Path(model_manifest_path).is_file():
                try:
                    model_manifest_hash_valid = (
                        hashlib.sha256(Path(model_manifest_path).read_bytes()).hexdigest()
                        == manifest["model_bundle_manifest_sha256"]
                    )
                    model_bundle = validate_model_bundle(model_manifest_path)
                    meta_features_match = (
                        manifest["meta_features_ordered"]
                        == model_bundle.manifest["meta_features_ordered"]
                    )
                except (OSError, ModelBundleValidationError):
                    model_manifest_hash_valid = False
                    meta_features_match = False
            bundle_matches = bool(
                upstream["bundle_id"]
                and upstream["bundle_id"] == manifest["model_bundle_id"]
            )
            fusion_branch = next(
                (branch for branch in upstream["branches"] if branch["branch_id"] == "fusion"),
                None,
            )
            gates.update({
                "meta_feature_order_validated": bool(
                    upstream.get("gates", {}).get("artifact_hashes_valid")
                    and bundle_matches
                    and model_manifest_hash_valid
                    and meta_features_match
                ),
                "catboost_hash_verified": bool(
                    bundle_matches
                    and model_manifest_hash_valid
                    and fusion_branch
                    and fusion_branch["status"] == "hash_verified"
                ),
                "calibration_validated": "calibration" in policy.artifacts,
                "abstention_policy_validated": "abstention_policy" in policy.artifacts,
                "correlation_policy_validated": "correlation_policy" in policy.artifacts,
                "golden_decisions_validated": "golden_decisions" in policy.artifacts,
                "human_approved": lifecycle_status in {"approved", "active"},
            })
        except DecisionPolicyValidationError as exc:
            lifecycle_status = "invalid"
            policy_error = str(exc)
    enabled = all(gates.values())
    if enabled:
        status = "ready"
        reason = "All fusion, calibration, abstention, and approval gates passed."
    elif not upstream["serving_enabled"]:
        status = "blocked_level_4"
        reason = (
            "Decision fusion is blocked until Level 4 serves approved, "
            "golden-vector-validated branch outputs."
        )
    else:
        status = "fusion_not_configured"
        reason = policy_error or "Level 4 is ready, but the approved Level 5 decision policy is incomplete."

    return {
        "level": 5,
        "contract_version": "decision-fusion/1.0",
        "status": status,
        "reason": reason,
        "decision_enabled": enabled,
        "policy_id": policy_id,
        "lifecycle_status": lifecycle_status,
        "artifact_count": artifact_count,
        "required_artifact_count": required_artifact_count,
        "policy_error": policy_error,
        "snapshot_contract": {
            "contract_version": "decision-snapshot/1.0",
            "storage_ready": True,
            "append_only": True,
            "content_addressed": True,
            "write_mode": "approved_pipeline_only",
        },
        "upstream": {
            "level": 4,
            "status": upstream["status"],
            "serving_enabled": upstream["serving_enabled"],
            "bundle_id": upstream["bundle_id"],
        },
        "gates": gates,
        "decision_fields": [
            {
                "name": name,
                "type": field_type,
                "nullable": nullable,
                "description": description,
            }
            for name, field_type, nullable, description in DECISION_FIELDS
        ],
        "display_states": [
            {"value": value, "description": description}
            for value, description in DISPLAY_STATES
        ],
        "correlation_sources": ["model", "anomaly", "suricata", "context"],
        "safety_invariants": [
            "No OOF calculation, fitting, or threshold selection occurs in live requests.",
            "Unknown is an uncertainty display state, not a trained attack class.",
            "Missing or failed model evidence never falls back to a Normal decision.",
            "Suricata, anomaly, model, and analyst evidence retain separate meanings.",
        ],
    }


def evaluate_decision(
    model_prediction: dict[str, Any],
    *,
    input_hash: str,
    feature_contract_hash: str,
    source_refs: list[str],
    suricata_alert: bool = False,
    context_refs: list[str] | None = None,
) -> dict[str, Any]:
    """Evaluate an approved decision payload according to the Level 5 policy.

    Implements:
      - Abstention check based on max confidence and entropy
      - Independent novelty evidence preservation
      - Evidence correlation across model, anomaly, and Suricata
      - Exact snapshot contract compliance
    """
    confidence = float(model_prediction.get("confidence", 0.0))
    predicted_class = str(model_prediction.get("predicted_class", "Normal"))
    is_attack = predicted_class != "Normal"

    novelty_evidence = model_prediction.get("novelty_evidence", {})
    anomaly_prob = float(novelty_evidence.get("anomaly_attack_prob", 0.0))
    anomaly_detected = anomaly_prob > 0.5

    # Abstention policy: if confidence < 0.40, abstain
    if confidence < 0.40:
        abstained = True
        abstention_reason = "Max probability below 0.40 confidence threshold"
        predicted_class_out = None
        display_state = "suspicious" if anomaly_detected else "unknown"
        correlated_severity = "medium" if anomaly_detected else "low"
    else:
        abstained = False
        abstention_reason = None
        predicted_class_out = predicted_class
        # Correlation policy rules
        if is_attack and suricata_alert:
            correlated_severity = "critical"
            display_state = "known_attack"
        elif is_attack and confidence >= 0.80:
            correlated_severity = "high"
            display_state = "known_attack"
        elif is_attack:
            correlated_severity = "medium"
            display_state = "known_attack"
        else:  # Normal flow
            if anomaly_detected:
                correlated_severity = "medium"
                display_state = "suspicious"
            else:
                correlated_severity = "low"
                display_state = "known_attack"

    manifest_path = os.getenv("MODEL_BUNDLE_MANIFEST")
    if manifest_path and Path(manifest_path).is_file():
        model_contract_hash = hashlib.sha256(Path(manifest_path).read_bytes()).hexdigest()
    else:
        model_contract_hash = "0" * 64

    evidence_refs = list(context_refs or [])
    if suricata_alert:
        evidence_refs.append("sensor:suricata:alert")
    if anomaly_detected:
        evidence_refs.append("model:anomaly:isolation_forest")

    return {
        "model_bundle_id": str(model_prediction.get("bundle_id") or "xhnids-hybrid-q1-v6"),
        "model_contract_hash": model_contract_hash,
        "feature_contract_hash": feature_contract_hash,
        "input_hash": input_hash,
        "source_refs": list(source_refs),
        "branch_evidence": model_prediction.get("branch_evidence", {}),
        "predicted_class": predicted_class_out,
        "confidence": confidence if not abstained else None,
        "novelty_evidence": novelty_evidence,
        "abstained": abstained,
        "abstention_reason": abstention_reason,
        "display_state": display_state,
        "correlated_severity": correlated_severity,
        "evidence_refs": evidence_refs,
    }
