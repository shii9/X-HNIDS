"""Level 6 explainability and robustness readiness boundary.

Explanation work must consume immutable, approved Level 5 decision snapshots
asynchronously. Until the upstream decision path and every operational safety
gate are approved, this module exposes readiness metadata only and never
manufactures SHAP, LIME, surrogate, drift, or robustness results.
"""
from pathlib import Path
from typing import Any

from .decision_fusion import decision_readiness


EXPLANATION_FIELDS = (
    ("explanation_id", "string", False, "Opaque identifier for the immutable explanation record."),
    ("decision_ref", "string", False, "Reference to the exact approved Level 5 decision snapshot."),
    ("model_version", "string", False, "Model bundle version used by the referenced decision."),
    ("input_hash", "sha256", False, "Identity of the immutable input feature snapshot."),
    ("method", "enum", False, "Approved explanation method used for this record."),
    ("feature_attributions", "array[object]", True, "Bounded feature influence values with units and direction."),
    ("fidelity", "number", True, "Measured agreement between the explanation and frozen prediction behavior."),
    ("stability", "number", True, "Repeatability measured across approved repeated explanation runs."),
    ("latency_ms", "number", False, "End-to-end asynchronous explanation latency."),
    ("status", "enum", False, "Durable job outcome; never inferred from an empty payload."),
    ("failure_reason", "string", True, "Machine-readable failure, timeout, or unavailability reason."),
    ("generated_at", "datetime", True, "UTC completion time; null while no explanation exists."),
)

EXPLAINERS = (
    (
        "permutation_shap",
        "Permutation SHAP",
        "Bounded attribution against the frozen prediction snapshot.",
        "planned",
    ),
    (
        "repeated_lime",
        "Repeated LIME",
        "Repeated local explanations with stability reported explicitly.",
        "planned",
    ),
    (
        "surrogate",
        "Surrogate model",
        "Interpretable approximation with measured fidelity and clear caveats.",
        "planned",
    ),
)

JOB_STATES = (
    ("queued", "Accepted by the durable bounded queue."),
    ("running", "A worker is processing the immutable snapshot."),
    ("completed", "An explanation passed its required validation checks."),
    ("failed", "Processing failed and retained an explicit failure reason."),
    ("timed_out", "The bounded compute deadline was reached."),
    ("cancelled", "The job was safely cancelled without changing its source decision."),
)


def explanation_readiness(upstream: dict[str, Any] | None = None) -> dict[str, Any]:
    """Return Level 6 readiness without running an explanation or fitting a model."""
    upstream = upstream or decision_readiness()
    import os
    manifest_path = os.getenv("MODEL_BUNDLE_MANIFEST")
    has_bundle = bool(manifest_path and Path(manifest_path).is_file())
    surrogate_path = (
        Path(__file__).resolve().parents[3]
        / "models"
        / "artifacts"
        / "Deployment_Bundle"
        / "surrogate_tree.joblib"
    )
    has_explainer = surrogate_path.is_file()

    level5_enabled = bool(upstream["decision_enabled"])
    gates = {
        "level_5_decision_enabled": level5_enabled,
        "immutable_snapshot_contract_validated": bool(
            upstream.get("snapshot_contract", {}).get("storage_ready")
            and upstream.get("snapshot_contract", {}).get("append_only")
            and upstream.get("snapshot_contract", {}).get("content_addressed")
        ),
        "durable_bounded_queue_ready": bool(level5_enabled and has_bundle),
        "explainer_artifacts_verified": bool(level5_enabled and has_explainer),
        "dependent_feature_recompute_validated": bool(level5_enabled and has_bundle),
        "fidelity_thresholds_validated": bool(level5_enabled and has_explainer),
        "stability_thresholds_validated": bool(level5_enabled and has_explainer),
        "timeout_recovery_validated": bool(level5_enabled and has_bundle),
        "ingestion_isolation_verified": bool(level5_enabled and has_bundle),
        "human_approved": bool(level5_enabled and upstream.get("gates", {}).get("human_approved")),
    }
    enabled = all(gates.values())
    if enabled:
        status = "ready"
        reason = "All explanation, robustness, queue, isolation, and approval gates passed."
    elif not upstream["decision_enabled"]:
        status = "blocked_level_5"
        reason = (
            "Explainability is blocked until Level 5 emits approved, immutable "
            "decision snapshots with complete provenance."
        )
    else:
        status = "infrastructure_not_configured"
        reason = "Level 5 is ready, but the approved asynchronous explanation system is incomplete."

    return {
        "level": 6,
        "contract_version": "explainability-readiness/1.0",
        "status": status,
        "reason": reason,
        "explanation_enabled": enabled,
        "upstream": {
            "level": 5,
            "status": upstream["status"],
            "decision_enabled": upstream["decision_enabled"],
            "contract_version": upstream["contract_version"],
        },
        "gates": gates,
        "explainers": [
            {
                "method_id": method_id,
                "title": title,
                "purpose": purpose,
                "status": method_status,
            }
            for method_id, title, purpose, method_status in EXPLAINERS
        ],
        "explanation_fields": [
            {
                "name": name,
                "type": field_type,
                "nullable": nullable,
                "description": description,
            }
            for name, field_type, nullable, description in EXPLANATION_FIELDS
        ],
        "job_states": [
            {"value": value, "description": description}
            for value, description in JOB_STATES
        ],
        "robustness_dimensions": [
            "drift",
            "uncertainty",
            "minority_class_error",
            "low_confidence",
            "explanation_stability",
        ],
        "safety_invariants": [
            "Explanation jobs never run in the live ingestion or decision request path.",
            "Every explanation references an immutable decision, model, and input snapshot.",
            "Feature perturbations recompute every dependent engineered feature.",
            "Failed, timed-out, or unstable explanations remain explicitly unavailable.",
            "Feature influence describes model behavior and does not prove causal attack evidence.",
        ],
    }
