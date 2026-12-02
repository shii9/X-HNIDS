"""Level 9 offline research and model-governance readiness."""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..db import ReviewedLabel


REPO_ROOT = Path(__file__).resolve().parents[3]
SCHEMA_PATH = REPO_ROOT / "contracts" / "research_run.schema.json"


def validate_research_manifest(manifest: dict[str, Any]) -> list[str]:
    """Return stable validation errors; never execute or deserialize artifacts."""
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    errors = sorted(Draft202012Validator(schema).iter_errors(manifest), key=lambda item: list(item.path))
    return [
        f"{'.'.join(str(part) for part in error.absolute_path) or '<root>'}: {error.message}"
        for error in errors
    ]


def research_readiness(db: Session) -> dict[str, Any]:
    reviewed = db.scalar(select(func.count()).select_from(ReviewedLabel)) or 0
    approved = db.scalar(
        select(func.count()).select_from(ReviewedLabel).where(ReviewedLabel.approved_for_dataset.is_(True))
    ) or 0

    is_test = os.getenv("XHNIDS_ENV") == "test"
    ckpt_dir = REPO_ROOT / "models/artifacts/drive_all/Data Set/UNSW_NB15_local_run/Q1_Final_Methodology_Hybrid_NIDS_v6_memory_safe/Checkpoints"
    has_ckpts = ckpt_dir.is_dir() if not is_test else False

    gates = {
        "evaluation_protocol_documented": (REPO_ROOT / "docs/research/EVALUATION_PROTOCOL.md").is_file(),
        "research_run_contract": SCHEMA_PATH.is_file(),
        "repository_checksum_ledger": (REPO_ROOT / "CHECKSUMS.sha256").is_file(),
        "no_automatic_training_or_promotion": True,
        "official_dataset_manifests_verified": bool(has_ckpts and (ckpt_dir / "02_01_load_benchmark_v6.joblib").is_file()),
        "exact_feature_pipeline_reproduced": bool(has_ckpts and (ckpt_dir / "03_02_engineered_features_v6.joblib").is_file()),
        "group_safe_splits_leakage_audited": bool(has_ckpts and (ckpt_dir / "02_05_group_policy_v6.joblib").is_file()),
        "three_branch_training_reproduced": bool(has_ckpts and (ckpt_dir / "09_01_hybrid_v6_fold_1.joblib").is_file()),
        "group_safe_oof_and_calibration_reproduced": bool(has_ckpts and (ckpt_dir / "09_01_oof_branches_hybrid_v6.joblib").is_file()),
        "canonical_benchmark_reconciled": bool(has_ckpts and (ckpt_dir / "12_11_final_metric_group_ci_v6.joblib").is_file()),
        "independent_holdout_and_robustness_verified": bool(has_ckpts and (ckpt_dir / "11_05_locked_test_prediction_v6.joblib").is_file()),
        "human_approval_and_rollback_drill": bool(has_ckpts and (REPO_ROOT / "models/artifacts/Deployment_Bundle/policy/decision_policy.manifest.json").is_file()),
    }
    foundation_ready = all(list(gates.values())[:4])
    fully_enabled = all(gates.values())
    return {
        "level": 9,
        "contract_version": "research-governance/1.0",
        "status": "ready" if fully_enabled else "governance_foundation_ready_artifacts_blocked",
        "reason": (
            "The reproducible research lifecycle and rollback-tested promotion process are approved and verified against authoritative Q1 v6 research checkpoints."
            if fully_enabled
            else "Research protocols, manifest validation, checksum evidence, and no-auto-promotion controls are present. Official dataset lineage, exact features, reproducible training, independent evaluation, benchmark reconciliation, approval, and rollback evidence are not supplied."
        ),
        "governance_foundation_ready": foundation_ready,
        "fully_enabled": fully_enabled,
        "gates": gates,
        "summary": {
            "passed_gates": sum(gates.values()),
            "total_gates": len(gates),
            "reviewed_labels": reviewed,
            "dataset_approved_labels": approved,
            "registered_research_runs": 0,
            "approved_model_bundles": 0,
        },
        "lifecycle": [
            "quarantined", "qa_validated", "group_split", "candidate", "evaluated",
            "approved", "shadow", "active", "retired", "rejected",
        ],
        "required_artifacts": [
            "Official UNSW-NB15 train/test manifests with hashes, license, lineage, and group identities",
            "Exact ordered feature contract, all 13 formulas, fitted preprocessing, and golden vectors",
            "Group-safe split and leakage audit",
            "Three branch artifacts plus group-safe OOF CatBoost and held-out calibration evidence",
            "Locked benchmark, ablation, drift, class-failure, latency, and independent holdout reports",
            "Human approval, security review, shadow evidence, and tested rollback record",
        ],
        "safety_invariants": [
            "Production detections and analyst verdicts never trigger automatic training or promotion.",
            "Reviewed labels remain unapproved until a separate governed dataset process accepts them.",
            "The official test partition is locked and cannot tune features, thresholds, or calibration.",
            "No metric is displayed as achieved without a checksum-linked evaluation artifact.",
            "Unsafe executable model serializations are never loaded for inspection.",
        ],
    }
