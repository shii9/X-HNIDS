import hashlib
import json

import pytest

from app.services.decision_fusion import decision_readiness
from app.services.decision_policy import (
    DecisionPolicyValidationError,
    validate_decision_policy,
)


def _write_json(path, value):
    path.write_text(json.dumps(value), encoding="utf-8")


def build_policy(tmp_path, *, status="approved"):
    contents = {
        "calibration": {
            "method": "fixture-only",
            "validated_offline": True,
            "class_order": ["Normal", "Attack"],
        },
        "abstention_policy": {
            "validated_offline": True,
            "rules": [{"id": "fixture-rule"}],
        },
        "correlation_policy": {
            "preserve_source_meaning": True,
            "sources": ["model", "anomaly", "suricata", "context"],
            "rules": [{"id": "fixture-correlation"}],
        },
        "golden_decisions": [
            {"input_ref": f"fixture-{index}", "expected_output_sha256": f"{index:064x}"}
            for index in range(10)
        ],
    }
    artifacts = {}
    for name, value in contents.items():
        path = tmp_path / f"{name}.json"
        _write_json(path, value)
        artifacts[name] = {
            "path": path.name,
            "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        }
    manifest = {
        "policy_id": "policy-test-001",
        "version": "1.0.0",
        "contract_version": "decision-policy/1.0",
        "model_bundle_id": "bundle-test-001",
        "model_bundle_manifest_sha256": "a" * 64,
        "meta_features_ordered": ["branch_1_score"],
        "artifacts": artifacts,
        "approval": {
            "status": status,
            "approved_by": "test-reviewer" if status in {"approved", "active"} else None,
            "approved_at": "2026-11-18T00:00:00Z" if status in {"approved", "active"} else None,
            "evidence_ref": "fixture-evidence" if status in {"approved", "active"} else None,
        },
    }
    manifest_path = tmp_path / "decision-policy.json"
    _write_json(manifest_path, manifest)
    return manifest_path, manifest


def test_valid_policy_verifies_all_offline_artifacts(tmp_path):
    path, _ = build_policy(tmp_path)
    policy = validate_decision_policy(path)

    assert policy.lifecycle_status == "approved"
    assert set(policy.artifacts) == {
        "calibration", "abstention_policy", "correlation_policy", "golden_decisions"
    }


def test_policy_rejects_checksum_mismatch(tmp_path):
    path, manifest = build_policy(tmp_path)
    manifest["artifacts"]["calibration"]["sha256"] = "0" * 64
    _write_json(path, manifest)

    with pytest.raises(DecisionPolicyValidationError, match="Checksum mismatch for calibration"):
        validate_decision_policy(path)


def test_policy_rejects_path_traversal(tmp_path):
    path, manifest = build_policy(tmp_path)
    outside = tmp_path.parent / "outside-policy.json"
    _write_json(outside, {"validated_offline": True})
    manifest["artifacts"]["calibration"] = {
        "path": "../outside-policy.json",
        "sha256": hashlib.sha256(outside.read_bytes()).hexdigest(),
    }
    _write_json(path, manifest)

    with pytest.raises(DecisionPolicyValidationError, match="must stay inside"):
        validate_decision_policy(path)


def test_policy_requires_independent_correlation_sources(tmp_path):
    path, manifest = build_policy(tmp_path)
    correlation = tmp_path / "correlation_policy.json"
    _write_json(correlation, {
        "preserve_source_meaning": True,
        "sources": ["model"],
        "rules": [{"id": "invalid"}],
    })
    manifest["artifacts"]["correlation_policy"]["sha256"] = hashlib.sha256(
        correlation.read_bytes()
    ).hexdigest()
    _write_json(path, manifest)

    with pytest.raises(DecisionPolicyValidationError, match="independent evidence sources"):
        validate_decision_policy(path)


def test_policy_requires_ten_golden_decisions(tmp_path):
    path, manifest = build_policy(tmp_path)
    golden = tmp_path / "golden_decisions.json"
    _write_json(golden, [{"input_ref": "one", "expected_output_sha256": "0" * 64}])
    manifest["artifacts"]["golden_decisions"]["sha256"] = hashlib.sha256(
        golden.read_bytes()
    ).hexdigest()
    _write_json(path, manifest)

    with pytest.raises(DecisionPolicyValidationError, match="At least 10 golden decisions"):
        validate_decision_policy(path)


def test_policy_rejects_non_hex_golden_hash(tmp_path):
    path, manifest = build_policy(tmp_path)
    golden = tmp_path / "golden_decisions.json"
    decisions = json.loads(golden.read_text(encoding="utf-8"))
    decisions[0]["expected_output_sha256"] = "z" * 64
    _write_json(golden, decisions)
    manifest["artifacts"]["golden_decisions"]["sha256"] = hashlib.sha256(
        golden.read_bytes()
    ).hexdigest()
    _write_json(path, manifest)

    with pytest.raises(DecisionPolicyValidationError, match="must be SHA-256"):
        validate_decision_policy(path)


def test_valid_policy_cannot_bypass_level4(tmp_path, monkeypatch):
    path, _ = build_policy(tmp_path)
    monkeypatch.setenv("DECISION_POLICY_MANIFEST", str(path))
    monkeypatch.delenv("MODEL_BUNDLE_MANIFEST", raising=False)

    readiness = decision_readiness()

    assert readiness["policy_id"] == "policy-test-001"
    assert readiness["artifact_count"] == 4
    assert readiness["status"] == "blocked_level_4"
    assert readiness["decision_enabled"] is False
    assert readiness["gates"]["human_approved"] is True
    assert readiness["gates"]["level_4_serving_enabled"] is False
    assert readiness["gates"]["catboost_hash_verified"] is False


def test_invalid_policy_is_reported_without_enabling_decisions(tmp_path, monkeypatch):
    path, manifest = build_policy(tmp_path)
    manifest["artifacts"]["calibration"]["sha256"] = "0" * 64
    _write_json(path, manifest)
    monkeypatch.setenv("DECISION_POLICY_MANIFEST", str(path))
    monkeypatch.delenv("MODEL_BUNDLE_MANIFEST", raising=False)

    readiness = decision_readiness()

    assert readiness["lifecycle_status"] == "invalid"
    assert readiness["policy_error"].startswith("Checksum mismatch")
    assert readiness["decision_enabled"] is False

