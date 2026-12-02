from app.services.research_governance import research_readiness, validate_research_manifest


def test_level9_governance_foundation_is_ready_but_science_gates_fail_closed(db_session):
    status = research_readiness(db_session)
    assert status["level"] == 9
    assert status["contract_version"] == "research-governance/1.0"
    assert status["governance_foundation_ready"] is True
    assert status["fully_enabled"] is False
    assert status["summary"]["passed_gates"] == 4
    assert status["summary"]["total_gates"] == 12
    assert status["gates"]["official_dataset_manifests_verified"] is False
    assert status["gates"]["canonical_benchmark_reconciled"] is False


def test_research_manifest_schema_rejects_incomplete_or_unlocked_runs():
    errors = validate_research_manifest({"run_id": "bad-run"})
    assert errors
    assert any("required property" in error for error in errors)


def test_research_manifest_schema_accepts_complete_candidate_contract():
    digest = "a" * 64
    manifest = {
        "run_id": "run-20261118-001",
        "contract_version": "research-run/1.0",
        "dataset": {"name": "fixture-only", "snapshot_id": "snapshot-1", "manifest_sha256": digest, "license": "test", "lineage_ref": "evidence/dataset.json"},
        "split_policy": {"group_key": "capture_id", "locked_test": True, "leakage_audit_ref": "evidence/leakage.json"},
        "code_sha256": digest,
        "config_sha256": digest,
        "seed": 42,
        "feature_contract_sha256": digest,
        "metrics": {"macro_f1": 0.5},
        "evaluation": {"holdout_ref": "holdout.json", "slice_report_ref": "slices.json", "calibration_ref": "calibration.json", "error_analysis_ref": "errors.json"},
        "approval": {"status": "candidate", "approved_by": None, "security_review_ref": None},
        "rollback": {"previous_bundle_id": "bundle-previous", "procedure_ref": "runbook.md", "drill_evidence_ref": None},
    }
    assert validate_research_manifest(manifest) == []


def test_level9_counts_reviewed_labels_but_does_not_approve_them(client):
    alert_id = client.post("/api/v1/suricata", json={"timestamp": "2026-11-18T01:00:00Z", "event_type": "alert", "sensor_id": "level9-fixture", "alert": {"signature_id": 900001, "signature": "FIXTURE research candidate", "severity": 2}, "fixture": True}).json()["alert_id"]
    case_id = client.post("/api/v1/cases", json={"title": "Review research candidate", "priority": "medium", "alert_id": alert_id, "actor": "analyst"}).json()["id"]
    client.post(f"/api/v1/cases/{case_id}/labels", json={"label": "insufficient_evidence", "reviewer": "reviewer", "notes": "Not approved research evidence."})
    body = client.get("/api/v1/research/status").json()
    assert body["summary"]["reviewed_labels"] == 1
    assert body["summary"]["dataset_approved_labels"] == 0
    assert body["summary"]["registered_research_runs"] == 0


def test_level9_status_endpoint_uses_typed_contract(client):
    response = client.get("/api/v1/research/status")
    assert response.status_code == 200
    assert response.json()["lifecycle"][0] == "quarantined"
    assert response.json()["lifecycle"][-1] == "rejected"
