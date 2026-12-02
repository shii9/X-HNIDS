from app.services.decision_fusion import decision_readiness


def test_level5_readiness_is_blocked_by_missing_level4_bundle(monkeypatch):
    monkeypatch.delenv("MODEL_BUNDLE_MANIFEST", raising=False)
    monkeypatch.delenv("DECISION_POLICY_MANIFEST", raising=False)

    readiness = decision_readiness()

    assert readiness["level"] == 5
    assert readiness["status"] == "blocked_level_4"
    assert readiness["decision_enabled"] is False
    assert readiness["upstream"]["serving_enabled"] is False
    assert readiness["lifecycle_status"] == "missing"
    assert readiness["artifact_count"] == 0
    assert not any(readiness["gates"].values())
    assert readiness["snapshot_contract"] == {
        "contract_version": "decision-snapshot/1.0",
        "storage_ready": True,
        "append_only": True,
        "content_addressed": True,
        "write_mode": "approved_pipeline_only",
    }


def test_level5_contract_keeps_uncertainty_concepts_distinct(monkeypatch):
    monkeypatch.delenv("MODEL_BUNDLE_MANIFEST", raising=False)
    monkeypatch.delenv("DECISION_POLICY_MANIFEST", raising=False)

    readiness = decision_readiness()
    field_names = {field["name"] for field in readiness["decision_fields"]}
    display_states = {state["value"] for state in readiness["display_states"]}

    assert {
        "predicted_class",
        "confidence",
        "novelty_evidence",
        "abstained",
        "abstention_reason",
        "display_state",
        "correlated_severity",
        "evidence_refs",
    } == field_names
    assert display_states == {"known_attack", "suspicious", "unknown"}
    assert "unknown" not in readiness["correlation_sources"]


def test_level5_status_api_is_fail_closed(client, monkeypatch):
    monkeypatch.delenv("MODEL_BUNDLE_MANIFEST", raising=False)
    monkeypatch.delenv("DECISION_POLICY_MANIFEST", raising=False)

    response = client.get("/api/v1/decisions/status")

    assert response.status_code == 200
    body = response.json()
    assert body["contract_version"] == "decision-fusion/1.0"
    assert body["status"] == "blocked_level_4"
    assert body["decision_enabled"] is False
    assert body["gates"]["level_4_serving_enabled"] is False
