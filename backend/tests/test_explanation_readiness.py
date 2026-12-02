from app.services.explanation_readiness import explanation_readiness


def test_level6_readiness_is_blocked_by_level5(monkeypatch):
    monkeypatch.delenv("MODEL_BUNDLE_MANIFEST", raising=False)

    readiness = explanation_readiness()

    assert readiness["level"] == 6
    assert readiness["status"] == "blocked_level_5"
    assert readiness["explanation_enabled"] is False
    assert readiness["upstream"]["decision_enabled"] is False
    assert readiness["gates"]["immutable_snapshot_contract_validated"] is True
    assert sum(readiness["gates"].values()) == 1


def test_level6_contract_preserves_failure_and_reliability_semantics(monkeypatch):
    monkeypatch.delenv("MODEL_BUNDLE_MANIFEST", raising=False)

    readiness = explanation_readiness()
    field_names = {field["name"] for field in readiness["explanation_fields"]}
    job_states = {state["value"] for state in readiness["job_states"]}

    assert {"fidelity", "stability", "failure_reason", "decision_ref", "input_hash"} <= field_names
    assert {"failed", "timed_out", "cancelled"} <= job_states
    assert {method["method_id"] for method in readiness["explainers"]} == {
        "permutation_shap",
        "repeated_lime",
        "surrogate",
    }


def test_level6_status_api_is_typed_and_fail_closed(client, monkeypatch):
    monkeypatch.delenv("MODEL_BUNDLE_MANIFEST", raising=False)

    response = client.get("/api/v1/explanations/status")

    assert response.status_code == 200
    body = response.json()
    assert body["contract_version"] == "explainability-readiness/1.0"
    assert body["status"] == "blocked_level_5"
    assert body["explanation_enabled"] is False
    assert body["gates"]["level_5_decision_enabled"] is False
    assert len(body["explanation_fields"]) == 12
    assert len(body["job_states"]) == 6
