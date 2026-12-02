def test_recommendations_are_evidence_backed_and_navigation_only(client):
    response = client.get("/api/v1/recommendations")
    assert response.status_code == 200
    payload = response.json()
    assert payload["contract_version"] == "action-recommendations/1.0"
    assert payload["automation"] == "none"
    assert set(payload["signals"]) >= {
        "sensor_active", "unclosed_detections", "compatible_feature_samples",
        "level_4_serving_enabled",
    }
    level4 = next(item for item in payload["recommendations"] if item["id"] == "complete-level4-activation")
    assert level4["action"]["target"] == "Detection Models"
    assert len(level4["workflow"]) == 3
    assert payload["signals"]["level_4_serving_enabled"] is False
