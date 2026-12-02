from app.services.platform_readiness import platform_readiness


def _analyst(*, core=True, full=False, identity=False):
    return {
        "status": "ready" if full else "operational_core_upstream_gated",
        "core_enabled": core,
        "fully_enabled": full,
        "gates": {"analyst_identity_and_rbac": identity},
    }


def test_level8_boundary_is_ready_but_production_controls_fail_closed(db_session):
    status = platform_readiness(
        db_session,
        analyst_status=_analyst(),
        database_url="sqlite:///local.db",
    )

    assert status["level"] == 8
    assert status["contract_version"] == "platform-integration/1.0"
    assert status["status"] == "software_boundary_ready_production_gated"
    assert status["software_boundary_ready"] is True
    assert status["fully_enabled"] is False
    assert status["gates"]["siem_export_contract"] is True
    assert status["gates"]["production_postgresql"] is False
    assert status["gates"]["durable_delivery_tracking"] is False
    assert set(status["budgets"].values()) == {"TBD"}


def test_wazuh_preview_preserves_alert_evidence_without_claiming_delivery(client):
    created = client.post("/api/v1/suricata", json={
        "timestamp": "2026-11-18T01:00:00Z",
        "event_type": "alert",
        "sensor_id": "level8-fixture-sensor",
        "alert": {
            "signature_id": 800001,
            "signature": "FIXTURE Level 8 export evidence",
            "severity": 2,
        },
        "fixture": True,
    })
    alert_id = created.json()["alert_id"]

    response = client.get(f"/api/v1/platform/exports/wazuh/alerts/{alert_id}")

    assert response.status_code == 200
    body = response.json()
    assert body["schema_version"] == "xhnids-wazuh-alert/1.0"
    assert body["integration"] == "wazuh"
    assert body["event"]["alert_id"] == str(alert_id)
    assert body["event"]["sensor_id"] == "level8-fixture-sensor"
    assert body["event"]["signature_id"] == "800001"
    assert body["event"]["source_type"] == "suricata"
    assert len(body["event"]["raw_hash"]) == 64
    assert body["delivery"] == {
        "state": "preview",
        "attempts": 0,
        "delivered_at": None,
        "last_error": None,
    }


def test_wazuh_preview_returns_404_for_unknown_alert(client):
    response = client.get("/api/v1/platform/exports/wazuh/alerts/999999")
    assert response.status_code == 404


def test_level8_status_endpoint_uses_typed_contract(client):
    response = client.get("/api/v1/platform/status")
    assert response.status_code == 200
    body = response.json()
    assert body["level"] == 8
    assert body["summary"]["total_gates"] == 12
    assert body["upstream"]["level_7_core_enabled"] is True
    assert body["delivery_states"][-1] == "dead_letter"
