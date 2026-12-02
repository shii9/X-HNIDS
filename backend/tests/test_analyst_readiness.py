from app.services.analyst_readiness import analyst_readiness


def _decision(enabled=False):
    return {
        "status": "ready" if enabled else "blocked_level_4",
        "decision_enabled": enabled,
    }


def _explanation(enabled=False):
    return {
        "status": "ready" if enabled else "blocked_level_5",
        "explanation_enabled": enabled,
    }


def test_level7_core_is_operational_but_production_enrichment_is_gated(db_session):
    status = analyst_readiness(
        db_session,
        decision_status=_decision(False),
        explanation_status=_explanation(False),
    )

    assert status["level"] == 7
    assert status["contract_version"] == "analyst-operations/1.0"
    assert status["status"] == "operational_core_upstream_gated"
    assert status["core_enabled"] is True
    assert status["fully_enabled"] is False
    assert all(list(status["gates"].values())[:5])
    assert status["gates"]["analyst_identity_and_rbac"] is False
    assert status["gates"]["level_5_decisions_integrated"] is False
    assert status["gates"]["level_6_explanations_integrated"] is False
    assert status["inventory"] == {
        "cases": 0,
        "open_cases": 0,
        "linked_evidence": 0,
        "reviewed_verdicts": 0,
        "case_audit_events": 0,
    }


def test_level7_status_counts_a_complete_audited_case_journey(client):
    alert_id = client.post("/api/v1/suricata", json={
        "timestamp": "2026-11-18T01:00:00Z",
        "event_type": "alert",
        "sensor_id": "level7-fixture-sensor",
        "alert": {
            "signature_id": 700001,
            "signature": "FIXTURE Level 7 evidence",
            "severity": 2,
        },
        "fixture": True,
    }).json()["alert_id"]
    created = client.post("/api/v1/cases", json={
        "title": "Review Level 7 fixture evidence",
        "priority": "medium",
        "alert_id": alert_id,
        "actor": "level7-analyst",
    })
    case_id = created.json()["id"]
    assert client.patch(f"/api/v1/cases/{case_id}", json={
        "status": "investigating",
        "owner": "level7-analyst",
        "actor": "level7-analyst",
    }).status_code == 200
    verdict = client.post(f"/api/v1/cases/{case_id}/labels", json={
        "label": "insufficient_evidence",
        "reviewer": "level7-reviewer",
        "notes": "Fixture evidence cannot establish a production verdict.",
    })
    assert verdict.status_code == 201
    assert verdict.json()["retraining_triggered"] is False

    response = client.get("/api/v1/analyst/status")

    assert response.status_code == 200
    body = response.json()
    assert body["inventory"] == {
        "cases": 1,
        "open_cases": 1,
        "linked_evidence": 1,
        "reviewed_verdicts": 1,
        "case_audit_events": 3,
    }
    assert body["core_enabled"] is True
    assert body["fully_enabled"] is False


def test_level7_full_readiness_requires_identity_decisions_and_explanations(db_session):
    status = analyst_readiness(
        db_session,
        decision_status=_decision(True),
        explanation_status=_explanation(True),
    )

    assert status["gates"]["level_5_decisions_integrated"] is True
    assert status["gates"]["level_6_explanations_integrated"] is True
    assert status["fully_enabled"] is False
    assert status["status"] == "operational_core_upstream_gated"
    assert status["gates"]["analyst_identity_and_rbac"] is False

