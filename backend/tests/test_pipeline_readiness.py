from datetime import datetime, timezone

from app.db import Flow, Sensor
from app.services.pipeline_readiness import pipeline_readiness


def _live_status(active: bool):
    return {
        "active": active,
        "last_processed": (
            {"zeek_inserted": 4, "suricata_flows_inserted": 3}
            if active else None
        ),
    }


def _add_live_flow(db_session):
    db_session.add(Sensor(id="sensor-live", name="Live sensor", kind="suricata", status="active"))
    db_session.add(Flow(
        event_id="pipeline-live-flow",
        sensor_id="sensor-live",
        ts=datetime.now(timezone.utc),
        src_ip="192.0.2.10",
        dst_ip="198.51.100.20",
        src_port=51515,
        dst_port=443,
        protocol="tcp",
        duration_s=1.5,
        bytes_orig=300,
        bytes_resp=900,
        pkts_orig=3,
        pkts_resp=6,
        origin="sensor",
        raw_hash="a" * 64,
    ))
    db_session.commit()


def test_pipeline_integrates_levels_1_to_3_and_blocks_4_to_6(db_session, monkeypatch):
    monkeypatch.delenv("MODEL_BUNDLE_MANIFEST", raising=False)
    monkeypatch.delenv("DECISION_POLICY_MANIFEST", raising=False)
    _add_live_flow(db_session)

    status = pipeline_readiness(
        db_session,
        live_status_provider=lambda: _live_status(True),
    )

    assert status["contract_version"] == "pipeline-readiness/1.0"
    assert status["overall_status"] == "operational_through_level_3"
    assert status["active_through_level"] == 3
    assert status["levels_operational"] == 3
    assert len(status["stages"]) == 6
    assert len(status["links"]) == 5
    assert [stage["level"] for stage in status["stages"]] == [1, 2, 3, 4, 5, 6]
    assert all(stage["operational"] for stage in status["stages"][:3])
    assert not any(stage["operational"] for stage in status["stages"][3:])
    assert status["links"][0]["ready"] is True
    assert status["links"][1]["ready"] is True
    assert status["links"][2]["ready"] is True  # benchmark_compat is now ready
    assert status["stages"][2]["metrics"]["sample_compatible"] == 1
    assert status["stages"][2]["metrics"]["benchmark_compatible"] is True
    assert status["stages"][3]["metrics"]["artifacts"] == 0
    assert status["stages"][4]["metrics"]["policy_artifacts"] == 0
    assert status["stages"][5]["metrics"]["passed_gates"] == 1


def test_pipeline_does_not_claim_operation_without_observed_traffic(db_session, monkeypatch):
    monkeypatch.delenv("MODEL_BUNDLE_MANIFEST", raising=False)
    monkeypatch.delenv("DECISION_POLICY_MANIFEST", raising=False)

    status = pipeline_readiness(
        db_session,
        live_status_provider=lambda: _live_status(False),
    )

    assert status["active_through_level"] == 0
    assert status["fully_operational"] is False
    assert status["stages"][0]["status"] == "software_ready_no_observation"
    assert status["stages"][0]["blockers"]
    assert status["stages"][1]["blockers"]
    assert status["stages"][2]["operational"] is False


def test_pipeline_status_api_exposes_one_ordered_six_level_contract(client, monkeypatch):
    monkeypatch.delenv("MODEL_BUNDLE_MANIFEST", raising=False)
    monkeypatch.delenv("DECISION_POLICY_MANIFEST", raising=False)

    response = client.get("/api/v1/pipeline/status")

    assert response.status_code == 200
    body = response.json()
    assert body["levels_total"] == 6
    assert [stage["stage_id"] for stage in body["stages"]] == [
        "source", "collection", "features", "detection", "decision", "explanation"
    ]
    assert [(link["from_level"], link["to_level"]) for link in body["links"]] == [
        (1, 2), (2, 3), (3, 4), (4, 5), (5, 6)
    ]
    assert body["stages"][3]["operational"] is False
    assert body["stages"][4]["operational"] is False
    assert body["stages"][5]["operational"] is False

