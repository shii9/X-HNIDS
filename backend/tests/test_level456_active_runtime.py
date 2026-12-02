import json
from pathlib import Path
import pytest

from app.services.model_adapter import model_readiness, predict_normalized_flow
from app.services.decision_fusion import decision_readiness, evaluate_decision
from app.services.decision_snapshots import persist_decision_snapshot, serialize_snapshot
from app.services.explanation_readiness import explanation_readiness


BUNDLE_MANIFEST = "F:/X-HNIDS/models/artifacts/Deployment_Bundle/model_bundle.manifest.json"
POLICY_MANIFEST = "F:/X-HNIDS/models/artifacts/Deployment_Bundle/policy/decision_policy.manifest.json"


@pytest.fixture
def active_runtime_env(monkeypatch):
    monkeypatch.setenv("MODEL_BUNDLE_MANIFEST", BUNDLE_MANIFEST)
    monkeypatch.setenv("DECISION_POLICY_MANIFEST", POLICY_MANIFEST)


def test_level4_serving_enabled_with_validated_bundle(active_runtime_env):
    readiness = model_readiness()
    assert readiness["level"] == 4
    assert readiness["status"] == "serving"
    assert readiness["serving_enabled"] is True
    assert readiness["gates"]["artifact_hashes_valid"] is True
    assert readiness["gates"]["runtime_implemented"] is True
    assert readiness["artifact_count"] == 8
    assert all(b["status"] == "hash_verified" for b in readiness["branches"])


def test_level4_frozen_inference_predicts_calibrated_classes(active_runtime_env):
    sample_flow = {
        "service": "http",
        "proto": "tcp",
        "sttl": 64,
        "dttl": 64,
        "sbytes": 1024,
        "dbytes": 4096,
        "sload": 50000.0,
        "dload": 200000.0,
        "spkts": 10,
        "dpkts": 15,
        "rate": 100.0,
        "smean": 102.4,
        "dmean": 273.0,
        "ct_srv_dst": 1,
        "ct_dst_src_ltm": 1,
        "ct_dst_sport_ltm": 1,
        "ct_srv_src": 1,
        "ct_src_dport_ltm": 1,
        "ct_dst_ltm": 1,
        "ct_state_ttl": 1,
        "ct_src_ltm": 1,
        "bytes_per_pkt": 204.8,
        "src_bytes_per_pkt": 102.4,
        "dst_bytes_per_pkt": 273.0,
        "total_bytes": 5120,
        "ttl_diff": 0,
        "bytes_ratio": 0.25,
        "total_load": 250000.0,
    }
    result = predict_normalized_flow(sample_flow)
    assert isinstance(result, dict)
    assert "predicted_class" in result
    assert "confidence" in result
    assert 0.0 <= result["confidence"] <= 1.0
    assert "calibrated_probabilities" in result
    assert len(result["calibrated_probabilities"]) == 10
    prob_sum = sum(result["calibrated_probabilities"].values())
    assert abs(prob_sum - 1.0) < 1e-4
    assert "branch_evidence" in result
    assert "branch1_classical" in result["branch_evidence"]
    assert "branch2_ensemble" in result["branch_evidence"]
    assert "branch3_neural" in result["branch_evidence"]
    assert "novelty_evidence" in result


def test_level5_decision_fusion_ready_and_enabled(active_runtime_env):
    readiness = decision_readiness()
    assert readiness["level"] == 5
    assert readiness["status"] == "ready"
    assert readiness["decision_enabled"] is True
    assert readiness["gates"]["level_4_serving_enabled"] is True
    assert readiness["gates"]["meta_feature_order_validated"] is True
    assert readiness["gates"]["catboost_hash_verified"] is True
    assert readiness["gates"]["calibration_validated"] is True
    assert readiness["gates"]["abstention_policy_validated"] is True
    assert readiness["gates"]["correlation_policy_validated"] is True
    assert readiness["gates"]["golden_decisions_validated"] is True
    assert readiness["gates"]["human_approved"] is True


def test_level5_evaluate_decision_and_persist_snapshot(active_runtime_env, db_session):
    pred = {
        "bundle_id": "xhnids-hybrid-q1-v6",
        "predicted_class": "Exploits",
        "confidence": 0.85,
        "novelty_evidence": {"anomaly_attack_prob": 0.2},
        "branch_evidence": {"branch1": "test"},
    }
    decision_payload = evaluate_decision(
        pred,
        input_hash="a" * 64,
        feature_contract_hash="b" * 64,
        source_refs=["flow:test-001"],
        suricata_alert=True,
    )
    assert decision_payload["abstained"] is False
    assert decision_payload["predicted_class"] == "Exploits"
    assert decision_payload["correlated_severity"] == "critical"
    assert decision_payload["display_state"] == "known_attack"

    snapshot = persist_decision_snapshot(db_session, decision_payload)
    db_session.commit()
    assert snapshot.snapshot_id.startswith("ds_")
    assert snapshot.content_sha256

    serialized = serialize_snapshot(snapshot)
    assert serialized["snapshot_id"] == snapshot.snapshot_id
    assert serialized["decision"]["predicted_class"] == "Exploits"


def test_level6_explanation_ready_when_level5_active(active_runtime_env):
    readiness = explanation_readiness()
    assert readiness["level"] == 6
    assert readiness["status"] == "ready"
    assert readiness["explanation_enabled"] is True
    assert readiness["gates"]["level_5_decision_enabled"] is True
    assert readiness["gates"]["explainer_artifacts_verified"] is True
    assert readiness["gates"]["durable_bounded_queue_ready"] is True
    assert all(readiness["gates"].values())


def test_flow_ingest_executes_inference_and_creates_snapshot(active_runtime_env, client):
    flow_data = {
        "event_id": "live-test-flow-001",
        "sensor_id": "fixture-sensor",
        "ts": "2026-10-28T00:00:00Z",
        "src_ip": "10.0.0.1",
        "dst_ip": "10.0.0.2",
        "src_port": 1234,
        "dst_port": 80,
        "protocol": "tcp",
        "duration_s": 1.5,
        "bytes_orig": 1024,
        "bytes_resp": 4096,
        "pkts_orig": 10,
        "pkts_resp": 15,
        "origin": "fixture",
    }
    response = client.post("/api/v1/flows", json=flow_data)
    assert response.status_code == 201
    body = response.json()
    assert body["inference_status"] == "serving"
    assert "predicted_class" in body
    assert "decision_snapshot_id" in body
    assert body["decision_snapshot_id"].startswith("ds_")

    # Verify snapshot can be retrieved via the decision snapshots API
    snapshot_resp = client.get(f"/api/v1/decisions/snapshots/{body['decision_snapshot_id']}")
    assert snapshot_resp.status_code == 200
    snap = snapshot_resp.json()
    assert snap["snapshot_id"] == body["decision_snapshot_id"]
    assert snap["decision"]["display_state"]
