import hashlib
import json

from app.services.feature_integrity import extract_features, feature_status, load_contract


VALID_RECORD = {
    "protocol": " TCP ",
    "duration_s": 2.0,
    "bytes_orig": 120,
    "bytes_resp": 80,
    "pkts_orig": 3,
    "pkts_resp": 2,
}


def test_contracts_are_schema_valid_and_have_stable_canonical_hashes():
    contract = load_contract("neutral_live")
    canonical = json.dumps(contract, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    first = feature_status()
    second = feature_status()
    neutral = next(item for item in first["contracts"] if item["contract_id"] == "neutral_live")
    assert neutral["contract_sha256"] == hashlib.sha256(canonical).hexdigest()
    assert first == second


def test_neutral_live_extracts_ordered_deterministic_features():
    result = extract_features(VALID_RECORD)
    assert result.status == "feature_ready"
    assert result.compatible is True
    assert result.features == {
        "protocol_normalized": "tcp",
        "total_bytes": 200.0,
        "total_packets": 5.0,
        "orig_bytes_per_packet": 40.0,
        "resp_bytes_per_packet": 40.0,
        "byte_asymmetry": 0.2,
        "packet_asymmetry": 0.2,
        "bytes_per_second": 100.0,
    }


def test_missing_null_type_range_and_finite_values_fail_closed():
    cases = [
        ({k: v for k, v in VALID_RECORD.items() if k != "bytes_orig"}, "missing_required"),
        ({**VALID_RECORD, "bytes_orig": None}, "null_not_allowed"),
        ({**VALID_RECORD, "bytes_orig": "120"}, "type_mismatch"),
        ({**VALID_RECORD, "bytes_orig": -1}, "below_minimum"),
        ({**VALID_RECORD, "duration_s": float("inf")}, "not_finite"),
    ]
    for record, expected_code in cases:
        result = extract_features(record)
        assert result.status == "feature_incompatible"
        assert result.features == {}
        assert expected_code in {error["code"] for error in result.errors}


def test_dependency_error_never_turns_positive_bytes_into_zero_rate():
    result = extract_features({**VALID_RECORD, "pkts_orig": 0})
    assert result.status == "feature_incompatible"
    assert result.features == {}
    assert result.errors[0]["code"] == "invalid_dependency"


def test_all_zero_record_has_defined_zero_outputs():
    result = extract_features({
        "protocol": "icmp", "duration_s": 0, "bytes_orig": 0, "bytes_resp": 0,
        "pkts_orig": 0, "pkts_resp": 0,
    })
    assert result.compatible is True
    assert result.features["bytes_per_second"] == 0
    assert result.features["orig_bytes_per_packet"] == 0


def test_benchmark_contract_is_ready_with_research_features():
    """Benchmark contract is now 'ready' after model artifacts were onboarded."""
    status = feature_status()
    benchmark = next(c for c in status["contracts"] if c["contract_id"] == "benchmark_compat")
    assert benchmark["status"] == "ready"
    assert benchmark["model_compatible"] is True
    assert len(benchmark["blockers"]) == 0
    assert status["ml_serving_enabled"] is True


def test_feature_api_status_validation_and_recent_flow(client):
    status = client.get("/api/v1/features/status")
    assert status.status_code == 200
    assert status.json()["status"] == "ready"
    assert status.json()["ml_serving_enabled"] is True
    assert status.json()["feature_definitions"][0]["name"] == "protocol_normalized"

    valid = client.post("/api/v1/features/validate", json={"record": VALID_RECORD})
    assert valid.status_code == 200
    assert valid.json()["features"]["total_bytes"] == 200

    invalid = client.post("/api/v1/features/validate", json={"record": {}})
    assert invalid.status_code == 200
    assert invalid.json()["status"] == "feature_incompatible"

    flow = {
        "event_id": "feature-test-flow", "sensor_id": "fixture-sensor", "ts": "2026-10-28T00:00:00Z",
        "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "src_port": 1234, "dst_port": 443,
        "protocol": "tcp", "duration_s": 2, "bytes_orig": 120, "bytes_resp": 80,
        "pkts_orig": 3, "pkts_resp": 2, "origin": "fixture",
    }
    assert client.post("/api/v1/flows", json=flow).status_code == 201
    recent = client.get("/api/v1/features/recent?limit=1")
    assert recent.status_code == 200
    assert recent.json()["results"][0]["status"] == "feature_ready"
    assert recent.json()["results"][0]["decoder"] == "Normalized flow"
    assert recent.json()["results"][0]["flow"]["bytes_orig"] == 120

    compatible = client.get("/api/v1/features/recent?limit=1&compatible_only=true")
    assert compatible.status_code == 200
    assert compatible.json()["count"] == 1
    assert compatible.json()["results"][0]["event_id"] == "feature-test-flow"

    status_with_coverage = client.get("/api/v1/features/status").json()
    coverage = status_with_coverage["level_2_integration"]
    assert coverage["latest_compatible_flow"]["event_id"] == "feature-test-flow"
    assert coverage["sample_compatible"] >= 1
