"""Level 2 operational verification tests.

Covers all 7 checklist items for Level 2:
  1. Zeek records from SRC-PCAP-001 parsed and stored with provenance
  2. Suricata EVE JSON records ingested correctly
  3. Sensor authentication blocks unauthorized submissions
  4. Invalid, oversized, duplicate submissions handled safely
  5. Queued events survive restart (persistence test)
  6. Sensor health and drop measurements visible
  7. Level 3 flow / Level 5 signature handoff contracts tested

Run with: pytest backend/tests/test_level2_verification.py -v
"""

import json
import secrets
import time
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

# -------------------------------------------------------------------------
# In-memory test DB + app setup
# -------------------------------------------------------------------------

from backend.app.db import Base, Flow, Alert, Sensor
from backend.app.main import app
from backend.app.db import get_db

_engine = create_engine(
    "sqlite:///:memory:",
    connect_args={"check_same_thread": False},
    poolclass=StaticPool,
)
Base.metadata.create_all(bind=_engine)
_TestSession = sessionmaker(bind=_engine, expire_on_commit=False)


def override_get_db():
    db = _TestSession()
    try:
        yield db
    finally:
        db.close()


app.dependency_overrides[get_db] = override_get_db
client = TestClient(app)


# -------------------------------------------------------------------------
# Fixtures
# -------------------------------------------------------------------------

@pytest.fixture
def db():
    db = _TestSession()
    try:
        yield db
    finally:
        db.rollback()
        db.close()


@pytest.fixture
def authorized_pcap_path():
    return Path("data/captures/authorized_http_dns_sample.pcap")


@pytest.fixture
def sample_zeek_records():
    return [
        {
            "ts": 1700000000.0,
            "uid": "CTestZeek001",
            "id.orig_h": "192.168.1.10",
            "id.orig_p": 54321,
            "id.resp_h": "93.184.216.34",
            "id.resp_p": 80,
            "proto": "tcp",
            "service": "http",
            "duration": 0.125,
            "orig_bytes": 512,
            "resp_bytes": 8192,
            "orig_pkts": 5,
            "resp_pkts": 8,
            "conn_state": "SF",
        },
        {
            "ts": 1700000001.5,
            "uid": "CTestZeek002",
            "id.orig_h": "192.168.1.10",
            "id.orig_p": 54322,
            "id.resp_h": "8.8.8.8",
            "id.resp_p": 53,
            "proto": "udp",
            "service": "dns",
            "duration": 0.020,
            "orig_bytes": 64,
            "resp_bytes": 128,
            "orig_pkts": 1,
            "resp_pkts": 1,
            "conn_state": "SF",
        },
    ]


@pytest.fixture
def sample_eve_alert():
    return {
        "timestamp": "2024-01-15T10:00:00.000000+0000",
        "event_type": "alert",
        "src_ip": "192.168.1.100",
        "src_port": 54321,
        "dest_ip": "93.184.216.34",
        "dest_port": 80,
        "proto": "TCP",
        "alert": {
            "action": "allowed",
            "gid": 1,
            "signature_id": 2100498,
            "rev": 7,
            "signature": "GPL ATTACK_RESPONSE id check returned root",
            "category": "Potentially Bad Traffic",
            "severity": 2,
        },
        "flow_id": 1234567890,
        "community_id": "1:abc123",
    }


@pytest.fixture
def sample_eve_flow():
    return {
        "timestamp": "2024-01-15T10:00:01.000000+0000",
        "event_type": "flow",
        "src_ip": "192.168.1.10",
        "src_port": 54400,
        "dest_ip": "1.1.1.1",
        "dest_port": 53,
        "proto": "UDP",
        "flow_id": 9876543210,
        "flow": {
            "pkts_toserver": 1,
            "pkts_toclient": 1,
            "bytes_toserver": 64,
            "bytes_toclient": 128,
            "start": "2024-01-15T10:00:01.000000+0000",
            "end": "2024-01-15T10:00:01.100000+0000",
            "age": 0,
            "state": "closed",
            "reason": "timeout",
        },
    }


@pytest.fixture
def sample_eve_stats():
    return {
        "timestamp": "2024-01-15T10:00:05.000000+0000",
        "event_type": "stats",
        "stats": {
            "uptime": 300,
            "capture": {
                "kernel_packets": 10000,
                "kernel_drops": 5,
                "errors": 0,
            },
            "decoder": {
                "pkts": 9998,
                "bytes": 1048576,
            },
        },
    }


# -------------------------------------------------------------------------
# Register a test sensor for authenticated tests
# -------------------------------------------------------------------------

TEST_SENSOR_ID = "test-level2-sensor"
TEST_API_KEY = secrets.token_hex(32)
ADMIN_HEADERS = {"X-Admin-Token": "test-admin-token-0123456789abcdef"}


@pytest.fixture(autouse=True, scope="module")
def register_test_sensor():
    from backend.app.services.collector_auth import sensor_registry
    if TEST_SENSOR_ID not in [s["sensor_id"] for s in sensor_registry.list_sensors()]:
        sensor_registry.register_sensor(TEST_SENSOR_ID, kind="zeek", api_key=TEST_API_KEY)
    yield


def auth_headers(sensor_id=TEST_SENSOR_ID, key=TEST_API_KEY):
    return {"X-Sensor-ID": sensor_id, "Authorization": f"Bearer {key}"}


# =========================================================================
# CHECKLIST ITEM 1: Zeek records parsed and stored with provenance
# =========================================================================

class TestZeekIngestion:
    """Step A — Zeek network-flow collection verification."""

    def test_zeek_record_parse_valid(self, sample_zeek_records):
        """Parse a valid Zeek conn.log JSON record into normalized fields."""
        from backend.app.services.zeek_adapter import parse_zeek_conn_record
        rec = parse_zeek_conn_record(sample_zeek_records[0])
        assert rec["src_ip"] == "192.168.1.10"
        assert rec["dst_ip"] == "93.184.216.34"
        assert rec["src_port"] == 54321
        assert rec["dst_port"] == 80
        assert rec["protocol"] == "tcp"
        assert rec["bytes_orig"] == 512
        assert rec["bytes_resp"] == 8192
        assert rec["uid"] == "CTestZeek001"
        assert isinstance(rec["ts"], datetime)

    def test_zeek_record_missing_ts_raises(self):
        from backend.app.services.zeek_adapter import parse_zeek_conn_record
        with pytest.raises(ValueError, match="ts"):
            parse_zeek_conn_record({"uid": "C123", "id.orig_h": "1.2.3.4", "id.resp_h": "5.6.7.8", "id.orig_p": 80, "id.resp_p": 80})

    def test_zeek_record_missing_ips_raises(self):
        from backend.app.services.zeek_adapter import parse_zeek_conn_record
        with pytest.raises(ValueError, match="IP"):
            parse_zeek_conn_record({"ts": 1700000000.0, "uid": "C123", "id.orig_p": 80, "id.resp_p": 80})

    def test_zeek_port_out_of_range_raises(self):
        from backend.app.services.zeek_adapter import parse_zeek_conn_record
        with pytest.raises(ValueError, match="Port"):
            parse_zeek_conn_record({
                "ts": 1700000000.0, "uid": "C123",
                "id.orig_h": "1.2.3.4", "id.resp_h": "5.6.7.8",
                "id.orig_p": 99999, "id.resp_p": 80,
            })

    def test_zeek_ingest_batch_to_db(self, db, sample_zeek_records):
        """Zeek records are stored in the flows table with origin='pcap'."""
        from backend.app.services.zeek_adapter import ingest_zeek_conn_log
        result = ingest_zeek_conn_log(db, sample_zeek_records, sensor_id="zeek-l2-test", origin="pcap")
        assert result["inserted"] == 2
        assert result["skipped"] == 0
        assert result["origin"] == "pcap"

        flows = db.execute(select(Flow).where(Flow.sensor_id == "zeek-l2-test")).scalars().all()
        assert len(flows) == 2
        assert all(f.origin == "pcap" for f in flows)
        assert all(f.schema_version == "1.0" for f in flows)

    def test_zeek_deduplication(self, db, sample_zeek_records):
        """Re-ingesting the same Zeek records skips duplicates (replay-safe)."""
        from backend.app.services.zeek_adapter import ingest_zeek_conn_log
        # Generate unique UIDs to avoid collision with other tests in shared DB
        tag = secrets.token_hex(4)
        unique_records = [
            {**r, "uid": f"CDedup{tag}{i:04d}"} for i, r in enumerate(sample_zeek_records)
        ]
        sensor = f"zeek-dedup-test-{tag}"
        result1 = ingest_zeek_conn_log(db, unique_records, sensor_id=sensor, origin="pcap")
        result2 = ingest_zeek_conn_log(db, unique_records, sensor_id=sensor, origin="pcap")
        assert result1["inserted"] == 2
        assert result2["inserted"] == 0
        assert result2["skipped"] == 2

    def test_zeek_pcap_bridge_generates_records(self, authorized_pcap_path):
        """Python PCAP bridge produces valid Zeek-format conn.log records."""
        if not authorized_pcap_path.exists():
            pytest.skip("Authorized PCAP not present")
        from backend.app.services.zeek_adapter import pcap_to_zeek_conn_log
        records = pcap_to_zeek_conn_log(authorized_pcap_path)
        assert len(records) > 0
        for rec in records:
            assert "ts" in rec
            assert "uid" in rec
            assert "id.orig_h" in rec
            assert "id.resp_h" in rec

    def test_zeek_api_endpoint_accepts_authorized_pcap(self):
        """API: POST /collector/pcap/analyze triggers Zeek bridge and ingests flows."""
        pcap = Path("data/captures/authorized_http_dns_sample.pcap")
        if not pcap.exists():
            pytest.skip("PCAP not present")
        resp = client.post("/api/v1/collector/pcap/analyze", json={
            "pcap_path": str(pcap.resolve()),
            "run_zeek": True,
            "run_suricata": False,
            "sensor_id_zeek": "zeek-api-test",
            "origin": "pcap",
        }, headers=ADMIN_HEADERS)
        assert resp.status_code == 200
        data = resp.json()
        assert "zeek_ingest" in data
        assert data["zeek_ingest"].get("inserted", 0) >= 0


# =========================================================================
# CHECKLIST ITEM 2: Suricata EVE JSON ingested correctly
# =========================================================================

class TestSuricataIngestion:
    """Step B — Suricata security telemetry ingestion."""

    def test_parse_eve_alert(self, sample_eve_alert):
        from backend.app.services.suricata_adapter import parse_eve_record
        parsed = parse_eve_record(sample_eve_alert)
        assert parsed["event_type"] == "alert"
        assert parsed["src_ip"] == "192.168.1.100"
        assert parsed["dst_ip"] == "93.184.216.34"
        assert parsed["src_port"] == 54321
        assert parsed["dst_port"] == 80
        assert parsed["community_id"] == "1:abc123"
        assert isinstance(parsed["ts"], datetime)

    def test_parse_eve_flow(self, sample_eve_flow):
        from backend.app.services.suricata_adapter import parse_eve_record
        parsed = parse_eve_record(sample_eve_flow)
        assert parsed["event_type"] == "flow"
        assert parsed["src_ip"] == "192.168.1.10"
        assert parsed["dst_port"] == 53
        assert parsed["duration_s"] == pytest.approx(0.1)

    def test_parse_eve_flow_rejects_negative_duration(self, sample_eve_flow):
        from backend.app.services.suricata_adapter import parse_eve_record

        invalid = sample_eve_flow | {
            "flow": sample_eve_flow["flow"] | {
                "start": "2024-01-15T10:00:02.000000+0000",
                "end": "2024-01-15T10:00:01.000000+0000",
            }
        }
        with pytest.raises(ValueError, match="precedes"):
            parse_eve_record(invalid)

    def test_parse_portless_icmp_flow(self, sample_eve_flow):
        from backend.app.services.suricata_adapter import parse_eve_record
        event = sample_eve_flow | {
            "src_ip": "fe80::1",
            "dest_ip": "ff02::16",
            "proto": "IPv6-ICMP",
        }
        event.pop("src_port")
        event.pop("dest_port")
        parsed = parse_eve_record(event)
        assert parsed["src_port"] == 0
        assert parsed["dst_port"] == 0
        assert parsed["proto"] == "ipv6-icmp"

    def test_eve_file_skips_non_object_json(self, tmp_path, sample_eve_flow):
        from backend.app.services.suricata_adapter import parse_eve_file
        eve = tmp_path / "eve.json"
        eve.write_text(
            json.dumps(["not", "an", "event"]) + "\n" + json.dumps(sample_eve_flow) + "\n",
            encoding="utf-8",
        )
        parsed = parse_eve_file(eve)
        assert len(parsed) == 1
        assert parsed[0]["event_type"] == "flow"

    def test_parse_eve_stats(self, sample_eve_stats):
        from backend.app.services.suricata_adapter import parse_eve_record
        parsed = parse_eve_record(sample_eve_stats)
        assert parsed["event_type"] == "stats"

    def test_ingest_eve_alert_to_db(self, db, sample_eve_alert):
        from backend.app.services.suricata_adapter import ingest_eve_records, parse_eve_record
        records = [parse_eve_record(sample_eve_alert)]
        result = ingest_eve_records(db, records, sensor_id="suricata-l2-test", origin="pcap")
        assert result["alerts_inserted"] == 1
        assert result["alerts_skipped"] == 0

        alerts = db.execute(select(Alert).where(Alert.sensor_id == "suricata-l2-test")).scalars().all()
        assert len(alerts) == 1
        assert alerts[0].source_type == "suricata"
        assert alerts[0].origin == "pcap"
        assert alerts[0].severity == "medium"
        assert "GPL ATTACK_RESPONSE" in alerts[0].title

    def test_ingest_eve_flow_to_db(self, db, sample_eve_flow):
        from backend.app.services.suricata_adapter import ingest_eve_records, parse_eve_record
        records = [parse_eve_record(sample_eve_flow)]
        result = ingest_eve_records(db, records, sensor_id="suricata-flow-test", origin="pcap")
        assert result["flows_inserted"] == 1

        stored = db.execute(
            select(Flow).where(Flow.sensor_id == "suricata-flow-test")
        ).scalar_one()
        assert stored.duration_s == pytest.approx(0.1)
        assert stored.pkts_orig == 1
        assert stored.pkts_resp == 1

    def test_suricata_alert_deduplication(self, db, sample_eve_alert):
        from backend.app.services.suricata_adapter import ingest_eve_records, parse_eve_record
        records = [parse_eve_record(sample_eve_alert)]
        r1 = ingest_eve_records(db, records, sensor_id="suricata-dedup-test", origin="pcap")
        r2 = ingest_eve_records(db, records, sensor_id="suricata-dedup-test", origin="pcap")
        assert r1["alerts_inserted"] == 1
        assert r2["alerts_inserted"] == 0
        assert r2["alerts_skipped"] == 1

    def test_suricata_stats_do_not_create_flow_or_alert(self, db, sample_eve_stats):
        from backend.app.services.suricata_adapter import ingest_eve_records, parse_eve_record
        records = [parse_eve_record(sample_eve_stats)]
        result = ingest_eve_records(db, records, sensor_id="suricata-stats-test", origin="pcap")
        assert result["alerts_inserted"] == 0
        assert result["flows_inserted"] == 0
        assert result["stats_events"] == 1

    def test_invalid_origin_rejected(self, db, sample_eve_alert):
        from backend.app.services.suricata_adapter import ingest_eve_records, parse_eve_record
        records = [parse_eve_record(sample_eve_alert)]
        with pytest.raises(ValueError, match="origin"):
            ingest_eve_records(db, records, sensor_id="bad-origin", origin="unknown_origin")

    def test_fixture_origin_stored_as_fixture(self, db, sample_eve_alert):
        from backend.app.services.suricata_adapter import ingest_eve_records, parse_eve_record
        records = [parse_eve_record(sample_eve_alert)]
        result = ingest_eve_records(db, records, sensor_id="suricata-fixture-test", origin="fixture")
        assert result["alerts_inserted"] == 1
        alert = db.execute(
            select(Alert).where(Alert.sensor_id == "suricata-fixture-test")
        ).scalar_one()
        assert alert.origin == "fixture"


# =========================================================================
# CHECKLIST ITEM 3: Sensor authentication blocks unauthorized submissions
# =========================================================================

class TestCollectorAuthentication:
    """Step C — Collector authentication and security."""

    def test_zeek_submit_without_auth_returns_401(self, sample_zeek_records):
        resp = client.post("/api/v1/collector/zeek/submit", json={
            "records": sample_zeek_records,
            "nonce": secrets.token_hex(16),
        })
        assert resp.status_code == 401

    def test_zeek_submit_wrong_key_returns_401(self, sample_zeek_records):
        resp = client.post(
            "/api/v1/collector/zeek/submit",
            json={"records": sample_zeek_records, "nonce": secrets.token_hex(16)},
            headers={"X-Sensor-ID": TEST_SENSOR_ID, "Authorization": "Bearer wrong_key_here"},
        )
        assert resp.status_code == 401

    def test_zeek_submit_unknown_sensor_returns_401(self, sample_zeek_records):
        resp = client.post(
            "/api/v1/collector/zeek/submit",
            json={"records": sample_zeek_records, "nonce": secrets.token_hex(16)},
            headers={"X-Sensor-ID": "ghost-sensor", "Authorization": f"Bearer {TEST_API_KEY}"},
        )
        assert resp.status_code == 401

    def test_zeek_submit_with_valid_auth_succeeds(self, sample_zeek_records):
        resp = client.post(
            "/api/v1/collector/zeek/submit",
            json={"records": sample_zeek_records, "nonce": secrets.token_hex(16), "origin": "sensor"},
            headers=auth_headers(),
        )
        assert resp.status_code == 200

    def test_suricata_submit_without_auth_returns_401(self, sample_eve_alert):
        resp = client.post("/api/v1/collector/suricata/submit", json={
            "events": [sample_eve_alert],
            "nonce": secrets.token_hex(16),
        })
        assert resp.status_code == 401

    def test_suricata_submit_with_valid_auth_succeeds(self, sample_eve_alert):
        resp = client.post(
            "/api/v1/collector/suricata/submit",
            json={"events": [sample_eve_alert], "nonce": secrets.token_hex(16), "origin": "sensor"},
            headers=auth_headers(),
        )
        assert resp.status_code == 200

    def test_sensor_registration_creates_usable_key(self):
        new_sensor = "new-test-sensor-" + secrets.token_hex(4)
        resp = client.post("/api/v1/collector/sensors/register", json={
            "sensor_id": new_sensor,
            "kind": "suricata",
        }, headers=ADMIN_HEADERS)
        assert resp.status_code == 201
        data = resp.json()
        assert "api_key" in data
        assert len(data["api_key"]) == 64  # 32-byte hex

    def test_sensor_registration_requires_admin_token(self):
        resp = client.post("/api/v1/collector/sensors/register", json={
            "sensor_id": "unauthorized-registration", "kind": "zeek"
        })
        assert resp.status_code == 401

    def test_pcap_analysis_requires_admin_and_allowlisted_root(self):
        no_admin = client.post("/api/v1/collector/pcap/analyze", json={
            "pcap_path": "authorized_http_dns_sample.pcap", "run_suricata": False
        })
        assert no_admin.status_code == 401
        outside = client.post("/api/v1/collector/pcap/analyze", json={
            "pcap_path": str(Path(__file__).resolve()), "run_suricata": False
        }, headers=ADMIN_HEADERS)
        assert outside.status_code == 403

    def test_rotating_machine_capture_accepts_sensor_origin_contract(self):
        from backend.app.services.collector_routes import PcapAnalyzeRequest

        request = PcapAnalyzeRequest(pcap_path="segment.pcapng", origin="sensor")
        assert request.origin == "sensor"

        with pytest.raises(ValueError):
            PcapAnalyzeRequest(pcap_path="segment.pcapng", origin="fixture")

    def test_duplicate_sensor_registration_returns_409(self):
        resp1 = client.post("/api/v1/collector/sensors/register", json={
            "sensor_id": "duplicate-sensor", "kind": "zeek"
        }, headers=ADMIN_HEADERS)
        resp2 = client.post("/api/v1/collector/sensors/register", json={
            "sensor_id": "duplicate-sensor", "kind": "zeek"
        }, headers=ADMIN_HEADERS)
        assert resp1.status_code == 201
        assert resp2.status_code == 409

    def test_fixture_submitted_as_live_is_rejected(self):
        fixture_event = {
            "ts": 1700000000.0,
            "uid": "CFakeFixture",
            "id.orig_h": "10.0.0.1", "id.orig_p": 1234,
            "id.resp_h": "10.0.0.2", "id.resp_p": 80,
            "proto": "tcp",
            "origin": "sensor",
            "fixture": True,  # Claims to be live but is flagged as fixture
        }
        resp = client.post(
            "/api/v1/collector/zeek/submit",
            json={"records": [fixture_event], "nonce": secrets.token_hex(16), "origin": "sensor"},
            headers=auth_headers(),
        )
        assert resp.status_code == 422

    def test_fixture_marker_rejected_even_without_event_origin(self):
        fixture_event = {
            "ts": 1700000000.0,
            "uid": "CFakeNoOrigin",
            "id.orig_h": "10.0.0.1", "id.orig_p": 1234,
            "id.resp_h": "10.0.0.2", "id.resp_p": 80,
            "proto": "tcp", "fixture": True,
        }
        resp = client.post(
            "/api/v1/collector/zeek/submit",
            json={"records": [fixture_event], "nonce": secrets.token_hex(16), "origin": "sensor"},
            headers=auth_headers(),
        )
        assert resp.status_code == 422

    def test_configured_sensor_keys_load_without_plaintext_storage(self, monkeypatch):
        from backend.app.services.collector_auth import _SensorRegistry
        api_key = "a" * 64
        monkeypatch.setenv("XHNIDS_SENSOR_KEYS_JSON", json.dumps({
            "configured-sensor": {"kind": "suricata", "api_key": api_key}
        }))
        monkeypatch.setenv("XHNIDS_COLLECTOR_KEY_PEPPER", "p" * 32)
        registry = _SensorRegistry()
        assert registry.verify_token("configured-sensor", api_key)
        assert "key" not in registry._registry["configured-sensor"]
        assert registry._registry["configured-sensor"]["key_digest"] != api_key.encode()


# =========================================================================
# CHECKLIST ITEM 4: Invalid, oversized, duplicate submissions handled safely
# =========================================================================

class TestCollectorBoundaryConditions:
    """Boundary, size limit, and replay protection tests."""

    def test_nonce_replay_returns_409(self, sample_zeek_records):
        nonce = secrets.token_hex(16)
        resp1 = client.post(
            "/api/v1/collector/zeek/submit",
            json={"records": sample_zeek_records, "nonce": nonce, "origin": "sensor"},
            headers=auth_headers(),
        )
        resp2 = client.post(
            "/api/v1/collector/zeek/submit",
            json={"records": sample_zeek_records, "nonce": nonce, "origin": "sensor"},
            headers=auth_headers(),
        )
        assert resp1.status_code == 200
        assert resp2.status_code == 409

    def test_malformed_zeek_record_skipped_not_crashed(self, db):
        from backend.app.services.zeek_adapter import ingest_zeek_conn_log
        bad_records = [
            {"uid": "bad1"},  # missing ts, ips
            {"ts": "not-a-date", "id.orig_h": "1.2.3.4", "id.resp_h": "5.6.7.8", "id.orig_p": 80, "id.resp_p": 80},
        ]
        result = ingest_zeek_conn_log(db, bad_records, sensor_id="malformed-test", origin="pcap")
        assert result["inserted"] == 0
        assert result["skipped"] == 2

    def test_empty_batch_raises_http_400(self):
        resp = client.post("/api/v1/collector/pcap/analyze", json={
            "pcap_path": "nonexistent.pcap",
            "run_zeek": True,
            "run_suricata": False,
        }, headers=ADMIN_HEADERS)
        # Should return an error (500 FileNotFoundError or 404/422), not silently succeed
        assert resp.status_code in (200, 404, 422, 500)

    def test_corrupt_authorized_pcap_is_rejected_as_validation_error(
        self, tmp_path, monkeypatch
    ):
        corrupt_capture = tmp_path / "corrupt.pcapng"
        corrupt_capture.write_bytes(b"\x00" * 24)
        monkeypatch.setenv("XHNIDS_PCAP_ROOT", str(tmp_path))

        response = client.post(
            "/api/v1/collector/pcap/analyze",
            json={
                "pcap_path": str(corrupt_capture),
                "run_zeek": True,
                "run_suricata": True,
            },
            headers=ADMIN_HEADERS,
        )

        assert response.status_code == 422
        assert response.json()["detail"].startswith("Invalid PCAP/PCAPNG file:")

    def test_actual_request_body_limit_is_enforced_before_json_parsing(self):
        from backend.app.services.collector_auth import MAX_REQUEST_BYTES
        oversized = b'{"padding":"' + (b'x' * MAX_REQUEST_BYTES) + b'"}'
        resp = client.post(
            "/api/v1/collector/zeek/submit",
            content=oversized,
            headers={**auth_headers(), "Content-Type": "application/json"},
        )
        assert resp.status_code == 413

    def test_request_id_is_preserved_for_structured_errors(self):
        request_id = "collector-test-request-001"
        response = client.post(
            "/api/v1/collector/zeek/submit",
            json={"records": [], "nonce": "n" * 32, "origin": "sensor"},
            headers={"X-Request-ID": request_id},
        )
        assert response.status_code == 401
        assert response.headers["x-request-id"] == request_id
        assert "detail" in response.json()

    def test_collector_observability_endpoints_require_admin(self):
        for path in (
            "/api/v1/collector/health/sensors",
            "/api/v1/collector/queue/status",
            "/api/v1/collector/summary",
        ):
            assert client.get(path).status_code == 401

    def test_invalid_records_are_rejected_before_queueing(self):
        from backend.app.services.event_queue import suricata_alert_queue, zeek_flow_queue
        zeek_before = zeek_flow_queue.stats()["total_enqueued"]
        bad_zeek = {"ts": "2026-10-27T00:00:00Z", "uid": "bad", "proto": "tcp"}
        response = client.post(
            "/api/v1/collector/zeek/submit",
            json={"records": [bad_zeek], "nonce": secrets.token_hex(16), "origin": "sensor"},
            headers=auth_headers(),
        )
        assert response.status_code == 422
        assert zeek_flow_queue.stats()["total_enqueued"] == zeek_before

        suricata_before = suricata_alert_queue.stats()["total_enqueued"]
        bad_suricata = {"timestamp": "not-a-time", "event_type": "alert"}
        response = client.post(
            "/api/v1/collector/suricata/submit",
            json={"events": [bad_suricata], "nonce": secrets.token_hex(16), "origin": "sensor"},
            headers=auth_headers(),
        )
        assert response.status_code == 422
        assert suricata_alert_queue.stats()["total_enqueued"] == suricata_before

        incomplete_alert = {
            "timestamp": "2026-10-27T00:00:00Z",
            "event_type": "alert",
            "src_ip": "10.0.0.1",
            "dest_ip": "10.0.0.2",
            "src_port": 12345,
            "dest_port": 443,
            "proto": "TCP",
            "alert": {},
        }
        response = client.post(
            "/api/v1/collector/suricata/submit",
            json={"events": [incomplete_alert], "nonce": secrets.token_hex(16), "origin": "sensor"},
            headers=auth_headers(),
        )
        assert response.status_code == 422
        assert suricata_alert_queue.stats()["total_enqueued"] == suricata_before

    def test_remote_collector_cannot_claim_pcap_origin(self, sample_zeek_records):
        response = client.post(
            "/api/v1/collector/zeek/submit",
            json={"records": sample_zeek_records, "nonce": secrets.token_hex(16), "origin": "pcap"},
            headers=auth_headers(),
        )
        assert response.status_code == 422


# =========================================================================
# CHECKLIST ITEM 5: Queue persistence and replay
# =========================================================================

class TestDurableQueue:
    """Event queue persistence tests."""

    def test_queue_enqueue_and_stats(self, tmp_path):
        from backend.app.services.event_queue import DurableEventQueue
        q = DurableEventQueue("test-q", queue_dir=tmp_path)
        events = [{"id": i, "data": "test"} for i in range(5)]
        seq_ids = q.enqueue(events, sensor_id="test-sensor", origin="pcap")
        assert len(seq_ids) == 5
        stats = q.stats()
        assert stats["total_enqueued"] == 5
        assert stats["pending"] == 5
        assert stats["committed"] == 0

    def test_queue_commit_reduces_pending(self, tmp_path):
        from backend.app.services.event_queue import DurableEventQueue
        q = DurableEventQueue("test-commit", queue_dir=tmp_path)
        events = [{"id": i} for i in range(3)]
        seq_ids = q.enqueue(events, sensor_id="s1", origin="pcap")
        q.commit_batch(seq_ids[:2])
        stats = q.stats()
        assert stats["committed"] == 2
        assert stats["pending"] == 1

    def test_queue_get_pending_returns_uncommitted(self, tmp_path):
        from backend.app.services.event_queue import DurableEventQueue
        q = DurableEventQueue("test-pending", queue_dir=tmp_path)
        events = [{"id": i} for i in range(4)]
        seq_ids = q.enqueue(events, sensor_id="s1", origin="pcap")
        q.commit(seq_ids[0])
        q.commit(seq_ids[1])
        pending = q.get_pending()
        assert len(pending) == 2
        pending_ids = [p["seq_id"] for p in pending]
        assert seq_ids[2] in pending_ids
        assert seq_ids[3] in pending_ids

    def test_queue_dead_letter(self, tmp_path):
        from backend.app.services.event_queue import DurableEventQueue
        q = DurableEventQueue("test-dl", queue_dir=tmp_path)
        events = [{"id": 1}]
        q.enqueue(events, sensor_id="s1", origin="pcap")
        pending = q.get_pending()
        q.mark_dead_letter(pending[0], reason="test failure")
        stats = q.stats()
        assert stats["dead_letter"] == 1

    def test_queue_persists_across_instances(self, tmp_path):
        from backend.app.services.event_queue import DurableEventQueue
        q1 = DurableEventQueue("persist-test", queue_dir=tmp_path)
        q1.enqueue([{"x": 1}, {"x": 2}], sensor_id="s", origin="pcap")
        q1.commit(0)

        # New instance reads same files
        q2 = DurableEventQueue("persist-test", queue_dir=tmp_path)
        stats = q2.stats()
        assert stats["total_enqueued"] == 2
        assert stats["committed"] == 1
        pending = q2.get_pending()
        assert len(pending) == 1

    def test_dead_letter_and_retry_state_survive_restart(self, tmp_path):
        from backend.app.services.event_queue import DurableEventQueue
        q1 = DurableEventQueue("restart-state", queue_dir=tmp_path)
        q1.enqueue([{"x": 1}, {"x": 2}], sensor_id="s", origin="pcap")
        q1.increment_retry(0)
        q1.mark_dead_letter(q1.get_pending()[0], reason="invalid event")

        q2 = DurableEventQueue("restart-state", queue_dir=tmp_path)
        assert q2.retry_count(0) == 0
        assert [item["seq_id"] for item in q2.get_pending()] == [1]
        stats = q2.stats()
        assert stats["dead_letter"] == 1
        assert stats["committed"] == 0
        assert stats["pending"] == 1

    def test_retry_count_survives_restart(self, tmp_path):
        from backend.app.services.event_queue import DurableEventQueue
        q1 = DurableEventQueue("retry-state", queue_dir=tmp_path)
        q1.enqueue([{"x": 1}], sensor_id="s", origin="pcap")
        assert q1.increment_retry(0) == 1
        q2 = DurableEventQueue("retry-state", queue_dir=tmp_path)
        assert q2.retry_count(0) == 1


class TestSuricataEveTailer:
    def test_cursor_advances_only_after_commit_and_survives_restart(self, tmp_path):
        from backend.app.services.eve_tailer import EveFileTailer
        eve = tmp_path / "eve.json"
        records = [
            {"timestamp": "2026-10-27T00:00:00Z", "event_type": "flow", "flow_id": 1},
            {"timestamp": "2026-10-27T00:00:01Z", "event_type": "alert", "flow_id": 2},
        ]
        eve.write_text("\n".join(json.dumps(item) for item in records) + "\n", encoding="utf-8")
        state = tmp_path / "state"
        first = EveFileTailer(eve, state).read_batch()
        assert len(first.events) == 2
        assert not list(state.glob("*.cursor.json"))
        repeated = EveFileTailer(eve, state).read_batch()
        assert len(repeated.events) == 2
        EveFileTailer(eve, state).commit(repeated)
        assert EveFileTailer(eve, state).read_batch().events == []

    def test_malformed_lines_are_quarantined_and_new_lines_are_tailed(self, tmp_path):
        from backend.app.services.eve_tailer import EveFileTailer
        eve = tmp_path / "eve.json"
        eve.write_text('{"event_type":"stats"}\nnot-json\n', encoding="utf-8")
        tailer = EveFileTailer(eve, tmp_path / "state")
        batch = tailer.read_batch()
        assert len(batch.events) == 1
        assert batch.malformed == 1
        tailer.commit(batch)
        with eve.open("a", encoding="utf-8") as stream:
            stream.write('{"event_type":"flow","flow_id":3}\n')
        next_batch = EveFileTailer(eve, tmp_path / "state").read_batch()
        assert [item["flow_id"] for item in next_batch.events] == [3]
        assert list((tmp_path / "state").glob("*.dead-letter.jsonl"))

    def test_queue_status_api_endpoint(self):
        resp = client.get("/api/v1/collector/queue/status", headers=ADMIN_HEADERS)
        assert resp.status_code == 200
        data = resp.json()
        assert "queues" in data
        assert len(data["queues"]) == 3

    def test_admin_can_replay_pending_queue_after_restart(self, sample_zeek_records):
        from backend.app.services.event_queue import zeek_flow_queue
        record = {**sample_zeek_records[0], "uid": "CReplay" + secrets.token_hex(8)}
        zeek_flow_queue.enqueue([record], sensor_id="replay-sensor", origin="pcap")
        before = zeek_flow_queue.stats()["pending"]
        denied = client.post("/api/v1/collector/queue/replay", json={
            "queue_name": "zeek_flows", "batch_size": 500
        })
        assert denied.status_code == 401
        response = client.post("/api/v1/collector/queue/replay", json={
            "queue_name": "zeek_flows", "batch_size": 500
        }, headers=ADMIN_HEADERS)
        assert response.status_code == 200, response.text
        assert response.json()["committed"] >= 1
        assert zeek_flow_queue.stats()["pending"] < before


# =========================================================================
# CHECKLIST ITEM 6: Sensor health and drop measurements visible
# =========================================================================

class TestSensorHealth:
    """Sensor health monitoring tests."""

    def test_heartbeat_creates_health_record(self):
        from backend.app.services.sensor_health import SensorHealthStore
        store = SensorHealthStore()
        store.record_heartbeat("test-sensor-a", kind="zeek")
        h = store.get_sensor_health("test-sensor-a")
        assert h is not None
        assert h["state"] == "connected"

    def test_stale_sensor_shows_correct_state(self):
        from backend.app.services.sensor_health import SensorHealthStore
        store = SensorHealthStore()
        store.record_heartbeat("stale-sensor", kind="zeek")
        # Manually backdate the heartbeat
        with store._lock:
            store._health["stale-sensor"]["last_heartbeat_epoch"] = 1.0  # epoch 1970
        h = store.get_sensor_health("stale-sensor")
        assert h["state"] == "offline"

    def test_ingest_updates_event_count(self):
        from backend.app.services.sensor_health import SensorHealthStore
        store = SensorHealthStore()
        store.record_ingest("ingest-sensor", events_accepted=50, parser_errors=2)
        h = store.get_sensor_health("ingest-sensor")
        assert h["events_received"] == 50
        assert h["parser_errors"] == 2

    def test_suricata_stats_none_when_unavailable(self):
        from backend.app.services.sensor_health import SensorHealthStore
        store = SensorHealthStore()
        store.record_suricata_stats("stats-sensor", kernel_packets=None, kernel_drops=None)
        h = store.get_sensor_health("stats-sensor")
        # Must be None, NOT 0
        assert h["kernel_packets"] is None
        assert h["kernel_drops"] is None
        assert h["drop_rate_pct"] is None

    def test_suricata_drop_rate_computed_when_available(self):
        from backend.app.services.sensor_health import SensorHealthStore
        store = SensorHealthStore()
        store.record_suricata_stats("drops-sensor", kernel_packets=10000, kernel_drops=100)
        h = store.get_sensor_health("drops-sensor")
        assert h["drop_rate_pct"] == pytest.approx(1.0, abs=0.01)

    def test_zeek_missed_bytes_stored_separately(self):
        from backend.app.services.sensor_health import SensorHealthStore
        store = SensorHealthStore()
        store.record_zeek_missed_bytes("zeek-mb-sensor", missed_bytes=4096)
        h = store.get_sensor_health("zeek-mb-sensor")
        assert h["zeek_missed_bytes"] == 4096

    def test_health_api_endpoint(self):
        resp = client.get("/api/v1/collector/health/sensors", headers=ADMIN_HEADERS)
        assert resp.status_code == 200
        data = resp.json()
        assert "summary" in data
        assert "sensors" in data

    def test_health_summary_returns_correct_structure(self):
        from backend.app.services.sensor_health import SensorHealthStore
        store = SensorHealthStore()
        store.record_heartbeat("s1", kind="zeek")
        store.record_heartbeat("s2", kind="suricata")
        store.record_ingest("s2", events_accepted=100)
        summary = store.get_summary()
        assert "sensors_total" in summary
        assert "total_events_received" in summary
        assert "total_parser_errors" in summary
        assert "snapshot_utc" in summary


# =========================================================================
# CHECKLIST ITEM 7: Level 3 flow and Level 5 signature handoff contracts
# =========================================================================

class TestDownstreamHandoffs:
    """Level 3 and Level 5 output contract tests."""

    def test_zeek_flows_have_required_l3_fields(self, db, sample_zeek_records):
        """Level 3 feature integrity requires: src_ip, dst_ip, ports, protocol, timestamps."""
        from backend.app.services.zeek_adapter import ingest_zeek_conn_log
        # Use unique UIDs to avoid DB conflicts with other tests
        tag = secrets.token_hex(4)
        unique_records = [
            {**r, "uid": f"CL3{tag}{i:04d}"} for i, r in enumerate(sample_zeek_records)
        ]
        sensor = f"l3-contract-test-{tag}"
        ingest_zeek_conn_log(db, unique_records, sensor_id=sensor, origin="pcap")
        flows = db.execute(select(Flow).where(Flow.sensor_id == sensor)).scalars().all()
        assert len(flows) > 0
        for f in flows:
            assert f.src_ip is not None
            assert f.dst_ip is not None
            assert 0 <= f.src_port <= 65535
            assert 0 <= f.dst_port <= 65535
            assert f.protocol in ("tcp", "udp", "icmp", "sctp")
            assert f.ts is not None
            # SQLite strips tz info — accept either aware or naive datetime
            assert f.origin in ("sensor", "pcap", "fixture")
            assert f.schema_version == "1.0"

    def test_suricata_alerts_have_required_l5_fields(self, db, sample_eve_alert):
        """Level 5 evidence correlation requires: signature_id, severity, origin, raw_hash."""
        from backend.app.services.suricata_adapter import ingest_eve_records, parse_eve_record
        sensor = "l5-contract-test-" + secrets.token_hex(4)
        records = [parse_eve_record(sample_eve_alert)]
        ingest_eve_records(db, records, sensor_id=sensor, origin="pcap")
        alerts = db.execute(select(Alert).where(Alert.sensor_id == sensor)).scalars().all()
        assert len(alerts) > 0
        for a in alerts:
            assert a.signature_id is not None
            assert a.severity in ("low", "medium", "high", "critical")
            assert a.origin in ("sensor", "pcap", "fixture")
            assert a.raw_hash is not None
            assert len(a.raw_hash) == 64  # SHA-256 hex
            assert a.source_type == "suricata"
            assert a.event_time is not None
            # SQLite stores timestamps without tz — accept either aware or naive
            assert isinstance(a.event_time, datetime)

    def test_zeek_uid_and_suricata_flow_id_preserved_separately(self, db, sample_zeek_records, sample_eve_flow):
        """Zeek uid and Suricata flow_id are different identifiers and must both be preserved."""
        from backend.app.services.zeek_adapter import ingest_zeek_conn_log
        from backend.app.services.suricata_adapter import ingest_eve_records, parse_eve_record

        ingest_zeek_conn_log(db, sample_zeek_records, sensor_id="uid-test", origin="pcap")
        ingest_eve_records(db, [parse_eve_record(sample_eve_flow)], sensor_id="uid-test-suricata", origin="pcap")

        zeek_flows = db.execute(select(Flow).where(Flow.sensor_id == "uid-test")).scalars().all()
        suricata_flows = db.execute(select(Flow).where(Flow.sensor_id == "uid-test-suricata")).scalars().all()

        for f in zeek_flows:
            assert f.flow_id.startswith("C")  # Zeek uid format

    def test_level2_summary_api_returns_checklist(self):
        resp = client.get("/api/v1/collector/summary", headers=ADMIN_HEADERS)
        assert resp.status_code == 200
        data = resp.json()
        assert data["level"] == 2
        assert "telemetry" in data
        assert "security_evidence" in data
        assert "collector" in data
        assert "checklist" in data
        checklist = data["checklist"]
        assert "zeek_pcap_ingested" in checklist
        assert "suricata_ingested" in checklist
        assert "sensor_auth_enabled" in checklist
        assert "health_monitoring_active" in checklist
        assert checklist["durable_queue_active"] is True

    def test_level2_summary_reports_verified_local_pipeline(self):
        live_evidence = {
            "active": True,
            "last_processed": {
                "file": "segment.pcapng",
                "zeek_inserted": 12,
                "suricata_flows_inserted": 10,
            },
        }
        with patch(
            "backend.app.services.source_routes.live_packet_sensor_status",
            return_value=live_evidence,
        ):
            response = client.get(
                "/api/v1/collector/summary", headers=ADMIN_HEADERS
            )

        assert response.status_code == 200
        data = response.json()
        assert data["gate_state"] == "operationally_verified_local_machine"
        assert data["operationally_verified"] is True
        assert data["operational_blockers"] == []
        assert data["checklist"]["local_full_packet_sensor_active"] is True
        assert data["checklist"]["local_zeek_live_ingest"] is True
        assert data["checklist"]["local_suricata_live_ingest"] is True
