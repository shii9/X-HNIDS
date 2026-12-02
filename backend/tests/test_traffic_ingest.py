"""Tests for Level 1 Traffic Ingestion, PCAP Parsing, and Network Interface APIs."""

import base64
import io
import struct
import socket
import pytest


def make_sample_pcap() -> bytes:
    """Generate a minimal valid 2-packet PCAP for testing."""
    buf = io.BytesIO()
    # Global header (24 bytes): magic, v_maj(2), v_min(4), tz(0), sig(0), snaplen(65535), linktype(1=Ethernet)
    buf.write(struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))

    # Packet 1: TCP packet from 192.168.1.10:44332 to 10.0.0.1:443
    eth = b'\x00'*6 + b'\x11'*6 + struct.pack('!H', 0x0800)
    src_ip = socket.inet_aton('192.168.1.10')
    dst_ip = socket.inet_aton('10.0.0.1')
    ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 40, 1, 0x4000, 64, 6, 0, src_ip, dst_ip)
    tcp = struct.pack('!HHIIHHHH', 44332, 443, 100, 0, 0x5002, 8192, 0, 0)
    pkt_data = eth + ip + tcp

    buf.write(struct.pack('<IIII', 1700000000, 0, len(pkt_data), len(pkt_data)))
    buf.write(pkt_data)

    # Packet 2: UDP packet from 192.168.1.10:5353 to 224.0.0.251:5353
    dst_mcast = socket.inet_aton('224.0.0.251')
    ip2 = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 36, 2, 0x4000, 64, 17, 0, src_ip, dst_mcast)
    udp = struct.pack('!HHHH', 5353, 5353, 16, 0) + b'test'
    pkt2 = eth + ip2 + udp

    buf.write(struct.pack('<IIII', 1700000001, 1000, len(pkt2), len(pkt2)))
    buf.write(pkt2)

    return buf.getvalue()


class TestTrafficIngestService:
    """Test PCAP parsing and local interface discovery services."""

    def test_parse_valid_pcap(self):
        from backend.app.services.traffic_ingest import parse_pcap_bytes
        raw = make_sample_pcap()
        parsed = parse_pcap_bytes(raw)

        assert parsed["packet_count"] == 2
        assert len(parsed["sha256"]) == 64
        assert parsed["protocol_counts"]["tcp"] == 1
        assert parsed["protocol_counts"]["udp"] == 1
        assert len(parsed["flows"]) >= 2
        assert parsed["unique_ip_count"] == 3

    def test_parse_rejects_truncated_pcap(self):
        from backend.app.services.traffic_ingest import parse_pcap_bytes
        with pytest.raises(ValueError, match="too small"):
            parse_pcap_bytes(b"short")

    def test_get_local_interfaces_returns_list(self):
        from backend.app.services.traffic_ingest import get_local_interfaces
        adapters = get_local_interfaces()
        assert isinstance(adapters, list)
        assert len(adapters) > 0
        first = adapters[0]
        assert "name" in first
        assert "ip_address" in first
        assert "status" in first

    def test_sample_live_host_traffic_returns_only_observed_flows(self):
        from backend.app.services.traffic_ingest import sample_live_host_traffic
        flows = sample_live_host_traffic(max_samples=5)
        assert isinstance(flows, list)
        assert len(flows) <= 5
        for flow in flows:
            assert flow["origin"] == "sensor"
            assert "src_ip" in flow
            assert "dst_ip" in flow
            assert flow["bytes_orig"] is None
            assert flow["bytes_resp"] is None

    def test_unavailable_native_telemetry_is_not_fabricated(self, monkeypatch):
        from backend.app.services import traffic_ingest
        monkeypatch.setattr(traffic_ingest.platform, "system", lambda: "Unsupported")

        assert traffic_ingest.sample_live_host_traffic(max_samples=5) == []
        adapter = traffic_ingest.get_local_interfaces()[0]
        assert adapter["status"] == "Unknown"
        assert adapter["is_up"] is None
        assert adapter["link_speed"] is None
        assert adapter["received_bytes"] is None
        assert adapter["sent_bytes"] is None
        assert adapter["packet_errors"] is None


class TestTrafficIngestAPI:
    """Test Level 1 REST endpoints for interfaces, PCAP upload, and flows."""

    def test_list_interfaces_endpoint(self, client):
        r = client.get("/api/v1/sources/interfaces")
        assert r.status_code == 200
        data = r.json()
        assert "interfaces" in data
        assert data["count"] > 0

    def test_live_capture_endpoint(self, client):
        r = client.post("/api/v1/sources/live/capture", json={"max_samples": 5, "auto_ingest": True})
        assert r.status_code == 200
        data = r.json()
        assert data["sampled_flows_count"] >= 0
        if data["sampled_flows_count"]:
            assert data["ingest_result"] is not None
            assert data["ingest_result"]["inserted"] > 0
        else:
            assert data["ingest_result"] is None

    def test_pcap_upload_and_parse_endpoint(self, client):
        pcap_raw = make_sample_pcap()
        b64_str = base64.b64encode(pcap_raw).decode("ascii")

        r = client.post("/api/v1/sources/pcap/upload", json={
            "filename": "wireshark_capture.pcap",
            "file_base64": b64_str,
            "auto_ingest": True,
            "source_id": "SRC-PCAP-TEST",
        })
        assert r.status_code == 200
        data = r.json()
        assert data["filename"] == "wireshark_capture.pcap"
        assert data["provenance_record"]["source_id"] == "SRC-PCAP-TEST"
        assert data["parsed_summary"]["packet_count"] == 2
        assert data["ingest_result"]["inserted"] >= 2

    def test_binary_pcap_upload_endpoint(self, client):
        pcap_raw = make_sample_pcap()
        r = client.post(
            "/api/v1/sources/pcap/upload-binary",
            params={
                "filename": "browser_capture.pcap",
                "auto_ingest": "true",
                "source_id": "SRC-PCAP-BINARY",
            },
            content=pcap_raw,
            headers={"Content-Type": "application/octet-stream"},
        )
        assert r.status_code == 200
        data = r.json()
        assert data["filename"] == "browser_capture.pcap"
        assert data["parsed_summary"]["packet_count"] == 2
        assert data["provenance_record"]["source_id"] == "SRC-PCAP-BINARY"

    def test_binary_pcap_upload_rejects_unsafe_filename(self, client):
        r = client.post(
            "/api/v1/sources/pcap/upload-binary",
            params={"filename": "../capture.pcap"},
            content=make_sample_pcap(),
            headers={"Content-Type": "application/octet-stream"},
        )
        assert r.status_code == 422

    def test_live_packet_sensor_status_endpoint(self, client):
        r = client.get("/api/v1/sources/live/status")
        assert r.status_code == 200
        data = r.json()
        assert isinstance(data["active"], bool)
        assert data["capture_mode"] == "full_packet_rotating_pcapng"
        assert data["segment_seconds"] >= 15
        assert "scope_note" in data

    def test_sources_summary_endpoint(self, client):
        r = client.get("/api/v1/sources/summary")
        assert r.status_code == 200
        data = r.json()
        assert data["level"] == 1
        assert data["gate_state"] == "software_ready"
        assert "flows_by_origin" in data
        assert "total_flows" in data

    def test_list_flows_endpoint(self, client):
        r = client.get("/api/v1/sources/flows?limit=10")
        assert r.status_code == 200
        flows = r.json()
        assert isinstance(flows, list)

    def test_list_flows_filters_by_ip_and_time_before_limit(self, client):
        base = {
            "sensor_id": "fixture-search-sensor",
            "src_ip": "192.168.1.10",
            "src_port": 50000,
            "dst_port": 0,
            "protocol": "icmp",
            "origin": "fixture",
            "bytes_orig": 32,
            "bytes_resp": 32,
        }
        older = {**base, "event_id": "flow-search-old", "ts": "2026-10-26T10:00:00Z", "dst_ip": "8.8.8.8"}
        newer = {**base, "event_id": "flow-search-new", "ts": "2026-10-26T10:01:00Z", "dst_ip": "1.1.1.1"}
        assert client.post("/api/v1/flows", json=older).status_code == 201
        assert client.post("/api/v1/flows", json=newer).status_code == 201

        by_ip = client.get("/api/v1/sources/flows?search=8.8.8.8&limit=1")
        assert by_ip.status_code == 200
        assert len(by_ip.json()) == 1
        assert by_ip.json()[0]["dst_ip"] == "8.8.8.8"

        by_time = client.get(
            "/api/v1/sources/flows?since=2026-10-26T10:00:30Z&limit=10"
        )
        assert by_time.status_code == 200
        assert {flow["event_id"] for flow in by_time.json()} == {"flow-search-new"}

    def test_list_flows_rejects_naive_since_timestamp(self, client):
        response = client.get("/api/v1/sources/flows?since=2026-10-26T10:00:00")
        assert response.status_code == 422
