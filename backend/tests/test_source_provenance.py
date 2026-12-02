"""Level 1 tests — Data Sources and Traffic Input.

Tests cover all five L1 tasks:
  L1-001: Source/capture/scenario manifests with stable IDs and provenance
  L1-002: Every fixture, PCAP, and live source references a registered provenance record
  L1-003: PCAP metadata and hash validation without parsing untrusted payloads
  L1-004: Lab subnet/target allowlists and command-free scenario definitions
  L1-005: Hardware evidence checklist for SPAN visibility, isolation, and UTC sync
"""

import json
import os
import tempfile

import pytest


# ==========================================================================
# Fixtures — valid sample payloads
# ==========================================================================

def valid_span_manifest():
    return {
        "source_id": "SRC-SPAN-001",
        "source_type": "live_span",
        "name": "Campus Core SPAN Port",
        "owner": "network-team",
        "authorization": {
            "authorized_by": "admin-security",
            "authorized_date": "2026-10-01",
            "scope": "research",
        },
        "created_utc": "2026-10-01T00:00:00Z",
        "schema_version": "1.0",
        "clock": {"source_timezone": "UTC", "ntp_synced": True, "max_drift_ms": 5},
        "span_metadata": {
            "interface": "eth1",
            "switch_port": "Gi0/1",
            "vlan_ids": [10, 20],
            "hardware_verified": False,
        },
    }


def valid_pcap_manifest():
    return {
        "source_id": "SRC-PCAP-001",
        "source_type": "pcap_file",
        "name": "UNSW-NB15 Training Capture",
        "owner": "researcher-a",
        "authorization": {
            "authorized_by": "supervisor-b",
            "authorized_date": "2026-09-15",
            "scope": "research",
        },
        "created_utc": "2026-09-15T12:00:00Z",
        "schema_version": "1.0",
        "pcap_metadata": {
            "filename": "unsw_nb15_sample.pcap",
            "sha256": "a" * 64,
            "file_size_bytes": 1048576,
            "labeled": True,
            "label_source": "UNSW-NB15 ground truth CSV",
            "dataset_name": "UNSW-NB15",
        },
    }


def valid_lab_manifest():
    return {
        "source_id": "SRC-LAB-001",
        "source_type": "lab_fixture",
        "name": "Isolated Recon Scenario",
        "owner": "lab-operator",
        "authorization": {
            "authorized_by": "supervisor-b",
            "authorized_date": "2026-10-10",
            "scope": "development",
        },
        "created_utc": "2026-10-10T08:00:00Z",
        "schema_version": "1.0",
        "lab_metadata": {
            "scenario_id": "LAB-REC-01",
            "network_isolation": "isolated_only",
            "allowed_targets": ["192.168.56.10", "192.168.56.20"],
            "ground_truth_source": "lab_controller_and_flow_logs",
        },
    }


def valid_pcap_provenance():
    return {
        "pcap_id": "PCAP-0001",
        "filename": "unsw_nb15_sample.pcap",
        "sha256": "a" * 64,
        "file_size_bytes": 1048576,
        "source_id": "SRC-PCAP-001",
        "registered_utc": "2026-09-15T12:00:00Z",
        "schema_version": "1.0",
    }


def valid_lab_scenario():
    return {
        "scenario_id": "LAB-REC-01",
        "name": "Bounded reconnaissance test",
        "network": "isolated_only",
        "allowed_targets": ["192.168.56.10"],
        "truth_source": "lab_controller_and_flow_logs",
        "max_duration_seconds": 60,
        "schema_version": "1.0",
    }


# ==========================================================================
# L1-001: Source manifest validation
# ==========================================================================

class TestSourceManifestValidation:
    """L1-001: Validate source/capture/scenario manifests."""

    def test_valid_span_manifest(self, client):
        r = client.post("/api/v1/sources/manifests/validate",
                        json={"manifest": valid_span_manifest()})
        assert r.status_code == 200
        data = r.json()
        assert data["valid"] is True
        assert data["source_id"] == "SRC-SPAN-001"
        assert data["source_type"] == "live_span"

    def test_valid_pcap_manifest(self, client):
        r = client.post("/api/v1/sources/manifests/validate",
                        json={"manifest": valid_pcap_manifest()})
        assert r.status_code == 200
        assert r.json()["valid"] is True

    def test_valid_lab_manifest(self, client):
        r = client.post("/api/v1/sources/manifests/validate",
                        json={"manifest": valid_lab_manifest()})
        assert r.status_code == 200
        assert r.json()["valid"] is True

    def test_rejects_unknown_source_type(self, client):
        m = valid_span_manifest()
        m["source_type"] = "wifi_sniffer"
        r = client.post("/api/v1/sources/manifests/validate",
                        json={"manifest": m})
        data = r.json()
        assert data["valid"] is False
        assert any("source_type" in e.lower() or "wifi_sniffer" in e for e in data["errors"])

    def test_rejects_missing_required_fields(self, client):
        r = client.post("/api/v1/sources/manifests/validate",
                        json={"manifest": {"name": "incomplete"}})
        data = r.json()
        assert data["valid"] is False
        assert len(data["errors"]) > 0

    def test_rejects_bad_source_id_format(self, client):
        m = valid_span_manifest()
        m["source_id"] = "bad-id"
        r = client.post("/api/v1/sources/manifests/validate",
                        json={"manifest": m})
        data = r.json()
        assert data["valid"] is False
        assert any("source_id" in e for e in data["errors"])


# ==========================================================================
# L1-002: Registration (provenance record creation)
# ==========================================================================

class TestSourceRegistration:
    """L1-002: Require provenance record for every source."""

    def test_register_valid_manifest(self, client):
        r = client.post("/api/v1/sources/manifests",
                        json={"manifest": valid_pcap_manifest()})
        assert r.status_code == 201
        data = r.json()
        assert data["status"] == "registered"
        assert data["source_id"] == "SRC-PCAP-001"

    def test_register_rejects_invalid_manifest(self, client):
        r = client.post("/api/v1/sources/manifests",
                        json={"manifest": {"name": "incomplete"}})
        assert r.status_code == 422
        detail = r.json()["detail"]
        assert "errors" in detail
        assert len(detail["errors"]) > 0


# ==========================================================================
# L1-003: PCAP metadata and hash validation (no payload parsing)
# ==========================================================================

class TestPcapProvenance:
    """L1-003: Validate PCAP metadata and hashes without parsing payloads."""

    def test_valid_pcap_provenance(self, client):
        r = client.post("/api/v1/sources/pcap/validate",
                        json={"record": valid_pcap_provenance()})
        assert r.status_code == 200
        assert r.json()["valid"] is True

    def test_rejects_bad_pcap_id(self, client):
        rec = valid_pcap_provenance()
        rec["pcap_id"] = "bad-id"
        r = client.post("/api/v1/sources/pcap/validate", json={"record": rec})
        assert r.json()["valid"] is False
        assert any("pcap_id" in e for e in r.json()["errors"])

    def test_rejects_bad_sha256(self, client):
        rec = valid_pcap_provenance()
        rec["sha256"] = "not-a-hash"
        r = client.post("/api/v1/sources/pcap/validate", json={"record": rec})
        assert r.json()["valid"] is False
        assert any("SHA-256" in e or "sha256" in e.lower() for e in r.json()["errors"])

    def test_rejects_path_traversal_in_filename(self, client):
        rec = valid_pcap_provenance()
        rec["filename"] = "../../etc/passwd"
        r = client.post("/api/v1/sources/pcap/validate", json={"record": rec})
        assert r.json()["valid"] is False
        assert any("traversal" in e.lower() for e in r.json()["errors"])

    def test_rejects_backslash_path_traversal(self, client):
        rec = valid_pcap_provenance()
        rec["filename"] = "..\\..\\windows\\system32\\config"
        r = client.post("/api/v1/sources/pcap/validate", json={"record": rec})
        assert r.json()["valid"] is False

    def test_rejects_invalid_source_reference(self, client):
        rec = valid_pcap_provenance()
        rec["source_id"] = "not-valid"
        r = client.post("/api/v1/sources/pcap/validate", json={"record": rec})
        assert r.json()["valid"] is False
        assert any("source_id" in e for e in r.json()["errors"])


# ==========================================================================
# L1-004: Lab allowlists and command-free scenarios
# ==========================================================================

class TestLabScenarioValidation:
    """L1-004: Lab subnet/target allowlists and no executable commands."""

    def test_valid_lab_scenario(self, client):
        r = client.post("/api/v1/sources/lab/validate",
                        json={"scenario": valid_lab_scenario()})
        assert r.status_code == 200
        assert r.json()["valid"] is True

    def test_rejects_public_ip_target(self, client):
        s = valid_lab_scenario()
        s["allowed_targets"] = ["8.8.8.8"]  # Google DNS — public
        r = client.post("/api/v1/sources/lab/validate", json={"scenario": s})
        data = r.json()
        assert data["valid"] is False
        assert any("private" in e.lower() or "public" in e.lower() or "lab" in e.lower()
                    for e in data["errors"])

    def test_rejects_public_domain_target(self, client):
        s = valid_lab_scenario()
        s["allowed_targets"] = ["evil.example.com"]
        r = client.post("/api/v1/sources/lab/validate", json={"scenario": s})
        data = r.json()
        assert data["valid"] is False
        assert any("public" in e.lower() or "domain" in e.lower() for e in data["errors"])

    def test_accepts_dot_local_hostname(self, client):
        s = valid_lab_scenario()
        s["allowed_targets"] = ["target-server.local"]
        r = client.post("/api/v1/sources/lab/validate", json={"scenario": s})
        assert r.json()["valid"] is True

    def test_accepts_dot_lab_hostname(self, client):
        s = valid_lab_scenario()
        s["allowed_targets"] = ["victim.lab"]
        r = client.post("/api/v1/sources/lab/validate", json={"scenario": s})
        assert r.json()["valid"] is True

    def test_rejects_command_field(self, client):
        s = valid_lab_scenario()
        s["command"] = "nmap -sS 192.168.56.10"
        r = client.post("/api/v1/sources/lab/validate", json={"scenario": s})
        data = r.json()
        assert data["valid"] is False
        assert any("command" in e.lower() or "forbidden" in e.lower() for e in data["errors"])

    def test_rejects_shell_field(self, client):
        s = valid_lab_scenario()
        s["shell"] = "/bin/bash"
        r = client.post("/api/v1/sources/lab/validate", json={"scenario": s})
        assert r.json()["valid"] is False

    def test_rejects_exec_field(self, client):
        s = valid_lab_scenario()
        s["exec"] = "rm -rf /"
        r = client.post("/api/v1/sources/lab/validate", json={"scenario": s})
        assert r.json()["valid"] is False

    def test_rejects_non_isolated_network(self, client):
        s = valid_lab_scenario()
        s["network"] = "production"
        r = client.post("/api/v1/sources/lab/validate", json={"scenario": s})
        assert r.json()["valid"] is False

    def test_rejects_excessive_duration(self, client):
        s = valid_lab_scenario()
        s["max_duration_seconds"] = 99999
        r = client.post("/api/v1/sources/lab/validate", json={"scenario": s})
        assert r.json()["valid"] is False

    def test_rejects_bad_scenario_id(self, client):
        s = valid_lab_scenario()
        s["scenario_id"] = "bad-scenario"
        r = client.post("/api/v1/sources/lab/validate", json={"scenario": s})
        assert r.json()["valid"] is False

    def test_catalog_yaml_scenarios_all_valid(self, client):
        import yaml
        from pathlib import Path
        catalog_path = Path(__file__).resolve().parents[2] / "lab" / "scenarios" / "catalog.yaml"
        assert catalog_path.exists()
        with open(catalog_path, "r", encoding="utf-8") as f:
            catalog = yaml.safe_load(f)
        assert "scenarios" in catalog
        for sc in catalog["scenarios"]:
            r = client.post("/api/v1/sources/lab/validate", json={"scenario": sc})
            assert r.status_code == 200, f"Scenario {sc.get('scenario_id')} failed with status {r.status_code}"
            assert r.json()["valid"] is True, f"Scenario {sc.get('scenario_id')} validation failed: {r.json().get('errors')}"



# ==========================================================================
# L1-005: Hardware evidence checklist
# ==========================================================================

class TestHardwareChecklist:
    """L1-005: Hardware evidence checklist for SPAN visibility."""

    def test_complete_checklist(self, client):
        r = client.post("/api/v1/sources/hardware-checklist/validate", json={
            "span_port_confirmed": True,
            "span_direction_verified": True,
            "traffic_visible_on_sensor": True,
            "utc_clock_synced": True,
            "isolation_verified": True,
            "verification_date": "2026-10-20",
            "verified_by": "network-admin",
            "notes": "Verified on core switch port Gi0/1",
        })
        assert r.status_code == 200
        data = r.json()
        assert data["complete"] is True
        assert data["missing_items"] == []

    def test_incomplete_checklist_reports_missing(self, client):
        r = client.post("/api/v1/sources/hardware-checklist/validate", json={
            "span_port_confirmed": True,
            "span_direction_verified": False,
            "traffic_visible_on_sensor": True,
            "utc_clock_synced": False,
            "isolation_verified": True,
        })
        data = r.json()
        assert data["complete"] is False
        assert len(data["missing_items"]) > 0
        # Should mention direction and clock
        missing_text = " ".join(data["missing_items"]).lower()
        assert "direction" in missing_text
        assert "clock" in missing_text or "utc" in missing_text

    def test_empty_checklist_is_incomplete(self, client):
        r = client.post("/api/v1/sources/hardware-checklist/validate", json={})
        data = r.json()
        assert data["complete"] is False
        assert len(data["missing_items"]) >= 5  # at least 5 required items


# ==========================================================================
# Integration: source types are visibly distinct
# ==========================================================================

class TestSourceTypeDistinction:
    """Verify that fixture, PCAP, and live sources are visibly distinct."""

    def test_fixture_vs_sensor_origin_in_flows(self, client):
        """Flow ingest already distinguishes origin — verify it."""
        flow = {
            "event_id": "src-test-001", "sensor_id": "test-sensor",
            "ts": "2026-10-26T10:00:00Z",
            "src_ip": "192.168.56.10", "dst_ip": "192.168.56.20",
            "src_port": 50001, "dst_port": 443,
            "protocol": "tcp", "origin": "fixture",
        }
        r = client.post("/api/v1/flows", json=flow)
        assert r.status_code == 201
        assert r.json()["origin"] == "fixture"

    def test_pcap_origin_in_flows(self, client):
        flow = {
            "event_id": "src-test-002", "sensor_id": "pcap-replay",
            "ts": "2026-10-26T10:00:01Z",
            "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2",
            "src_port": 12345, "dst_port": 80,
            "protocol": "tcp", "origin": "pcap",
        }
        r = client.post("/api/v1/flows", json=flow)
        # Legacy public ingest is fixture-only. PCAP evidence must enter via the
        # administrator-authorized Level 2 PCAP/collector path.
        assert r.status_code == 403

    def test_three_source_types_have_validated_schemas(self, client):
        """All three source types can be validated through the API."""
        results = []
        for manifest in [valid_span_manifest(), valid_pcap_manifest(), valid_lab_manifest()]:
            r = client.post("/api/v1/sources/manifests/validate",
                            json={"manifest": manifest})
            results.append(r.json())

        types = {r["source_type"] for r in results}
        assert types == {"live_span", "pcap_file", "lab_fixture"}
        assert all(r["valid"] for r in results)

    def test_level10_network_topology_endpoint(self, client):
        """Level 10 topology endpoint returns bounded graph projection."""
        r = client.get("/api/v1/sources/topology?limit=50")
        assert r.status_code == 200
        body = r.json()
        assert body["level"] == 10
        assert body["contract_version"] == "network-intelligence/1.0"
        assert body["status"] == "operational"
        assert body["projection"] == "bounded_read_only"
        assert "nodes" in body
        assert "edges" in body
        assert isinstance(body["nodes"], list)
        assert isinstance(body["edges"], list)
