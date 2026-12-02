"""Level 2 — Suricata EVE JSON Ingestion Adapter.

Implements SENSOR-002 (Suricata side):
  - Parse real Suricata EVE JSON records (event_type: alert, flow, stats).
  - Map to normalized Alert and Flow DB records with full provenance.
  - Support both real sensor submissions and PCAP-replay outputs.
  - Emit Suricata-format EVE JSON from a PCAP file when Suricata is not
    natively available (Windows / offline mode).
  - Deduplication using raw_hash to prevent double-counting.

Security constraints:
  - Fixture events (fixture=True) are always stored with origin='fixture'.
  - alert events without a valid sensor auth are rejected upstream.
  - Community ID correlation field preserved for cross-tool correlation.
"""

import hashlib
import json
import logging
import math
import shlex
import subprocess
import sys
import uuid
from datetime import datetime, timezone
from ipaddress import ip_address
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..db import Alert, AuditEvent, Flow, Sensor, utcnow

# ---------------------------------------------------------------------------
# EVE event-type constants
# ---------------------------------------------------------------------------
EVE_ALERT = "alert"
EVE_FLOW = "flow"
EVE_STATS = "stats"
EVE_DNS = "dns"
EVE_HTTP = "http"
EVE_TLS = "tls"
ALLOWED_EVE_TYPES = {
    EVE_ALERT, EVE_FLOW, EVE_STATS, EVE_DNS, EVE_HTTP, EVE_TLS,
    "anomaly", "bittorrent-dht", "dhcp", "dnp3", "enip", "fileinfo",
    "ftp", "ike", "krb5", "mdns", "modbus", "mqtt", "nfs", "pgsql",
    "quic", "rdp", "rfb", "sip", "smb", "smtp", "snmp", "ssh",
    "tftp", "websocket",
}

SEVERITY_MAP = {1: "high", 2: "medium", 3: "low", 4: "low"}
LOGGER = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# EVE JSON record parser
# ---------------------------------------------------------------------------

def parse_eve_record(record: dict[str, Any]) -> dict[str, Any]:
    """Parse a single Suricata EVE JSON record into a normalized structure.
    
    Handles: alert, flow, stats, dns, http, tls event_types.
    Returns a dict with keys: event_type, ts, src_ip, src_port, dst_ip,
    dst_port, proto, community_id, details, raw_hash.
    """
    if not isinstance(record, dict):
        raise ValueError("Suricata EVE record must be a JSON object.")
    event_type = str(record.get("event_type", ""))
    if event_type not in ALLOWED_EVE_TYPES:
        raise ValueError(f"Unsupported Suricata event_type: {event_type or '<missing>'}.")

    # Timestamp
    ts_raw = record.get("timestamp")
    if not ts_raw:
        raise ValueError("Suricata event requires a timestamp.")
    try:
        dt = datetime.fromisoformat(str(ts_raw).replace("Z", "+00:00"))
    except (TypeError, ValueError) as exc:
        raise ValueError("Suricata timestamp is invalid.") from exc
    if dt.tzinfo is None or dt.utcoffset() is None:
        raise ValueError("Suricata timestamp must include a timezone offset.")

    src_ip = record.get("src_ip")
    dst_ip = record.get("dest_ip", record.get("dst_ip"))
    src_port_raw = record.get("src_port")
    dst_port_raw = record.get("dest_port", record.get("dst_port"))
    proto_raw = record.get("proto")
    requires_tuple = event_type != EVE_STATS
    if requires_tuple and (src_ip is None or dst_ip is None or not proto_raw):
        raise ValueError(f"Suricata {event_type} event requires a complete network tuple.")
    protocol_has_ports = str(proto_raw).upper() in {"TCP", "UDP", "SCTP"}
    if requires_tuple and protocol_has_ports and (src_port_raw is None or dst_port_raw is None):
        raise ValueError(f"Suricata {event_type} event requires ports for {proto_raw}.")
    src_ip = str(src_ip or "0.0.0.0")
    dst_ip = str(dst_ip or "0.0.0.0")
    ip_address(src_ip)
    ip_address(dst_ip)
    src_port = int(src_port_raw or 0)
    dst_port = int(dst_port_raw or 0)
    if not (0 <= src_port <= 65535 and 0 <= dst_port <= 65535):
        raise ValueError("Suricata port is outside 0..65535.")
    proto = str(proto_raw or "unknown").lower()
    if len(proto) > 20:
        raise ValueError("Suricata protocol exceeds 20 characters.")
    community_id = record.get("community_id")  # may be None if Suricata not configured for it
    flow_id = record.get("flow_id")
    if flow_id is not None and len(str(flow_id)) > 120:
        raise ValueError("Suricata flow_id exceeds 120 characters.")

    if event_type == EVE_ALERT:
        alert = record.get("alert")
        if not isinstance(alert, dict):
            raise ValueError("Suricata alert event requires an alert object.")
        signature = alert.get("signature")
        signature_id = alert.get("signature_id")
        if not isinstance(signature, str) or not signature.strip() or len(signature) > 350:
            raise ValueError("Suricata alert signature is missing or exceeds 350 characters.")
        if signature_id is None or len(str(signature_id)) > 50:
            raise ValueError("Suricata alert signature_id is missing or exceeds 50 characters.")
        try:
            severity = int(alert.get("severity"))
        except (TypeError, ValueError) as exc:
            raise ValueError("Suricata alert severity must be an integer.") from exc
        if severity not in SEVERITY_MAP:
            raise ValueError("Suricata alert severity must be in the range 1..4.")

    duration_s: float | None = None
    if event_type == EVE_FLOW:
        flow = record.get("flow")
        if not isinstance(flow, dict):
            raise ValueError("Suricata flow event requires a flow object.")
        for name in ("bytes_toclient", "bytes_toserver", "pkts_toclient", "pkts_toserver"):
            if flow.get(name) is not None and int(flow[name]) < 0:
                raise ValueError(f"Suricata flow {name} cannot be negative.")
        start_raw = flow.get("start")
        end_raw = flow.get("end")
        if start_raw is not None and end_raw is not None:
            try:
                started_at = datetime.fromisoformat(str(start_raw).replace("Z", "+00:00"))
                ended_at = datetime.fromisoformat(str(end_raw).replace("Z", "+00:00"))
            except (TypeError, ValueError) as exc:
                raise ValueError("Suricata flow start/end timestamp is invalid.") from exc
            if (
                started_at.tzinfo is None
                or started_at.utcoffset() is None
                or ended_at.tzinfo is None
                or ended_at.utcoffset() is None
            ):
                raise ValueError("Suricata flow start/end timestamps must include timezone offsets.")
            duration_s = (ended_at - started_at).total_seconds()
            if duration_s < 0:
                raise ValueError("Suricata flow end timestamp precedes its start timestamp.")
        elif flow.get("age") is not None:
            try:
                duration_s = float(flow["age"])
            except (TypeError, ValueError) as exc:
                raise ValueError("Suricata flow age must be numeric.") from exc
            if not math.isfinite(duration_s) or duration_s < 0:
                raise ValueError("Suricata flow age must be finite and non-negative.")

    if event_type == EVE_STATS:
        capture = record.get("stats", {}).get("capture", {})
        if not isinstance(capture, dict):
            raise ValueError("Suricata stats.capture must be an object.")
        for name in ("kernel_packets", "kernel_drops"):
            if capture.get(name) is not None and int(capture[name]) < 0:
                raise ValueError(f"Suricata capture {name} cannot be negative.")

    raw_hash = hashlib.sha256(
        json.dumps(record, sort_keys=True, default=str).encode()
    ).hexdigest()

    return {
        "event_type": event_type,
        "ts": dt,
        "src_ip": src_ip,
        "src_port": src_port,
        "dst_ip": dst_ip,
        "dst_port": dst_port,
        "proto": proto,
        "community_id": community_id,
        "flow_id": str(flow_id) if flow_id is not None else None,
        "duration_s": duration_s,
        "details": record,
        "raw_hash": raw_hash,
    }


def parse_eve_file(eve_path: str | Path) -> list[dict[str, Any]]:
    """Read a Suricata EVE JSON log file and parse each line.
    
    Skips malformed lines and logs a warning count.
    Returns list of normalized parsed records.
    """
    path = Path(eve_path)
    if not path.exists():
        raise FileNotFoundError(f"EVE JSON file not found: {path}")

    records = []
    errors = 0
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line_no, line in enumerate(fh, 1):
            line = line.strip()
            if not line:
                continue
            try:
                raw = json.loads(line)
                records.append(parse_eve_record(raw))
            except (json.JSONDecodeError, TypeError, ValueError) as exc:
                errors += 1
                LOGGER.warning("Skipped malformed Suricata EVE record at %s:%d: %s", path, line_no, exc)
    if errors:
        LOGGER.warning("Skipped %d malformed Suricata EVE record(s) from %s", errors, path)
    return records


# ---------------------------------------------------------------------------
# Database ingestion
# ---------------------------------------------------------------------------

def ingest_eve_records(
    db: Session,
    records: list[dict[str, Any]],
    sensor_id: str = "suricata-sensor-01",
    origin: str = "pcap",
) -> dict[str, Any]:
    """Ingest parsed EVE records into the database.
    
    - alert records → Alert table (deduplicated by raw_hash + sensor_id).
    - flow records  → Flow table (deduplicated by event_id).
    - stats records → AuditEvent table only.
    - Other types   → AuditEvent table only.
    
    Provenance: origin must be one of 'sensor', 'pcap', 'fixture'.
    """
    if origin not in ("sensor", "pcap", "fixture"):
        raise ValueError(f"Invalid origin '{origin}'. Must be sensor, pcap, or fixture.")

    # Ensure sensor exists
    sensor = db.get(Sensor, sensor_id)
    if sensor is None:
        sensor = Sensor(
            id=sensor_id,
            name=f"Suricata {sensor_id}",
            kind="suricata",
            status="unverified",
            last_seen=utcnow(),
        )
        db.add(sensor)
    else:
        sensor.last_seen = utcnow()
    db.flush()

    alerts_inserted = 0
    alerts_skipped = 0
    flows_inserted = 0
    flows_skipped = 0
    stats_count = 0
    other_count = 0

    for rec in records:
        event_type = rec["event_type"]

        if event_type == EVE_ALERT:
            # Deduplicate by (sensor_id, source_type, raw_hash)
            existing = db.execute(
                select(Alert).where(
                    Alert.sensor_id == sensor_id,
                    Alert.source_type == "suricata",
                    Alert.raw_hash == rec["raw_hash"],
                )
            ).scalar_one_or_none()
            if existing:
                alerts_skipped += 1
                continue

            alert_info = rec["details"].get("alert", {})
            sev_int = alert_info.get("severity", 3)
            severity = SEVERITY_MAP.get(sev_int, "low")
            signature = alert_info["signature"]
            sig_id = str(alert_info["signature_id"])

            alert = Alert(
                sensor_id=sensor_id,
                event_time=rec["ts"],
                source_type="suricata",
                title=signature,
                severity=severity,
                status="new",
                origin=origin,
                signature_id=sig_id,
                raw_hash=rec["raw_hash"],
            )
            db.add(alert)
            alerts_inserted += 1

        elif event_type == EVE_FLOW:
            # Map Suricata flow to our Flow table
            event_id = f"suricata-flow-{rec['raw_hash'][:20]}"
            existing_flow = db.execute(
                select(Flow).where(Flow.event_id == event_id)
            ).scalar_one_or_none()
            if existing_flow:
                flows_skipped += 1
                continue

            flow_info = rec["details"].get("flow", {})
            bytes_to_srv = int(flow_info.get("bytes_toclient", 0) or 0)
            bytes_to_cli = int(flow_info.get("bytes_toserver", 0) or 0)
            pkts_to_srv = int(flow_info.get("pkts_toclient", 0) or 0)
            pkts_to_cli = int(flow_info.get("pkts_toserver", 0) or 0)

            flow = Flow(
                event_id=event_id,
                sensor_id=sensor_id,
                ts=rec["ts"],
                flow_id=rec["flow_id"],
                src_ip=rec["src_ip"],
                dst_ip=rec["dst_ip"],
                src_port=rec["src_port"],
                dst_port=rec["dst_port"],
                protocol=rec["proto"],
                duration_s=rec["duration_s"],
                bytes_orig=bytes_to_cli,
                bytes_resp=bytes_to_srv,
                pkts_orig=pkts_to_cli,
                pkts_resp=pkts_to_srv,
                origin=origin,
                raw_hash=rec["raw_hash"],
                schema_version="1.0",
            )
            db.add(flow)
            flows_inserted += 1

        elif event_type == EVE_STATS:
            stats_count += 1
            # Store stats in audit log
            stats_data = rec["details"].get("stats", {})
            db.add(AuditEvent(
                entity_type="suricata_stats",
                entity_id=sensor_id,
                action="stats_received",
                actor="suricata_adapter",
                details_json=json.dumps({
                    "capture_kernel_packets": stats_data.get("capture", {}).get("kernel_packets"),
                    "capture_kernel_drops": stats_data.get("capture", {}).get("kernel_drops"),
                    "decoder_pkts": stats_data.get("decoder", {}).get("pkts"),
                }),
            ))
        else:
            other_count += 1

    db.add(AuditEvent(
        entity_type="suricata_ingest",
        entity_id=sensor_id,
        action="ingest_eve_records",
        actor="suricata_adapter",
        details_json=json.dumps({
            "total": len(records),
            "alerts_inserted": alerts_inserted,
            "alerts_skipped": alerts_skipped,
            "flows_inserted": flows_inserted,
            "flows_skipped": flows_skipped,
            "stats_events": stats_count,
            "other_events": other_count,
            "origin": origin,
        }),
    ))
    db.commit()

    return {
        "sensor_id": sensor_id,
        "origin": origin,
        "total": len(records),
        "alerts_inserted": alerts_inserted,
        "alerts_skipped": alerts_skipped,
        "flows_inserted": flows_inserted,
        "flows_skipped": flows_skipped,
        "stats_events": stats_count,
        "other_events": other_count,
    }


# ---------------------------------------------------------------------------
# WSL/Linux Suricata PCAP runner (bridges Windows to WSL Suricata)
# ---------------------------------------------------------------------------

def run_suricata_on_pcap_via_wsl(
    pcap_path: str | Path,
    output_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Run Suricata on a PCAP file via WSL and return the EVE JSON output path.
    
    Requires:
      - WSL Ubuntu with Suricata installed
      - PCAP file accessible from Windows path (auto-converted to WSL path)
    
    Returns dict with: eve_json_path, wsl_exit_code, stdout, stderr.
    """
    pcap_path = Path(pcap_path).resolve()
    if not pcap_path.exists():
        return {"error": f"PCAP not found: {pcap_path}", "eve_json_path": None}

    # Convert Windows path to WSL path
    # e.g., F:\foo\bar.pcap -> /mnt/f/foo/bar.pcap
    drive = pcap_path.drive.rstrip(":").lower()
    rest = pcap_path.as_posix()[2:]  # strip "F:/"
    wsl_pcap = f"/mnt/{drive}{rest}"

    if output_dir is None:
        output_dir = pcap_path.parent / "suricata_out" / pcap_path.stem / uuid.uuid4().hex
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    drive_out = output_dir.drive.rstrip(":").lower()
    rest_out = output_dir.as_posix()[2:]
    wsl_out = f"/mnt/{drive_out}{rest_out}"

    quoted_out = shlex.quote(wsl_out)
    quoted_pcap = shlex.quote(wsl_pcap)
    cmd = [
        "wsl", "-e", "bash", "-c",
        (
            f"mkdir -p {quoted_out} && "
            f"suricata -r {quoted_pcap} --set pcap-file.checksum-checks=no "
            "--set unix-command.enabled=no --set detect.sgh-mpm-caching=no "
            f"-c /etc/suricata/suricata.yaml "
            f"-l {quoted_out} "
            f"--set outputs.0.eve-log.enabled=yes 2>&1"
        )
    ]

    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        eve_path = output_dir / "eve.json"
        return {
            "eve_json_path": str(eve_path) if eve_path.exists() else None,
            "wsl_exit_code": result.returncode,
            "stdout": result.stdout[-2000:] if result.stdout else "",
            "stderr": result.stderr[-1000:] if result.stderr else "",
            "command": " ".join(cmd),
        }
    except subprocess.TimeoutExpired:
        return {"error": "Suricata WSL process timed out (120s)", "eve_json_path": None}
    except FileNotFoundError:
        return {"error": "WSL not available on this system", "eve_json_path": None}


def run_zeek_on_pcap_via_wsl(
    pcap_path: str | Path,
    output_dir: str | Path | None = None,
) -> dict[str, Any]:
    """Run Zeek on a PCAP file via WSL and return the conn.log path.
    
    Requires:
      - WSL Ubuntu with Zeek installed
      - PCAP accessible from Windows path (auto-converted to WSL path)
    
    Returns dict with: conn_log_path, wsl_exit_code, stdout, stderr.
    """
    pcap_path = Path(pcap_path).resolve()
    if not pcap_path.exists():
        return {"error": f"PCAP not found: {pcap_path}", "conn_log_path": None}

    drive = pcap_path.drive.rstrip(":").lower()
    rest = pcap_path.as_posix()[2:]
    wsl_pcap = f"/mnt/{drive}{rest}"

    if output_dir is None:
        output_dir = pcap_path.parent / "zeek_out" / pcap_path.stem / uuid.uuid4().hex
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    drive_out = output_dir.drive.rstrip(":").lower()
    rest_out = output_dir.as_posix()[2:]
    wsl_out = f"/mnt/{drive_out}{rest_out}"

    quoted_out = shlex.quote(wsl_out)
    quoted_pcap = shlex.quote(wsl_pcap)
    cmd = [
        "wsl", "-e", "bash", "-c",
        (
            f"cd {quoted_out} && "
            "zeek_bin=$(command -v zeek || true); "
            "if [ -z \"$zeek_bin\" ] && [ -x /opt/zeek/bin/zeek ]; then zeek_bin=/opt/zeek/bin/zeek; fi; "
            "if [ -z \"$zeek_bin\" ]; then echo 'Zeek executable not found' >&2; exit 127; fi; "
            f"\"$zeek_bin\" -C -r {quoted_pcap} LogAscii::use_json=T 2>&1"
        )
    ]

    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        conn_log_path = output_dir / "conn.log"
        return {
            "conn_log_path": str(conn_log_path) if conn_log_path.exists() else None,
            "wsl_exit_code": result.returncode,
            "stdout": result.stdout[-2000:] if result.stdout else "",
            "stderr": result.stderr[-500:] if result.stderr else "",
        }
    except subprocess.TimeoutExpired:
        return {"error": "Zeek WSL process timed out (120s)", "conn_log_path": None}
    except FileNotFoundError:
        return {"error": "WSL not available", "conn_log_path": None}
