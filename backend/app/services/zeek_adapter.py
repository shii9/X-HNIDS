"""Zeek conn.log JSON adapter for Level 2 Telemetry & Level 1 PCAP bridge.

Implements SENSOR-001:
  - Parses Zeek `conn.log` JSON lines with full field mapping:
    ts, uid, id.orig_h, id.orig_p, id.resp_h, id.resp_p, proto, service,
    duration, orig_bytes, resp_bytes, orig_pkts, resp_pkts, conn_state.
  - Generates Zeek-format conn.log records from a validated PCAP capture file
    when running in environments without native Linux Zeek binaries.
  - Normalizes Zeek connection telemetry into database Flow records with
    explicit provenance tracking (origin='pcap', sensor_id, raw_hash).
"""

import hashlib
import json
from datetime import datetime, timezone
from ipaddress import ip_address
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..db import AuditEvent, Flow, Sensor, utcnow
from .traffic_ingest import parse_pcap_bytes


def parse_zeek_conn_record(record: dict[str, Any]) -> dict[str, Any]:
    """Parse a single Zeek conn.log JSON record into normalized flow fields.
    
    Validates mandatory 5-tuple and timestamps according to SENSOR-001.
    """
    # 1. Timestamp validation
    ts_raw = record.get("ts")
    if ts_raw is None:
        raise ValueError("Missing 'ts' field in Zeek record.")
    if isinstance(ts_raw, (int, float)):
        dt = datetime.fromtimestamp(float(ts_raw), tz=timezone.utc)
    elif isinstance(ts_raw, str):
        try:
            dt = datetime.fromisoformat(ts_raw.replace("Z", "+00:00"))
        except Exception:
            dt = datetime.fromtimestamp(float(ts_raw), tz=timezone.utc)
    else:
        raise ValueError(f"Invalid timestamp format: {ts_raw}")
    if dt.tzinfo is None or dt.utcoffset() is None:
        raise ValueError("Zeek timestamp must include a timezone offset.")

    # 2. 5-Tuple identification
    orig_h = record.get("id.orig_h") or record.get("orig_h") or record.get("src_ip")
    orig_p = record.get("id.orig_p") or record.get("orig_p") or record.get("src_port")
    resp_h = record.get("id.resp_h") or record.get("resp_h") or record.get("dst_ip")
    resp_p = record.get("id.resp_p") or record.get("resp_p") or record.get("dst_port")
    proto = record.get("proto") or record.get("protocol")

    if not orig_h or not resp_h:
        raise ValueError("Zeek record missing endpoint IP addresses (id.orig_h / id.resp_h).")
    if orig_p is None or resp_p is None:
        raise ValueError("Zeek record missing endpoint ports (id.orig_p / id.resp_p).")
    ip_address(str(orig_h))
    ip_address(str(resp_h))

    uid = record.get("uid") or f"C{hashlib.sha256(f'{orig_h}:{orig_p}->{resp_h}:{resp_p}'.encode()).hexdigest()[:12]}"
    uid = str(uid)
    if not uid or len(uid) > 115:
        raise ValueError("Zeek uid is missing or too long.")

    orig_p_int = int(orig_p)
    resp_p_int = int(resp_p)
    if not (0 <= orig_p_int <= 65535 and 0 <= resp_p_int <= 65535):
        raise ValueError(f"Port out of range: orig={orig_p_int}, resp={resp_p_int}")
    if not proto or len(str(proto)) > 20:
        raise ValueError("Zeek record requires a bounded protocol value.")

    # 3. Telemetry metrics
    duration_s = float(record["duration"]) if record.get("duration") is not None else None
    orig_bytes = int(record["orig_bytes"]) if record.get("orig_bytes") is not None else None
    resp_bytes = int(record["resp_bytes"]) if record.get("resp_bytes") is not None else None
    orig_pkts = int(record["orig_pkts"]) if record.get("orig_pkts") is not None else None
    resp_pkts = int(record["resp_pkts"]) if record.get("resp_pkts") is not None else None
    service = record.get("service") or None
    for name, value in (
        ("duration", duration_s), ("orig_bytes", orig_bytes), ("resp_bytes", resp_bytes),
        ("orig_pkts", orig_pkts), ("resp_pkts", resp_pkts),
    ):
        if value is not None and value < 0:
            raise ValueError(f"Zeek {name} cannot be negative.")
    if service is not None and len(str(service)) > 80:
        raise ValueError("Zeek service exceeds 80 characters.")

    return {
        "event_id": f"zeek-{uid}",
        "ts": dt,
        "uid": uid,
        "src_ip": str(orig_h),
        "dst_ip": str(resp_h),
        "src_port": orig_p_int,
        "dst_port": resp_p_int,
        "protocol": str(proto).lower(),
        "duration_s": duration_s,
        "bytes_orig": orig_bytes,
        "bytes_resp": resp_bytes,
        "pkts_orig": orig_pkts,
        "pkts_resp": resp_pkts,
        "service": service,
        "conn_state": record.get("conn_state", "SF"),
        "raw_record": record,
    }


def pcap_to_zeek_conn_log(pcap_path: str | Path) -> list[dict[str, Any]]:
    """Convert an authorized PCAP file into standard Zeek conn.log JSON records.
    
    Extracts flows and formats them with standard Zeek fields:
    ts, uid, id.orig_h, id.orig_p, id.resp_h, id.resp_p, proto, service,
    duration, orig_bytes, resp_bytes, orig_pkts, resp_pkts, conn_state.
    """
    path = Path(pcap_path)
    if not path.exists():
        raise FileNotFoundError(f"PCAP file not found: {path}")

    raw_bytes = path.read_bytes()
    parsed = parse_pcap_bytes(raw_bytes)

    zeek_records = []
    for idx, f in enumerate(parsed["flows"]):
        # Parse timestamp into unix float
        try:
            dt = datetime.fromisoformat(f["ts"].replace("Z", "+00:00"))
            ts_float = dt.timestamp()
        except Exception:
            ts_float = 1700000000.0 + idx

        # Determine service if standard port
        service = None
        ports = {f["src_port"], f["dst_port"]}
        if 80 in ports or 8080 in ports:
            service = "http"
        elif 443 in ports or 8443 in ports:
            service = "ssl"
        elif 53 in ports:
            service = "dns"
        elif 22 in ports:
            service = "ssh"

        uid = f"C{parsed['sha256'][:6]}{idx + 1:04d}"
        zeek_entry = {
            "ts": ts_float,
            "uid": uid,
            "id.orig_h": f["src_ip"],
            "id.orig_p": f["src_port"],
            "id.resp_h": f["dst_ip"],
            "id.resp_p": f["dst_port"],
            "proto": f["protocol"],
            "service": service,
            "duration": float(parsed.get("duration_seconds", 0.05)),
            "orig_bytes": f.get("bytes_orig", 100),
            "resp_bytes": f.get("bytes_resp", 200),
            "orig_pkts": f.get("packets", 2),
            "resp_pkts": 2 if f.get("bytes_resp", 0) > 0 else 0,
            "conn_state": "SF",
        }
        zeek_records.append(zeek_entry)

    return zeek_records


def ingest_zeek_conn_log(
    db: Session,
    records: list[dict[str, Any]],
    sensor_id: str = "zeek-sensor-01",
    origin: str = "pcap",
) -> dict[str, Any]:
    """Ingest Zeek conn.log JSON records into the database with provenance guarantees."""
    # Ensure sensor exists
    sensor = db.get(Sensor, sensor_id)
    if sensor is None:
        sensor = Sensor(
            id=sensor_id,
            name=f"Zeek Sensor {sensor_id}",
            kind=origin,
            status="unverified",
            last_seen=utcnow(),
        )
        db.add(sensor)
    else:
        sensor.last_seen = utcnow()
    db.flush()

    inserted = 0
    skipped = 0

    for raw_rec in records:
        try:
            norm = parse_zeek_conn_record(raw_rec)
        except Exception:
            skipped += 1
            continue

        event_id = norm["event_id"]
        existing = db.execute(select(Flow).where(Flow.event_id == event_id)).scalar_one_or_none()
        if existing:
            skipped += 1
            continue

        raw_hash = hashlib.sha256(
            json.dumps(norm["raw_record"], sort_keys=True, default=str).encode()
        ).hexdigest()

        flow = Flow(
            event_id=event_id,
            sensor_id=sensor_id,
            ts=norm["ts"],
            flow_id=norm["uid"],
            src_ip=norm["src_ip"],
            dst_ip=norm["dst_ip"],
            src_port=norm["src_port"],
            dst_port=norm["dst_port"],
            protocol=norm["protocol"],
            duration_s=norm["duration_s"],
            bytes_orig=norm["bytes_orig"],
            bytes_resp=norm["bytes_resp"],
            pkts_orig=norm["pkts_orig"],
            pkts_resp=norm["pkts_resp"],
            service=norm["service"],
            origin=origin,
            raw_hash=raw_hash,
            schema_version="1.0",
        )
        db.add(flow)
        inserted += 1

    db.add(
        AuditEvent(
            entity_type="sensor_telemetry",
            entity_id=sensor_id,
            action="ingest_zeek_conn_log",
            actor="zeek_adapter",
            details_json=json.dumps({"inserted": inserted, "skipped": skipped, "total": len(records)}),
        )
    )
    db.commit()

    return {
        "sensor_id": sensor_id,
        "inserted": inserted,
        "skipped": skipped,
        "total": len(records),
        "origin": origin,
    }
