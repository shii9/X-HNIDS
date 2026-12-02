"""Source provenance API routes — Level 1.

Provides endpoints for registering, validating, and querying data sources,
PCAP provenance records, and lab scenario definitions.
"""

import base64
import json
import re
import subprocess
import struct
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from ..db import AuditEvent, get_db, utcnow
from .source_provenance import (
    HardwareEvidenceChecklist,
    validate_lab_scenario,
    validate_pcap_provenance,
    validate_source_manifest,
)

router = APIRouter(prefix="/api/v1/sources", tags=["sources"])

MAX_PCAP_UPLOAD_BYTES = 64 * 1024 * 1024
MAX_PCAP_JSON_REQUEST_BYTES = (MAX_PCAP_UPLOAD_BYTES * 4 // 3) + 1_000_000
_SAFE_PCAP_FILENAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,199}\.pcap(?:ng)?$", re.IGNORECASE)
_SAFE_SOURCE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,79}$")


def _validate_pcap_upload(filename: str, payload: bytes) -> None:
    if not _SAFE_PCAP_FILENAME.fullmatch(filename) or Path(filename).name != filename:
        raise HTTPException(status_code=422, detail="Use a safe .pcap or .pcapng filename without path components.")
    if not payload:
        raise HTTPException(status_code=400, detail="The uploaded capture is empty.")
    if len(payload) > MAX_PCAP_UPLOAD_BYTES:
        raise HTTPException(
            status_code=413,
            detail=f"PCAP exceeds the {MAX_PCAP_UPLOAD_BYTES // (1024 * 1024)} MiB upload limit.",
        )


# ---------------------------------------------------------------------------
# Request / Response models
# ---------------------------------------------------------------------------

class SourceManifestRequest(BaseModel):
    """Wraps a source manifest dict for validation."""
    manifest: dict[str, Any]


class PcapProvenanceRequest(BaseModel):
    """Wraps a PCAP provenance record for validation."""
    record: dict[str, Any]
    verify_file: bool = Field(
        default=False,
        description="If true, attempts SHA-256 file verification (requires XHNIDS_PCAP_DIR)"
    )


class LabScenarioRequest(BaseModel):
    """Wraps a lab scenario definition for validation."""
    scenario: dict[str, Any]


class HardwareChecklistRequest(BaseModel):
    """Human-submitted hardware evidence checklist."""
    span_port_confirmed: bool = False
    span_direction_verified: bool = False
    traffic_visible_on_sensor: bool = False
    utc_clock_synced: bool = False
    isolation_verified: bool = False
    verification_date: str | None = None
    verified_by: str | None = None
    notes: str = ""


class LiveSensorStartRequest(BaseModel):
    """Request a local, UAC-gated machine sensor start."""

    interface_id: str = Field(default="Ethernet 3", min_length=1, max_length=80)
    capture_only: bool = False


# ---------------------------------------------------------------------------
# Source manifest endpoints
# ---------------------------------------------------------------------------

@router.post("/manifests/validate")
def validate_manifest(body: SourceManifestRequest, db: Session = Depends(get_db)):
    """Validate a source manifest against the schema and provenance rules.

    Does NOT register the source — use POST /sources/manifests to register."""
    result = validate_source_manifest(body.manifest)
    db.add(AuditEvent(
        entity_type="source_manifest",
        entity_id=result.source_id or "unknown",
        action="validated",
        actor="api",
        details_json=json.dumps({
            "valid": result.valid,
            "error_count": len(result.errors),
            "source_type": result.source_type,
        }),
    ))
    db.commit()
    return result.to_dict()


@router.post("/manifests", status_code=201)
def register_manifest(body: SourceManifestRequest, db: Session = Depends(get_db)):
    """Validate and register a source manifest. Rejects invalid manifests."""
    result = validate_source_manifest(body.manifest)
    if not result.valid:
        raise HTTPException(
            status_code=422,
            detail={
                "message": "Source manifest validation failed",
                "errors": result.errors,
                "warnings": result.warnings,
            },
        )
    db.add(AuditEvent(
        entity_type="source_manifest",
        entity_id=result.source_id or "unknown",
        action="registered",
        actor="api",
        details_json=json.dumps({
            "source_type": result.source_type,
            "warning_count": len(result.warnings),
        }),
    ))
    db.commit()
    return {
        "status": "registered",
        "source_id": result.source_id,
        "source_type": result.source_type,
        "warnings": result.warnings,
    }


# ---------------------------------------------------------------------------
# PCAP provenance endpoints
# ---------------------------------------------------------------------------

@router.post("/pcap/validate")
def validate_pcap(body: PcapProvenanceRequest, db: Session = Depends(get_db)):
    """Validate a PCAP provenance record (hash check, no payload parsing)."""
    result = validate_pcap_provenance(body.record, verify_file=body.verify_file)
    db.add(AuditEvent(
        entity_type="pcap_provenance",
        entity_id=body.record.get("pcap_id", "unknown"),
        action="validated",
        actor="api",
        details_json=json.dumps({
            "valid": result.valid,
            "error_count": len(result.errors),
            "verify_file": body.verify_file,
        }),
    ))
    db.commit()
    return result.to_dict()


# ---------------------------------------------------------------------------
# Lab scenario endpoints
# ---------------------------------------------------------------------------

@router.post("/lab/validate")
def validate_lab(body: LabScenarioRequest, db: Session = Depends(get_db)):
    """Validate a lab scenario definition — enforces isolation and no commands."""
    result = validate_lab_scenario(body.scenario)
    db.add(AuditEvent(
        entity_type="lab_scenario",
        entity_id=body.scenario.get("scenario_id", "unknown"),
        action="validated",
        actor="api",
        details_json=json.dumps({
            "valid": result.valid,
            "error_count": len(result.errors),
        }),
    ))
    db.commit()
    return result.to_dict()


# ---------------------------------------------------------------------------
# Hardware evidence checklist
# ---------------------------------------------------------------------------

@router.post("/hardware-checklist/validate")
def validate_hardware_checklist(body: HardwareChecklistRequest):
    """Validate a hardware evidence checklist for live/SPAN sources.

    This does NOT auto-verify anything — a human must supply the evidence."""
    checklist = HardwareEvidenceChecklist(
        span_port_confirmed=body.span_port_confirmed,
        span_direction_verified=body.span_direction_verified,
        traffic_visible_on_sensor=body.traffic_visible_on_sensor,
        utc_clock_synced=body.utc_clock_synced,
        isolation_verified=body.isolation_verified,
        verification_date=body.verification_date,
        verified_by=body.verified_by,
        notes=body.notes,
    )
    return {
        "complete": checklist.complete,
        "missing_items": checklist.missing_items,
        "checklist": checklist.to_dict(),
    }


# ---------------------------------------------------------------------------
# Level 1 Traffic Ingestion & PCAP / Interface Endpoints
# ---------------------------------------------------------------------------

class LiveCaptureRequest(BaseModel):
    interface_id: str | None = None
    max_samples: int = Field(default=20, ge=1, le=100)
    auto_ingest: bool = True


class PcapUploadRequest(BaseModel):
    filename: str
    file_base64: str
    auto_ingest: bool = False
    source_id: str = "SRC-PCAP-001"


class PcapIngestRequest(BaseModel):
    source_id: str = "SRC-PCAP-001"
    flows: list[dict[str, Any]]


@router.get("/interfaces")
def list_network_interfaces():
    """List network adapters on the local machine with live IP, MAC, and stats."""
    from .traffic_ingest import get_local_interfaces
    adapters = get_local_interfaces()
    return {
        "count": len(adapters),
        "interfaces": adapters,
        "active_count": sum(1 for a in adapters if a.get("is_up")),
    }


@router.post("/live/capture")
def trigger_live_capture(body: LiveCaptureRequest, db: Session = Depends(get_db)):
    """Sample the host connection table; this is not full packet capture."""
    from .traffic_ingest import ingest_flows_batch, sample_live_host_traffic
    flows = sample_live_host_traffic(interface_name=body.interface_id, max_samples=body.max_samples)

    ingest_result = None
    if body.auto_ingest and flows:
        sensor_id = f"host-{body.interface_id or 'default'}"
        ingest_result = ingest_flows_batch(db, flows, sensor_id=sensor_id, origin="sensor")

    return {
        "sampled_flows_count": len(flows),
        "interface": body.interface_id or "primary",
        "ingest_result": ingest_result,
        "flows": flows[:15],
    }


@router.post("/live/start")
def start_live_packet_sensor(body: LiveSensorStartRequest, request: Request):
    """Launch the local sensor through a Windows UAC prompt.

    Browsers cannot elevate a PowerShell process themselves. This endpoint is
    intentionally loopback-only and starts the checked-in launcher with
    ``Start-Process -Verb RunAs`` so Windows asks the user for administrator
    approval before packet capture begins.
    """
    client_host = request.client.host if request.client else None
    if client_host not in {"127.0.0.1", "::1", "localhost"}:
        raise HTTPException(status_code=403, detail="Sensor start is available only from the local dashboard.")
    if sys.platform != "win32":
        raise HTTPException(status_code=501, detail="Automatic UAC launch is supported on Windows only.")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 ()_.-]{0,79}", body.interface_id):
        raise HTTPException(status_code=422, detail="Interface name contains unsupported characters.")

    script_path = Path(__file__).resolve().parents[3] / "scripts" / "start_level2_machine_sensor.ps1"
    if not script_path.is_file():
        raise HTTPException(status_code=503, detail="The privileged Level 2 launcher is missing.")

    launcher_args = [
        "-NoProfile",
        "-ExecutionPolicy",
        "Bypass",
        "-File",
        str(script_path),
        "-InterfaceName",
        body.interface_id,
    ]
    if body.capture_only:
        launcher_args.append("-CaptureOnly")
    # Encode the small Start-Process command so interface/path values never
    # become executable PowerShell syntax through string interpolation.
    argument_string = subprocess.list2cmdline(launcher_args)
    escaped_arguments = argument_string.replace("'", "''")
    ps_command = (
        f"$argList = '{escaped_arguments}'; "
        "Start-Process -FilePath 'powershell.exe' "
        "-ArgumentList $argList -Verb RunAs -WindowStyle Hidden"
    )
    encoded_command = base64.b64encode(ps_command.encode("utf-16le")).decode("ascii")
    creation_flags = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(
        subprocess, "CREATE_NEW_PROCESS_GROUP", 0
    )
    try:
        subprocess.Popen(
            ["powershell.exe", "-NoProfile", "-EncodedCommand", encoded_command],
            creationflags=creation_flags,
            close_fds=True,
        )
    except OSError as exc:
        raise HTTPException(status_code=503, detail=f"Unable to request the Windows UAC prompt: {exc}") from exc

    return {
        "status": "launch_requested",
        "interface": body.interface_id,
        "capture_only": body.capture_only,
        "requires_uac": True,
        "message": "Approve the Windows administrator prompt. The sensor will become online after a fresh segment is captured.",
    }


@router.get("/live/status")
def live_packet_sensor_status():
    """Report the local rotating full-packet sensor without exposing its secrets."""
    runtime_root = Path(__file__).resolve().parents[3] / "data" / "runtime" / "machine-sensor"
    capture_root = runtime_root / "captures"
    captures = sorted(
        capture_root.glob("*.pcapng") if capture_root.exists() else [],
        key=lambda path: path.stat().st_mtime,
    )
    latest = captures[-1] if captures else None
    if latest is not None:
        # A newly started launcher may use a normalized interface filename
        # (for example ``Ethernet_3``) while older evidence used a different
        # spelling (for example ``ethernet3``). Report retention for the
        # active rotating capture group instead of mixing stale generations.
        match = re.match(r"^(?P<prefix>.+)_\d{5}_\d{14}\.pcapng$", latest.name)
        if match:
            active_prefix = match.group("prefix") + "_"
            captures = [path for path in captures if path.name.startswith(active_prefix)]
            latest = captures[-1] if captures else latest
    newest_age_seconds = None
    if latest is not None:
        newest_age_seconds = max(
            0.0,
            (datetime.now(timezone.utc) - datetime.fromtimestamp(latest.stat().st_mtime, timezone.utc)).total_seconds(),
        )

    interface_name = "Ethernet 3"
    segment_seconds = 60
    retention_segments = 3
    log_tail = ""
    for log_name in ("sensor.log", "launcher.log"):
        log_path = runtime_root / log_name
        if log_path.exists():
            log_tail += log_path.read_text(encoding="utf-8", errors="replace")[-65536:]
    starts = re.findall(r"Started dumpcap PID \d+ on (.+?); (\d+)s segments, (\d+) retained\.", log_tail)
    if starts:
        interface_name, segment_value, retention_value = starts[-1]
        segment_seconds = int(segment_value)
        retention_segments = int(retention_value)

    last_processed: dict[str, Any] | None = None
    state_path = runtime_root / "processed-segments.jsonl"
    if state_path.exists():
        for line in reversed(state_path.read_text(encoding="utf-8", errors="replace")[-65536:].splitlines()):
            try:
                candidate = json.loads(line)
                if isinstance(candidate, dict):
                    last_processed = candidate
                    break
            except (json.JSONDecodeError, TypeError):
                continue

    active = latest is not None and newest_age_seconds is not None and newest_age_seconds <= segment_seconds + 90
    return {
        "active": active,
        "capture_mode": "full_packet_rotating_pcapng",
        "interface": interface_name,
        "segment_seconds": segment_seconds,
        "retention_segments": retention_segments,
        "segments_present": len(captures),
        "latest_segment": latest.name if latest else None,
        "latest_segment_bytes": latest.stat().st_size if latest else None,
        "latest_segment_updated_utc": (
            datetime.fromtimestamp(latest.stat().st_mtime, timezone.utc).isoformat() if latest else None
        ),
        "last_processed": last_processed,
        "scope_note": "Captures packets traversing the configured adapter; loopback and other virtual adapters are separate capture domains.",
    }


def _parse_uploaded_pcap(
    *, filename: str, pcap_data: bytes, auto_ingest: bool, source_id: str, db: Session
) -> dict[str, Any]:
    from .traffic_ingest import ingest_flows_batch, parse_pcap_bytes

    _validate_pcap_upload(filename, pcap_data)
    if not _SAFE_SOURCE_ID.fullmatch(source_id):
        raise HTTPException(status_code=422, detail="source_id contains unsupported characters or exceeds 80 characters.")
    try:
        parsed = parse_pcap_bytes(pcap_data)
    except (ValueError, struct.error) as exc:
        raise HTTPException(status_code=422, detail=f"PCAP parsing failed: {exc}") from exc

    pcap_record = {
        "pcap_id": f"PCAP-{parsed['sha256'][:6].upper()}",
        "filename": filename,
        "sha256": parsed["sha256"],
        "file_size_bytes": parsed["file_size_bytes"],
        "source_id": source_id,
        "registered_utc": utcnow().isoformat(),
        "schema_version": "1.0",
    }
    ingest_result = None
    if auto_ingest and parsed.get("flows"):
        ingest_result = ingest_flows_batch(
            db, parsed["flows"], sensor_id=f"pcap-{pcap_record['pcap_id']}", origin="pcap"
        )
    return {
        "filename": filename,
        "provenance_record": pcap_record,
        "parsed_summary": {
            "sha256": parsed["sha256"],
            "file_size_bytes": parsed["file_size_bytes"],
            "packet_count": parsed["packet_count"],
            "flow_count": len(parsed["flows"]),
            "protocol_counts": parsed["protocol_counts"],
            "unique_ip_count": parsed["unique_ip_count"],
            "duration_seconds": parsed["duration_seconds"],
            "start_time": parsed["start_time"],
            "end_time": parsed["end_time"],
        },
        "ingest_result": ingest_result,
        "sample_flows": parsed["flows"][:10],
    }


@router.post("/pcap/upload-binary")
async def upload_binary_pcap(
    request: Request,
    filename: str,
    auto_ingest: bool = True,
    source_id: str = "SRC-PCAP-001",
    db: Session = Depends(get_db),
):
    """Upload bounded raw PCAP bytes without base64 expansion."""
    if request.headers.get("content-type", "").split(";", 1)[0].lower() != "application/octet-stream":
        raise HTTPException(status_code=415, detail="Content-Type must be application/octet-stream.")
    pcap_data = await request.body()
    return _parse_uploaded_pcap(
        filename=filename,
        pcap_data=pcap_data,
        auto_ingest=auto_ingest,
        source_id=source_id,
        db=db,
    )


@router.post("/pcap/upload")
def upload_and_parse_pcap(body: PcapUploadRequest, db: Session = Depends(get_db)):
    """Upload and parse a PCAP/PCAPNG file safely.
    
    Extracts metadata, SHA-256 hash, packet counts, protocol stats, and 5-tuple flows.
    Optionally ingests the flows into the database.
    """
    import base64
    import binascii

    try:
        raw_b64 = body.file_base64
        if "," in raw_b64:
            raw_b64 = raw_b64.split(",", 1)[1]
        pcap_data = base64.b64decode(raw_b64, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise HTTPException(status_code=400, detail="Invalid base64 payload.") from exc
    return _parse_uploaded_pcap(
        filename=body.filename,
        pcap_data=pcap_data,
        auto_ingest=body.auto_ingest,
        source_id=body.source_id,
        db=db,
    )


@router.post("/pcap/ingest-flows")
def ingest_pcap_flows(body: PcapIngestRequest, db: Session = Depends(get_db)):
    """Ingest extracted PCAP flows into the database."""
    from .traffic_ingest import ingest_flows_batch
    if not body.flows:
        raise HTTPException(status_code=400, detail="No flows provided in request body.")

    sensor_id = f"pcap-{body.source_id}"
    res = ingest_flows_batch(db, body.flows, sensor_id=sensor_id, origin="pcap")
    return res


@router.get("/flows")
def list_source_flows(
    origin: str | None = None,
    protocol: str | None = None,
    search: str | None = Query(default=None, min_length=1, max_length=120),
    since: datetime | None = None,
    limit: int = Query(default=50, ge=1, le=500),
    db: Session = Depends(get_db)
):
    """Retrieve recent flows, applying database filters before the row limit."""
    from ..db import Flow
    q = select(Flow).order_by(Flow.ts.desc(), Flow.id.desc())
    if origin and origin != "all":
        q = q.where(Flow.origin == origin)
    if protocol and protocol != "all":
        q = q.where(Flow.protocol == protocol.lower())
    if search:
        term = search.strip()
        if term:
            q = q.where(or_(Flow.src_ip.contains(term, autoescape=True),
                            Flow.dst_ip.contains(term, autoescape=True)))
    if since is not None:
        if since.tzinfo is None or since.utcoffset() is None:
            raise HTTPException(status_code=422, detail="since must include a timezone offset")
        q = q.where(Flow.ts >= since)
    q = q.limit(limit)

    rows = db.execute(q).scalars().all()
    return [
        {
            "id": r.id,
            "event_id": r.event_id,
            "sensor_id": r.sensor_id,
            "timestamp": r.ts.isoformat(),
            "src_ip": r.src_ip,
            "dst_ip": r.dst_ip,
            "src_port": r.src_port,
            "dst_port": r.dst_port,
            "protocol": r.protocol,
            "bytes_orig": r.bytes_orig,
            "bytes_resp": r.bytes_resp,
            "origin": r.origin,
            "raw_hash": r.raw_hash,
        }
        for r in rows
    ]


@router.get("/summary")
def get_sources_dashboard_summary(db: Session = Depends(get_db)):
    """Summary metrics for the Level 1 Dashboard."""
    from sqlalchemy import func
    from ..db import Flow, Sensor

    flow_counts = dict(
        db.execute(select(Flow.origin, func.count(Flow.id)).group_by(Flow.origin)).all()
    )
    total_flows = sum(flow_counts.values())

    proto_counts = dict(
        db.execute(select(Flow.protocol, func.count(Flow.id)).group_by(Flow.protocol)).all()
    )

    sensor_count = db.execute(select(func.count(Sensor.id))).scalar() or 0

    return {
        "level": 1,
        "gate_state": "software_ready",
        "total_flows": total_flows,
        "flows_by_origin": {
            "live_span": flow_counts.get("live_span", 0),
            "pcap": flow_counts.get("pcap", 0),
            "fixture": flow_counts.get("fixture", 0),
            "sensor": flow_counts.get("sensor", 0),
        },
        "protocols": proto_counts,
        "sensors_count": sensor_count,
        "timestamp": utcnow().isoformat(),
    }


@router.get("/topology")
def get_network_topology(
    origin: str | None = None,
    protocol: str | None = None,
    limit: int = Query(default=200, ge=10, le=1000),
    db: Session = Depends(get_db),
):
    """Level 10 — Bounded Network Intelligence Topology Projection from verified flows."""
    from ..db import Flow

    q = select(Flow).where(Flow.origin != "fixture").order_by(Flow.ts.desc(), Flow.id.desc())
    if origin and origin != "all":
        q = q.where(Flow.origin == origin)
    if protocol and protocol != "all":
        q = q.where(Flow.protocol == protocol.lower())
    q = q.limit(limit)

    rows = db.execute(q).scalars().all()

    nodes_map: dict[str, dict[str, Any]] = {}
    edges_map: dict[str, dict[str, Any]] = {}

    for r in rows:
        src = r.src_ip
        dst = r.dst_ip
        bytes_tot = (r.bytes_orig or 0) + (r.bytes_resp or 0)

        for ip in (src, dst):
            if ip not in nodes_map:
                is_internal = ip.startswith((
                    "10.", "192.168.", "172.16.", "172.17.", "172.18.", "172.19.",
                    "172.20.", "172.21.", "172.22.", "172.23.", "172.24.", "172.25.",
                    "172.26.", "172.27.", "172.28.", "172.29.", "172.30.", "172.31.",
                    "127.", "fe80:", "::1",
                ))
                nodes_map[ip] = {
                    "id": ip,
                    "ip": ip,
                    "role": "internal" if is_internal else "external",
                    "flow_count": 0,
                    "bytes_total": 0,
                    "first_seen": r.ts.isoformat(),
                    "last_seen": r.ts.isoformat(),
                }
            nodes_map[ip]["flow_count"] += 1
            nodes_map[ip]["bytes_total"] += bytes_tot
            if r.ts.isoformat() > nodes_map[ip]["last_seen"]:
                nodes_map[ip]["last_seen"] = r.ts.isoformat()
            if r.ts.isoformat() < nodes_map[ip]["first_seen"]:
                nodes_map[ip]["first_seen"] = r.ts.isoformat()

        edge_key = f"{src}→{dst}"
        if edge_key not in edges_map:
            edges_map[edge_key] = {
                "id": edge_key,
                "src_ip": src,
                "dst_ip": dst,
                "protocol": r.protocol,
                "flow_count": 0,
                "bytes_total": 0,
                "representative_flow_id": r.id,
                "raw_hash": r.raw_hash,
            }
        edges_map[edge_key]["flow_count"] += 1
        edges_map[edge_key]["bytes_total"] += bytes_tot

    return {
        "level": 10,
        "contract_version": "network-intelligence/1.0",
        "status": "operational",
        "projection": "bounded_read_only",
        "evidence_source": "verified_flows",
        "total_source_flows": len(rows),
        "node_count": len(nodes_map),
        "edge_count": len(edges_map),
        "nodes": list(nodes_map.values()),
        "edges": list(edges_map.values()),
    }


