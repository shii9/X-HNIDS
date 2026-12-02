"""Level 2 — Collector API Routes.

Provides authenticated, bounded, rate-limited endpoints for:
  - Zeek conn.log submission (sensor authenticated)
  - Suricata EVE JSON submission (sensor authenticated)
  - PCAP-triggered Zeek/Suricata processing via WSL
  - Sensor registration and key management
  - Sensor health dashboard
  - Queue status and replay
  - Level 2 operational summary

Security model (SENSOR-002):
  - Every ingest endpoint requires 'X-Sensor-ID' and 'Authorization: Bearer <key>' headers.
  - Requests exceeding MAX_BATCH_SIZE or MAX_REQUEST_BYTES are rejected with 413.
  - Rate limit per sensor: RATE_LIMIT_RPM requests/minute → 429.
  - Nonce replay: 409 Conflict.
  - Fixture events submitted as live are rejected: 422.
"""

import json
import os
from pathlib import Path
from typing import Any, Literal

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from ..db import AuditEvent, get_db, utcnow
from .collector_auth import (
    CollectorRejection,
    MAX_BATCH_SIZE,
    MAX_REQUEST_BYTES,
    authenticate_admin,
    authenticate_sensor,
    enforce_nonce,
    enforce_rate_limit,
    reject_fixture_as_live,
    sensor_registry,
    validate_batch_size,
)
from .sensor_health import sensor_health
from .suricata_adapter import (
    ingest_eve_records,
    parse_eve_file,
    parse_eve_record,
    run_suricata_on_pcap_via_wsl,
    run_zeek_on_pcap_via_wsl,
)
from .traffic_ingest import parse_pcap_bytes
from .zeek_adapter import ingest_zeek_conn_log, parse_zeek_conn_record, pcap_to_zeek_conn_log

router = APIRouter(prefix="/api/v1/collector", tags=["collector-level2"])

# ---------------------------------------------------------------------------
# Helper: extract and validate collector auth headers
# ---------------------------------------------------------------------------

def _require_sensor_auth(
    x_sensor_id: str | None,
    authorization: str | None,
) -> str:
    """Extract bearer token and authenticate. Returns sensor_id."""
    if not x_sensor_id:
        raise HTTPException(status_code=401, detail="Missing X-Sensor-ID header.")
    token = ""
    if authorization and authorization.lower().startswith("bearer "):
        token = authorization[7:].strip()
    try:
        authenticate_sensor(x_sensor_id, token)
        enforce_rate_limit(x_sensor_id)
    except CollectorRejection as exc:
        raise HTTPException(status_code=exc.http_status, detail=exc.reason)
    return x_sensor_id


def _require_admin(x_admin_token: str | None) -> None:
    try:
        authenticate_admin(x_admin_token)
    except CollectorRejection as exc:
        raise HTTPException(status_code=exc.http_status, detail=exc.reason)


def _resolve_authorized_pcap(pcap_path: str) -> Path:
    configured_root = os.getenv("XHNIDS_PCAP_ROOT")
    roots = []
    if configured_root:
        roots.append(Path(configured_root).resolve())
    roots.append((Path(__file__).resolve().parents[3] / "data" / "runtime" / "machine-sensor" / "captures").resolve())
    roots.append((Path(__file__).resolve().parents[3] / "data" / "captures").resolve())

    supplied = Path(pcap_path)
    candidate = None
    for r in roots:
        test_path = supplied.resolve() if supplied.is_absolute() else (r / supplied).resolve()
        try:
            test_path.relative_to(r)
            candidate = test_path
            break
        except ValueError:
            continue

    if candidate is None:
        raise HTTPException(status_code=403, detail="PCAP path is outside XHNIDS_PCAP_ROOT.")
    if candidate.suffix.lower() not in {".pcap", ".pcapng"}:
        raise HTTPException(status_code=422, detail="Only .pcap and .pcapng files are allowed.")
    if not candidate.is_file():
        raise HTTPException(status_code=404, detail="Authorized PCAP file was not found.")
    return candidate


# ---------------------------------------------------------------------------
# Sensor registration endpoints
# ---------------------------------------------------------------------------

class SensorRegisterRequest(BaseModel):
    sensor_id: str = Field(..., min_length=3, max_length=80)
    kind: str = Field(default="zeek", pattern="^(zeek|suricata|nfstream|host)$")
    api_key: str | None = Field(default=None, description="Optional: supply your own key (min 32 chars).")


class SensorRotateRequest(BaseModel):
    sensor_id: str


@router.post("/sensors/register", status_code=201)
def register_sensor(
    body: SensorRegisterRequest,
    db: Session = Depends(get_db),
    x_admin_token: str | None = Header(default=None),
):
    """Register a new sensor and receive its API key.
    
    The key is returned ONCE and is not recoverable — store it securely.
    """
    _require_admin(x_admin_token)
    if body.api_key and len(body.api_key) < 32:
        raise HTTPException(status_code=422, detail="api_key must be at least 32 characters.")
    try:
        result = sensor_registry.register_sensor(body.sensor_id, kind=body.kind, api_key=body.api_key)
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc))

    db.add(AuditEvent(
        entity_type="sensor",
        entity_id=body.sensor_id,
        action="registered",
        actor="api",
        details_json=json.dumps({"kind": body.kind}),
    ))
    db.commit()
    return result


@router.post("/sensors/rotate-key")
def rotate_sensor_key(
    body: SensorRotateRequest,
    db: Session = Depends(get_db),
    x_admin_token: str | None = Header(default=None),
):
    """Rotate API key for an existing sensor."""
    _require_admin(x_admin_token)
    try:
        result = sensor_registry.rotate_key(body.sensor_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    db.add(AuditEvent(
        entity_type="sensor",
        entity_id=body.sensor_id,
        action="key_rotated",
        actor="api",
        details_json="{}",
    ))
    db.commit()
    return result


@router.get("/sensors")
def list_registered_sensors(x_admin_token: str | None = Header(default=None)):
    """List all registered sensors (no key material exposed)."""
    _require_admin(x_admin_token)
    return {"sensors": sensor_registry.list_sensors()}


# ---------------------------------------------------------------------------
# Zeek conn.log submission endpoint
# ---------------------------------------------------------------------------

class ZeekSubmitRequest(BaseModel):
    records: list[dict[str, Any]] = Field(..., max_length=MAX_BATCH_SIZE)
    nonce: str = Field(..., min_length=32, max_length=128, pattern="^[A-Za-z0-9._~-]+$")
    origin: str = Field(default="sensor", pattern="^sensor$")


@router.post("/zeek/submit")
async def submit_zeek_records(
    body: ZeekSubmitRequest,
    request: Request,
    db: Session = Depends(get_db),
    x_sensor_id: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
):
    """Submit Zeek conn.log JSON records from an authenticated sensor.
    
    Requires headers: X-Sensor-ID, Authorization: Bearer <api_key>.
    """
    sensor_id = _require_sensor_auth(x_sensor_id, authorization)

    # Request size limit
    content_length = request.headers.get("content-length")
    if content_length and int(content_length) > MAX_REQUEST_BYTES:
        raise HTTPException(status_code=413, detail=f"Request body exceeds {MAX_REQUEST_BYTES} bytes.")

    try:
        enforce_nonce(sensor_id, body.nonce)
        validate_batch_size(body.records)
        reject_fixture_as_live(body.records, body.origin)
        for record in body.records:
            parse_zeek_conn_record(record)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=f"Invalid Zeek record: {exc}")
    except CollectorRejection as exc:
        raise HTTPException(status_code=exc.http_status, detail=exc.reason)

    # Durable queue: write before DB
    from .event_queue import zeek_flow_queue
    seq_ids = zeek_flow_queue.enqueue(body.records, sensor_id=sensor_id, origin=body.origin)

    try:
        result = ingest_zeek_conn_log(db, body.records, sensor_id=sensor_id, origin=body.origin)
        zeek_flow_queue.commit_batch(seq_ids)
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Zeek ingest failed: {exc}")

    sensor_health.record_ingest(
        sensor_id,
        events_accepted=result["inserted"],
        parser_errors=result["skipped"],
    )
    sensor_health.set_queue_backlog(sensor_id, zeek_flow_queue.stats()["pending"])

    db.add(AuditEvent(
        entity_type="collector_submission",
        entity_id=sensor_id,
        action="zeek_batch_accepted",
        actor=sensor_id,
        details_json=json.dumps({"inserted": result["inserted"], "skipped": result["skipped"]}),
    ))
    db.commit()

    return {"status": "accepted", **result}


# ---------------------------------------------------------------------------
# Suricata EVE JSON submission endpoint
# ---------------------------------------------------------------------------

class SuricataSubmitRequest(BaseModel):
    events: list[dict[str, Any]] = Field(..., max_length=MAX_BATCH_SIZE)
    nonce: str = Field(..., min_length=32, max_length=128, pattern="^[A-Za-z0-9._~-]+$")
    origin: str = Field(default="sensor", pattern="^sensor$")


@router.post("/suricata/submit")
async def submit_suricata_events(
    body: SuricataSubmitRequest,
    request: Request,
    db: Session = Depends(get_db),
    x_sensor_id: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
):
    """Submit Suricata EVE JSON events from an authenticated sensor.
    
    Requires headers: X-Sensor-ID, Authorization: Bearer <api_key>.
    Accepts event_type: alert, flow, stats, dns, http, tls.
    """
    sensor_id = _require_sensor_auth(x_sensor_id, authorization)

    content_length = request.headers.get("content-length")
    if content_length and int(content_length) > MAX_REQUEST_BYTES:
        raise HTTPException(status_code=413, detail=f"Request body exceeds {MAX_REQUEST_BYTES} bytes.")

    try:
        enforce_nonce(sensor_id, body.nonce)
        validate_batch_size(body.events)
        reject_fixture_as_live(body.events, body.origin)
        parsed = [parse_eve_record(ev) for ev in body.events]
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=f"Invalid Suricata record: {exc}")
    except CollectorRejection as exc:
        raise HTTPException(status_code=exc.http_status, detail=exc.reason)

    # Durable queue
    from .event_queue import suricata_alert_queue
    seq_ids = suricata_alert_queue.enqueue(body.events, sensor_id=sensor_id, origin=body.origin)

    try:
        result = ingest_eve_records(db, parsed, sensor_id=sensor_id, origin=body.origin)
        suricata_alert_queue.commit_batch(seq_ids)
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Suricata ingest failed: {exc}")

    # Update stats if any stats events present
    for ev in body.events:
        if ev.get("event_type") == "stats":
            stats_data = ev.get("stats", {}).get("capture", {})
            sensor_health.record_suricata_stats(
                sensor_id,
                kernel_packets=stats_data.get("kernel_packets"),
                kernel_drops=stats_data.get("kernel_drops"),
            )

    sensor_health.record_ingest(
        sensor_id,
        events_accepted=result["alerts_inserted"] + result["flows_inserted"],
        parser_errors=0,
    )
    sensor_health.set_queue_backlog(sensor_id, suricata_alert_queue.stats()["pending"])
    db.add(AuditEvent(
        entity_type="collector_submission",
        entity_id=sensor_id,
        action="suricata_batch_accepted",
        actor=sensor_id,
        details_json=json.dumps({
            "alerts_inserted": result["alerts_inserted"],
            "flows_inserted": result["flows_inserted"],
            "stats_events": result["stats_events"],
        }),
    ))
    db.commit()

    return {"status": "accepted", **result}


# ---------------------------------------------------------------------------
# Sensor heartbeat endpoint
# ---------------------------------------------------------------------------

class HeartbeatRequest(BaseModel):
    sensor_id: str
    kind: str = "unknown"
    metadata: dict[str, Any] = Field(default_factory=dict)


@router.post("/heartbeat")
def sensor_heartbeat(
    body: HeartbeatRequest,
    x_sensor_id: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
):
    """Authenticated sensor heartbeat. Updates health store."""
    sensor_id = _require_sensor_auth(x_sensor_id, authorization)
    if sensor_id != body.sensor_id:
        raise HTTPException(status_code=403, detail="sensor_id header mismatch.")
    sensor_health.record_heartbeat(sensor_id, kind=body.kind, metadata=body.metadata)
    return {"status": "ok", "sensor_id": sensor_id, "acknowledged_utc": utcnow().isoformat()}


# ---------------------------------------------------------------------------
# PCAP-triggered Zeek + Suricata processing (WSL bridge)
# ---------------------------------------------------------------------------

class PcapAnalyzeRequest(BaseModel):
    pcap_path: str = Field(..., description="Absolute Windows path to the PCAP file.")
    run_zeek: bool = True
    run_suricata: bool = True
    sensor_id_zeek: str = "zeek-wsl-01"
    sensor_id_suricata: str = "suricata-wsl-01"
    origin: Literal["pcap", "sensor"] = "pcap"


class QueueReplayRequest(BaseModel):
    queue_name: str = Field(..., pattern="^(zeek_flows|suricata_alerts)$")
    batch_size: int = Field(default=50, ge=1, le=500)


@router.post("/pcap/analyze")
def analyze_pcap_with_tools(
    body: PcapAnalyzeRequest,
    db: Session = Depends(get_db),
    x_admin_token: str | None = Header(default=None),
):
    """Run Zeek and/or Suricata on a PCAP file via WSL, then ingest results.
    
    This is the primary path for Step A (Zeek) and Step B (Suricata) verification.
    Requires the collector administrator token and an allowlisted PCAP root.
    """
    _require_admin(x_admin_token)
    pcap_path = _resolve_authorized_pcap(body.pcap_path)
    try:
        with pcap_path.open("rb") as capture_file:
            parse_pcap_bytes(capture_file.read(24), max_packets=0)
    except (OSError, ValueError) as exc:
        raise HTTPException(
            status_code=422,
            detail=f"Invalid PCAP/PCAPNG file: {exc}",
        ) from exc
    results: dict[str, Any] = {"pcap_path": str(pcap_path), "origin": body.origin}

    # Step A — Zeek
    if body.run_zeek:
        zeek_result = run_zeek_on_pcap_via_wsl(pcap_path)
        results["zeek_wsl"] = zeek_result

        conn_log_path = zeek_result.get("conn_log_path")
        if conn_log_path and Path(conn_log_path).exists():
            # Parse real Zeek conn.log JSON lines
            records = []
            errors = 0
            with open(conn_log_path, encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    try:
                        records.append(json.loads(line))
                    except json.JSONDecodeError:
                        errors += 1

            if records:
                ingest_result = ingest_zeek_conn_log(
                    db, records, sensor_id=body.sensor_id_zeek, origin=body.origin
                )
                sensor_health.record_ingest(
                    body.sensor_id_zeek,
                    events_accepted=ingest_result["inserted"],
                    parser_errors=errors + ingest_result["skipped"],
                )
                results["zeek_ingest"] = ingest_result
                results["zeek_ingest"]["conn_log_lines"] = len(records)
                results["zeek_ingest"]["parse_errors"] = errors
            else:
                # Fall back to Python PCAP bridge (no real Zeek output)
                fallback_records = pcap_to_zeek_conn_log(pcap_path)
                ingest_result = ingest_zeek_conn_log(
                    db, fallback_records, sensor_id=body.sensor_id_zeek, origin=body.origin
                )
                results["zeek_ingest"] = {**ingest_result, "source": "python_pcap_bridge_fallback"}
        else:
            # Zeek not installed or PCAP had no traffic — use Python bridge
            try:
                fallback_records = pcap_to_zeek_conn_log(pcap_path)
                ingest_result = ingest_zeek_conn_log(
                    db, fallback_records, sensor_id=body.sensor_id_zeek, origin=body.origin
                )
                results["zeek_ingest"] = {**ingest_result, "source": "python_pcap_bridge_fallback"}
            except FileNotFoundError as exc:
                results["zeek_ingest"] = {"error": str(exc), "inserted": 0}

    # Step B — Suricata
    if body.run_suricata:
        suricata_result = run_suricata_on_pcap_via_wsl(pcap_path)
        results["suricata_wsl"] = suricata_result

        eve_path = suricata_result.get("eve_json_path")
        if eve_path and Path(eve_path).exists():
            parsed = parse_eve_file(eve_path)
            ingest_result = ingest_eve_records(
                db, parsed, sensor_id=body.sensor_id_suricata, origin=body.origin
            )
            sensor_health.record_ingest(
                body.sensor_id_suricata,
                events_accepted=ingest_result["alerts_inserted"] + ingest_result["flows_inserted"],
            )
            results["suricata_ingest"] = ingest_result
        else:
            results["suricata_ingest"] = {
                "status": "no_eve_output",
                "note": "Suricata not installed in WSL or produced no EVE JSON for this PCAP.",
            }

    return results


# ---------------------------------------------------------------------------
# Sensor health endpoints
# ---------------------------------------------------------------------------

@router.get("/health/sensors")
def get_all_sensor_health(x_admin_token: str | None = Header(default=None)):
    """Return health snapshots for all known sensors."""
    _require_admin(x_admin_token)
    return {
        "summary": sensor_health.get_summary(),
        "sensors": sensor_health.get_all_health(),
    }


@router.get("/health/sensors/{sensor_id}")
def get_sensor_health(sensor_id: str, x_admin_token: str | None = Header(default=None)):
    """Return health snapshot for a specific sensor."""
    _require_admin(x_admin_token)
    h = sensor_health.get_sensor_health(sensor_id)
    if h is None:
        raise HTTPException(status_code=404, detail=f"Sensor '{sensor_id}' not found in health store.")
    return h


# ---------------------------------------------------------------------------
# Queue status and replay endpoints
# ---------------------------------------------------------------------------

@router.get("/queue/status")
def get_queue_status(x_admin_token: str | None = Header(default=None)):
    """Return queue statistics for all named queues."""
    _require_admin(x_admin_token)
    from .event_queue import suricata_alert_queue, suricata_flow_queue, zeek_flow_queue
    return {
        "queues": [
            zeek_flow_queue.stats(),
            suricata_alert_queue.stats(),
            suricata_flow_queue.stats(),
        ]
    }


@router.post("/queue/replay")
def replay_collector_queue(
    body: QueueReplayRequest,
    db: Session = Depends(get_db),
    x_admin_token: str | None = Header(default=None),
):
    """Replay uncommitted events after a transient failure or restart."""
    _require_admin(x_admin_token)
    from .event_queue import replay_pending, suricata_alert_queue, zeek_flow_queue

    queue = zeek_flow_queue if body.queue_name == "zeek_flows" else suricata_alert_queue

    def processor(envelope: dict[str, Any]) -> bool:
        payload = envelope["payload"]
        sensor_id = envelope["sensor_id"]
        origin = envelope["origin"]
        if body.queue_name == "zeek_flows":
            result = ingest_zeek_conn_log(db, [payload], sensor_id=sensor_id, origin=origin)
            return result["inserted"] + result["skipped"] == 1
        result = ingest_eve_records(db, [parse_eve_record(payload)], sensor_id=sensor_id, origin=origin)
        accounted = (
            result["alerts_inserted"] + result["alerts_skipped"] +
            result["flows_inserted"] + result["flows_skipped"] +
            result["stats_events"] + result["other_events"]
        )
        return accounted == 1

    result = replay_pending(queue, processor, batch_size=body.batch_size)
    return {"queue_name": body.queue_name, **result, "remaining": queue.stats()["pending"]}


# ---------------------------------------------------------------------------
# Level 2 operational summary
# ---------------------------------------------------------------------------

@router.get("/summary")
def level2_summary(
    db: Session = Depends(get_db),
    x_admin_token: str | None = Header(default=None),
):
    """Level 2 operational summary — feeds the SOC dashboard Level 2 panel."""
    _require_admin(x_admin_token)
    from sqlalchemy import func, select
    from ..db import Alert, Flow

    flow_count = db.scalar(select(func.count()).select_from(Flow)) or 0
    pcap_flow_count = db.scalar(
        select(func.count()).select_from(Flow).where(Flow.origin == "pcap")
    ) or 0
    sensor_flow_count = db.scalar(
        select(func.count()).select_from(Flow).where(Flow.origin == "sensor")
    ) or 0

    alert_count = db.scalar(select(func.count()).select_from(Alert)) or 0
    suricata_alerts = db.scalar(
        select(func.count()).select_from(Alert).where(Alert.source_type == "suricata")
    ) or 0
    non_fixture_alerts = db.scalar(
        select(func.count()).select_from(Alert).where(Alert.origin != "fixture")
    ) or 0

    from .event_queue import suricata_alert_queue, zeek_flow_queue
    from .source_routes import live_packet_sensor_status
    health_summary = sensor_health.get_summary()
    live_status = live_packet_sensor_status()
    last_processed = live_status.get("last_processed") or {}
    live_zeek_ingest = int(last_processed.get("zeek_inserted", 0) or 0) > 0
    live_suricata_ingest = int(last_processed.get("suricata_flows_inserted", 0) or 0) > 0
    local_sensor_active = bool(live_status.get("active"))
    operational_blockers = []
    if not local_sensor_active:
        operational_blockers.append("The local rotating full-packet sensor is not active.")
    if not live_zeek_ingest:
        operational_blockers.append("No completed live segment has produced Zeek flows.")
    if not live_suricata_ingest:
        operational_blockers.append("No completed live segment has produced Suricata flows.")
    operationally_verified = not operational_blockers

    return {
        "level": 2,
        "gate_state": (
            "operationally_verified_local_machine"
            if operationally_verified
            else "software_ready"
        ),
        "operationally_verified": operationally_verified,
        "operational_blockers": operational_blockers,
        "telemetry": {
            "total_flows": flow_count,
            "pcap_flows": pcap_flow_count,
            "sensor_flows": sensor_flow_count,
        },
        "security_evidence": {
            "total_alerts": alert_count,
            "suricata_alerts": suricata_alerts,
            "live_sensor_alerts": non_fixture_alerts,
        },
        "collector": {
            "registered_sensors": sensor_registry.sensor_count(),
            "active_sensors": len(sensor_registry.active_sensor_ids()),
        },
        "sensor_health": health_summary,
        "queues": {
            "zeek_pending": zeek_flow_queue.stats()["pending"],
            "suricata_pending": suricata_alert_queue.stats()["pending"],
        },
        "checklist": {
            "zeek_pcap_ingested": pcap_flow_count > 0,
            "suricata_ingested": suricata_alerts > 0,
            "sensor_auth_enabled": sensor_registry.sensor_count() > 0,
            "health_monitoring_active": health_summary["sensors_total"] > 0,
            "durable_queue_active": True,
            "local_full_packet_sensor_active": local_sensor_active,
            "local_zeek_live_ingest": live_zeek_ingest,
            "local_suricata_live_ingest": live_suricata_ingest,
        },
        "local_sensor": live_status,
        "timestamp": utcnow().isoformat(),
    }
