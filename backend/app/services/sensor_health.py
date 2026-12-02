"""Level 2 — Sensor Health Monitor.

Tracks per-sensor heartbeats, event rates, parser errors, queue backlog,
and available packet-loss counters.

Key design constraints:
  - If a measurement is not available, it is reported as null/None — never 0.
  - Zeek missed_bytes ≠ NIC kernel drops — both are tracked separately.
  - Suricata capture stats (kernel_packets / kernel_drops) are optional.
  - All health data stored in-process with periodic flush to AuditEvent log.
"""

import json
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timezone
from typing import Any

from ..db import AuditEvent, Sensor, SessionLocal, utcnow

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

HEARTBEAT_TIMEOUT_SECONDS = 60   # sensor considered offline after 60s with no heartbeat
METRIC_HISTORY_DEPTH = 120        # keep last N metric samples per sensor (2-minute at 1s poll)


# ---------------------------------------------------------------------------
# Sensor Health Store
# ---------------------------------------------------------------------------

class SensorHealthStore:
    """Thread-safe in-process sensor health state store.
    
    Updated by:
      - Heartbeat reports from remote sensors
      - Ingest result callbacks (event count, parser errors)
      - Suricata stats events (kernel drops)
      - Zeek missed_bytes parser
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        # sensor_id -> health record
        self._health: dict[str, dict[str, Any]] = {}
        # sensor_id -> deque of (epoch, events_received) tuples for rate calculation
        self._rate_samples: dict[str, deque] = defaultdict(lambda: deque(maxlen=METRIC_HISTORY_DEPTH))
        # queue backlog: sensor_id -> int (items in durable queue)
        self._queue_backlog: dict[str, int] = {}
        # dead-letter counts
        self._dead_letter: dict[str, int] = defaultdict(int)

    # ------------------------------------------------------------------
    # Heartbeat
    # ------------------------------------------------------------------

    def record_heartbeat(self, sensor_id: str, kind: str = "unknown", metadata: dict | None = None) -> None:
        """Record a live heartbeat from a sensor."""
        with self._lock:
            now = time.time()
            if sensor_id not in self._health:
                self._health[sensor_id] = {
                    "sensor_id": sensor_id,
                    "kind": kind,
                    "first_seen_utc": datetime.fromtimestamp(now, tz=timezone.utc).isoformat(),
                    "events_received": 0,
                    "parser_errors": 0,
                    "kernel_packets": None,
                    "kernel_drops": None,
                    "zeek_missed_bytes": None,
                }
            rec = self._health[sensor_id]
            rec["last_heartbeat_epoch"] = now
            rec["last_heartbeat_utc"] = datetime.fromtimestamp(now, tz=timezone.utc).isoformat()
            rec["state"] = "connected"
            if metadata:
                rec.update({k: v for k, v in metadata.items() if k not in ("sensor_id",)})

    # ------------------------------------------------------------------
    # Ingest result update
    # ------------------------------------------------------------------

    def record_ingest(self, sensor_id: str, events_accepted: int, parser_errors: int = 0) -> None:
        """Update event count and parser error count after an ingest batch."""
        with self._lock:
            now = time.time()
            if sensor_id not in self._health:
                self._health[sensor_id] = {
                    "sensor_id": sensor_id,
                    "kind": "unknown",
                    "events_received": 0,
                    "parser_errors": 0,
                    "kernel_packets": None,
                    "kernel_drops": None,
                    "zeek_missed_bytes": None,
                }
            rec = self._health[sensor_id]
            rec["events_received"] = rec.get("events_received", 0) + events_accepted
            rec["parser_errors"] = rec.get("parser_errors", 0) + parser_errors
            rec["last_ingest_epoch"] = now
            rec["last_ingest_utc"] = datetime.fromtimestamp(now, tz=timezone.utc).isoformat()

            # Rate sample: (epoch, cumulative_events)
            self._rate_samples[sensor_id].append((now, rec["events_received"]))

    # ------------------------------------------------------------------
    # Suricata capture stats
    # ------------------------------------------------------------------

    def record_suricata_stats(
        self,
        sensor_id: str,
        kernel_packets: int | None,
        kernel_drops: int | None,
    ) -> None:
        """Update Suricata kernel capture statistics.
        
        NOTE: These counters are cumulative since Suricata start.
        If unavailable (e.g., pcap-file mode), pass None — never pass 0 as a proxy.
        """
        with self._lock:
            if sensor_id not in self._health:
                self._health[sensor_id] = {
                    "sensor_id": sensor_id,
                    "kind": "suricata",
                    "events_received": 0,
                    "parser_errors": 0,
                }
            rec = self._health[sensor_id]
            rec["kernel_packets"] = kernel_packets  # None if unavailable
            rec["kernel_drops"] = kernel_drops       # None if unavailable
            if kernel_packets and kernel_drops and kernel_packets > 0:
                rec["drop_rate_pct"] = round(kernel_drops / kernel_packets * 100, 2)
            else:
                rec["drop_rate_pct"] = None  # not available

    # ------------------------------------------------------------------
    # Zeek missed_bytes
    # ------------------------------------------------------------------

    def record_zeek_missed_bytes(self, sensor_id: str, missed_bytes: int | None) -> None:
        """Record Zeek's missed_bytes counter.
        
        Zeek missed_bytes = bytes from incomplete stream reassembly,
        NOT equivalent to NIC kernel drops. Stored separately.
        """
        with self._lock:
            if sensor_id not in self._health:
                self._health[sensor_id] = {
                    "sensor_id": sensor_id,
                    "kind": "zeek",
                    "events_received": 0,
                    "parser_errors": 0,
                }
            self._health[sensor_id]["zeek_missed_bytes"] = missed_bytes

    # ------------------------------------------------------------------
    # Queue backlog
    # ------------------------------------------------------------------

    def set_queue_backlog(self, sensor_id: str, backlog: int) -> None:
        with self._lock:
            self._queue_backlog[sensor_id] = backlog

    def increment_dead_letter(self, sensor_id: str) -> None:
        with self._lock:
            self._dead_letter[sensor_id] += 1

    # ------------------------------------------------------------------
    # State computation
    # ------------------------------------------------------------------

    def _compute_state(self, rec: dict[str, Any]) -> str:
        """Derive online/degraded/offline state from last heartbeat time."""
        last_hb = rec.get("last_heartbeat_epoch")
        if last_hb is None:
            return "no_heartbeat"
        elapsed = time.time() - last_hb
        if elapsed < HEARTBEAT_TIMEOUT_SECONDS:
            return "connected"
        if elapsed < HEARTBEAT_TIMEOUT_SECONDS * 3:
            return "stale"
        return "offline"

    def _event_rate_per_minute(self, sensor_id: str) -> float | None:
        """Compute events/minute from recent rate samples."""
        samples = list(self._rate_samples[sensor_id])
        if len(samples) < 2:
            return None
        oldest_epoch, oldest_count = samples[0]
        newest_epoch, newest_count = samples[-1]
        elapsed = newest_epoch - oldest_epoch
        if elapsed < 1:
            return None
        return round((newest_count - oldest_count) / elapsed * 60, 1)

    # ------------------------------------------------------------------
    # Public health snapshot
    # ------------------------------------------------------------------

    def get_sensor_health(self, sensor_id: str) -> dict[str, Any] | None:
        """Return health snapshot for a single sensor. None if unknown."""
        with self._lock:
            rec = self._health.get(sensor_id)
            if rec is None:
                return None
            return {
                **rec,
                "state": self._compute_state(rec),
                "events_per_minute": self._event_rate_per_minute(sensor_id),
                "queue_backlog": self._queue_backlog.get(sensor_id),
                "dead_letter_count": self._dead_letter.get(sensor_id, 0),
                "snapshot_utc": datetime.now(timezone.utc).isoformat(),
            }

    def get_all_health(self) -> list[dict[str, Any]]:
        """Return health snapshots for all known sensors."""
        with self._lock:
            result = []
            for sensor_id, rec in self._health.items():
                result.append({
                    **rec,
                    "state": self._compute_state(rec),
                    "events_per_minute": self._event_rate_per_minute(sensor_id),
                    "queue_backlog": self._queue_backlog.get(sensor_id),
                    "dead_letter_count": self._dead_letter.get(sensor_id, 0),
                })
            return result

    def get_summary(self) -> dict[str, Any]:
        """Return aggregate health summary for the dashboard."""
        with self._lock:
            all_states = [self._compute_state(r) for r in self._health.values()]
            total = len(all_states)
            connected = sum(1 for s in all_states if s == "connected")
            stale = sum(1 for s in all_states if s == "stale")
            offline = sum(1 for s in all_states if s in ("offline", "no_heartbeat"))
            total_events = sum(r.get("events_received", 0) for r in self._health.values())
            total_errors = sum(r.get("parser_errors", 0) for r in self._health.values())
            total_backlog = sum(self._queue_backlog.values())
            total_dead = sum(self._dead_letter.values())
            return {
                "sensors_total": total,
                "sensors_connected": connected,
                "sensors_stale": stale,
                "sensors_offline": offline,
                "total_events_received": total_events,
                "total_parser_errors": total_errors,
                "total_queue_backlog": total_backlog,
                "total_dead_letter": total_dead,
                "snapshot_utc": datetime.now(timezone.utc).isoformat(),
            }

    def flush_to_audit_log(self, db_session) -> None:
        """Persist current health snapshot to the AuditEvent table."""
        snapshot = self.get_all_health()
        db_session.add(AuditEvent(
            entity_type="sensor_health",
            entity_id="all",
            action="health_flush",
            actor="health_monitor",
            details_json=json.dumps(snapshot, default=str),
        ))
        db_session.commit()


# Singleton
sensor_health = SensorHealthStore()
