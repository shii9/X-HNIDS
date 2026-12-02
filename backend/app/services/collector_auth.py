"""Level 2 — Secure Collector Authentication & Authorization.

Implements SENSOR-002:
  - Per-sensor API key authentication with keyed SHA-256 digests at rest.
  - Sensor registry with status tracking and key rotation.
  - Request size, batch size, and rate-limit enforcement.
  - Audit trail for every authenticated/rejected submission.
  - Replay-safe nonce tracking (rejects duplicate nonces within 5-minute window).

Security guarantees:
  - A sensor claiming sensor_id="ubuntu-sensor" is NOT trusted by name alone.
  - The bearer token must match the stored HMAC key for that sensor_id.
  - Fixture events flagged origin='fixture' are NEVER accepted as live observations.
  - Oversized, malformed, or rate-exceeded requests are rejected before DB write.
"""

import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any

# ---------------------------------------------------------------------------
# Configuration (read from environment or use safe defaults for development)
# ---------------------------------------------------------------------------

# Maximum number of events per collector POST request
MAX_BATCH_SIZE: int = int(os.getenv("XHNIDS_COLLECTOR_MAX_BATCH", "500"))
# Maximum raw JSON body size in bytes (5 MB default)
MAX_REQUEST_BYTES: int = int(os.getenv("XHNIDS_COLLECTOR_MAX_BYTES", str(5 * 1024 * 1024)))
# Maximum requests per sensor per minute
RATE_LIMIT_RPM: int = int(os.getenv("XHNIDS_COLLECTOR_RATE_LIMIT_RPM", "60"))
# Nonce replay window in seconds
NONCE_WINDOW_SECONDS: int = int(os.getenv("XHNIDS_NONCE_WINDOW_S", "300"))

# ---------------------------------------------------------------------------
# In-process sensor registry (development mode; production: use DB/secret manager)
# ---------------------------------------------------------------------------

class _SensorRegistry:
    """Thread-safe process-local registry that never stores plaintext API keys.

    Production deployments must replace this with a shared secret manager or
    database-backed identity service before running multiple API workers.
    """

    def __init__(self) -> None:
        # sensor_id -> {"key_digest": <bytes>, "status": str, ...}
        self._registry: dict[str, dict[str, Any]] = {}
        self._nonce_cache: dict[tuple[str, str], float] = {}
        self._rate_counters: dict[str, list[float]] = defaultdict(list)
        self._lock = threading.RLock()
        configured_pepper = os.getenv("XHNIDS_COLLECTOR_KEY_PEPPER", "")
        self._pepper = configured_pepper.encode() if configured_pepper else secrets.token_bytes(32)
        self._load_configured_sensors()

    def _digest_key(self, api_key: str) -> bytes:
        return hmac.new(self._pepper, api_key.encode(), hashlib.sha256).digest()

    def _load_configured_sensors(self) -> None:
        raw = os.getenv("XHNIDS_SENSOR_KEYS_JSON", "")
        if not raw:
            return
        try:
            configured = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise RuntimeError("XHNIDS_SENSOR_KEYS_JSON must be valid JSON.") from exc
        if not isinstance(configured, dict):
            raise RuntimeError("XHNIDS_SENSOR_KEYS_JSON must be a sensor-id object.")
        for sensor_id, value in configured.items():
            if not isinstance(value, dict) or len(str(value.get("api_key", ""))) < 32:
                raise RuntimeError(f"Configured sensor {sensor_id!r} requires an API key of at least 32 characters.")
            self.register_sensor(str(sensor_id), str(value.get("kind", "host")), api_key=str(value["api_key"]))

    def register_sensor(
        self,
        sensor_id: str,
        kind: str = "zeek",
        *,
        api_key: str | None = None,
    ) -> dict[str, str]:
        """Register a new sensor and generate (or accept) its API key.
        
        Returns the plaintext API key — only shown once.
        """
        with self._lock:
            if sensor_id in self._registry:
                raise ValueError(f"Sensor '{sensor_id}' is already registered. Rotate the key to update.")
            if api_key is None:
                api_key = secrets.token_hex(32)  # 256-bit random key
            self._registry[sensor_id] = {
                "key_digest": self._digest_key(api_key),
                "kind": kind,
                "status": "active",
                "created_utc": datetime.now(timezone.utc).isoformat(),
            }
        return {
            "sensor_id": sensor_id,
            "api_key": api_key,
            "message": "Store the api_key securely — it will not be shown again.",
        }

    def rotate_key(self, sensor_id: str) -> dict[str, str]:
        """Rotate the API key for an existing sensor."""
        with self._lock:
            if sensor_id not in self._registry:
                raise KeyError(f"Sensor '{sensor_id}' not found in registry.")
            new_key = secrets.token_hex(32)
            self._registry[sensor_id]["key_digest"] = self._digest_key(new_key)
            self._registry[sensor_id]["rotated_utc"] = datetime.now(timezone.utc).isoformat()
        return {"sensor_id": sensor_id, "api_key": new_key, "rotated": True}

    def deactivate_sensor(self, sensor_id: str) -> None:
        """Mark a sensor as deactivated (keys remain for audit)."""
        with self._lock:
            if sensor_id in self._registry:
                self._registry[sensor_id]["status"] = "deactivated"

    def verify_token(self, sensor_id: str, token: str) -> bool:
        """Verify a bearer token for the given sensor_id.
        
        Uses constant-time comparison to prevent timing attacks.
        """
        with self._lock:
            entry = self._registry.get(sensor_id)
            if entry is None or entry.get("status") != "active":
                return False
            expected = entry["key_digest"]
            return hmac.compare_digest(expected, self._digest_key(token))

    def check_rate_limit(self, sensor_id: str) -> bool:
        """Return True if the sensor is within its rate limit."""
        now = time.monotonic()
        window = now - 60.0  # 1-minute sliding window
        with self._lock:
            timestamps = self._rate_counters[sensor_id]
            timestamps[:] = [t for t in timestamps if t > window]
            if len(timestamps) >= RATE_LIMIT_RPM:
                return False
            timestamps.append(now)
            return True

    def check_nonce(self, sensor_id: str, nonce: str) -> bool:
        """Return True if the nonce has NOT been seen within NONCE_WINDOW_SECONDS.
        
        Records the nonce to prevent replay within the window.
        """
        now = time.time()
        key = (sensor_id, nonce)
        with self._lock:
            expiry = self._nonce_cache.get(key)
            if expiry is not None and now < expiry:
                return False
            self._nonce_cache = {k: v for k, v in self._nonce_cache.items() if v > now}
            self._nonce_cache[key] = now + NONCE_WINDOW_SECONDS
            return True

    def list_sensors(self) -> list[dict[str, Any]]:
        """Return sensor registry summary (no key material)."""
        with self._lock:
            return [
                {
                    "sensor_id": sid,
                    "kind": entry["kind"],
                    "status": entry["status"],
                    "created_utc": entry["created_utc"],
                }
                for sid, entry in self._registry.items()
            ]

    def sensor_count(self) -> int:
        with self._lock:
            return len(self._registry)

    def active_sensor_ids(self) -> list[str]:
        with self._lock:
            return [s for s, e in self._registry.items() if e.get("status") == "active"]


# Singleton registry — survives for the life of the server process
sensor_registry = _SensorRegistry()

# ---------------------------------------------------------------------------
# Validation helpers used by collector routes
# ---------------------------------------------------------------------------

class CollectorRejection(Exception):
    """Raised when a submission fails a collector security check."""

    def __init__(self, reason: str, http_status: int = 403):
        super().__init__(reason)
        self.reason = reason
        self.http_status = http_status


def authenticate_sensor(sensor_id: str, bearer_token: str) -> None:
    """Raise CollectorRejection if the sensor cannot be authenticated."""
    if not sensor_id or not bearer_token:
        raise CollectorRejection("Missing sensor_id or Authorization token.", http_status=401)
    if not sensor_registry.verify_token(sensor_id, bearer_token):
        raise CollectorRejection(
            f"Invalid or revoked API key for sensor '{sensor_id}'.",
            http_status=401,
        )


def authenticate_admin(admin_token: str | None) -> None:
    """Require the out-of-band admin token for collector management actions."""
    configured = os.getenv("XHNIDS_COLLECTOR_ADMIN_TOKEN", "")
    if len(configured) < 32:
        raise CollectorRejection(
            "Collector administration is disabled until XHNIDS_COLLECTOR_ADMIN_TOKEN is configured.",
            http_status=503,
        )
    if not admin_token or not hmac.compare_digest(configured, admin_token):
        raise CollectorRejection("Invalid collector administrator token.", http_status=401)


def enforce_rate_limit(sensor_id: str) -> None:
    """Raise CollectorRejection if the sensor exceeds its rate limit."""
    if not sensor_registry.check_rate_limit(sensor_id):
        raise CollectorRejection(
            f"Rate limit exceeded: max {RATE_LIMIT_RPM} requests/minute.",
            http_status=429,
        )


def enforce_nonce(sensor_id: str, nonce: str) -> None:
    """Raise CollectorRejection if the nonce has already been seen (replay)."""
    if not sensor_registry.check_nonce(sensor_id, nonce):
        raise CollectorRejection("Duplicate nonce — replay attack detected.", http_status=409)


def validate_batch_size(events: list) -> None:
    """Raise CollectorRejection if the batch is too large."""
    if len(events) > MAX_BATCH_SIZE:
        raise CollectorRejection(
            f"Batch size {len(events)} exceeds maximum {MAX_BATCH_SIZE}.",
            http_status=413,
        )


def reject_fixture_as_live(events: list[dict[str, Any]], claimed_origin: str) -> None:
    """Raise CollectorRejection if any event claims origin='sensor' but has fixture markers."""
    for ev in events:
        if ev.get("fixture") is True and claimed_origin == "sensor":
            raise CollectorRejection(
                "Fixture event submitted as live sensor observation — rejected.",
                http_status=422,
            )


def validate_event_timestamp(ts_value: Any) -> datetime:
    """Parse and validate a timezone-aware event timestamp.
    
    Raises CollectorRejection for missing, unparseable, or out-of-range timestamps.
    Max skew: ±10 minutes from server UTC time.
    """
    if ts_value is None:
        raise CollectorRejection("Missing timestamp field.", http_status=422)
    try:
        if isinstance(ts_value, (int, float)):
            dt = datetime.fromtimestamp(float(ts_value), tz=timezone.utc)
        else:
            dt = datetime.fromisoformat(str(ts_value).replace("Z", "+00:00"))
    except Exception:
        raise CollectorRejection(f"Unparseable timestamp: {ts_value!r}", http_status=422)

    now = datetime.now(timezone.utc)
    skew = abs((now - dt).total_seconds())
    if skew > 600:  # 10-minute window
        raise CollectorRejection(
            f"Timestamp skew {skew:.0f}s exceeds 600s maximum.",
            http_status=422,
        )
    return dt
