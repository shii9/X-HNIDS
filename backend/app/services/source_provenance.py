"""Source provenance service — Level 1 (L1-001 through L1-005).

Validates source manifests, PCAP provenance records, and lab scenario
definitions against their JSON schemas. Enforces allowlists, hash
verification, and path-traversal protection WITHOUT parsing untrusted
PCAP payloads in the API process.
"""

import hashlib
import ipaddress
import json
import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any

# ---------------------------------------------------------------------------
# JSON-Schema loading  (uses jsonschema if available, else basic checks)
# ---------------------------------------------------------------------------

def _find_contracts_dir() -> Path:
    for p in Path(__file__).resolve().parents:
        cand = p / "contracts"
        if cand.is_dir() and (cand / "source_manifest.schema.json").exists():
            return cand
    return Path(__file__).resolve().parents[3] / "contracts"


_CONTRACTS_DIR = _find_contracts_dir()

try:
    import jsonschema  # type: ignore
    _HAS_JSONSCHEMA = True
except ImportError:
    _HAS_JSONSCHEMA = False


def _load_schema(name: str) -> dict:
    path = _CONTRACTS_DIR / name
    if not path.exists():
        raise FileNotFoundError(f"Schema not found: {path}")
    with open(path) as f:
        return json.load(f)


def _validate_against_schema(instance: dict, schema_name: str) -> list[str]:
    """Validate a dict against a JSON schema. Returns list of error messages."""
    schema = _load_schema(schema_name)
    if _HAS_JSONSCHEMA:
        validator = jsonschema.Draft7Validator(schema)
        return [e.message for e in sorted(validator.iter_errors(instance), key=lambda e: list(e.absolute_path))]
    # Fallback: only check required fields when jsonschema not installed
    errors = []
    for req in schema.get("required", []):
        if req not in instance:
            errors.append(f"Missing required field: {req}")
    return errors


# ---------------------------------------------------------------------------
# Source ID format
# ---------------------------------------------------------------------------

_SOURCE_ID_RE = re.compile(r"^SRC-[A-Z0-9]{2,6}-[0-9]{3,6}$")
_PCAP_ID_RE = re.compile(r"^PCAP-[0-9]{4,8}$")
_SCENARIO_ID_RE = re.compile(r"^LAB-[A-Z]+-[0-9]+$")
_SHA256_RE = re.compile(r"^[a-f0-9]{64}$")
_SAFE_FILENAME_RE = re.compile(r"^[a-zA-Z0-9_\-\.]+\.pcap(ng)?$")


# ---------------------------------------------------------------------------
# Path traversal protection
# ---------------------------------------------------------------------------

def _is_path_traversal(filename: str) -> bool:
    """Detect directory traversal attempts in filenames."""
    if not filename:
        return True
    # Reject any path separators
    if "/" in filename or "\\" in filename:
        return True
    # Reject parent directory references
    if ".." in filename:
        return True
    # Check via pure paths
    for cls in (PurePosixPath, PureWindowsPath):
        parts = cls(filename).parts
        if len(parts) != 1:
            return True
        if ".." in parts:
            return True
    return False


# ---------------------------------------------------------------------------
# Allowlist validation
# ---------------------------------------------------------------------------

# Private / lab-only ranges
_ALLOWED_LAB_NETWORKS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
]


def _is_private_ip(ip_str: str) -> bool:
    """Check if an IP address is in a private/lab range."""
    try:
        addr = ipaddress.ip_address(ip_str)
        return any(addr in net for net in _ALLOWED_LAB_NETWORKS)
    except ValueError:
        return False


def validate_lab_targets(targets: list[str]) -> list[str]:
    """Validate that all lab targets are in private/isolated ranges.
    Returns a list of error messages for invalid targets."""
    errors = []
    for t in targets:
        # Allow hostnames that look like lab names (no dots suggesting real domains)
        try:
            ipaddress.ip_address(t)
            if not _is_private_ip(t):
                errors.append(
                    f"Target '{t}' is not in a private/lab IP range. "
                    "Lab scenarios must only target isolated private networks."
                )
        except ValueError:
            # It's a hostname — reject anything that looks like a public domain
            if "." in t and not t.endswith(".local") and not t.endswith(".lab"):
                errors.append(
                    f"Target hostname '{t}' appears to be a public domain. "
                    "Lab targets must use .local or .lab suffixes, or private IPs."
                )
    return errors


# ---------------------------------------------------------------------------
# PCAP file hash verification (file-level, no payload parsing)
# ---------------------------------------------------------------------------

def compute_file_sha256(filepath: str, chunk_size: int = 65536) -> str:
    """Compute SHA-256 of a file without parsing its contents."""
    h = hashlib.sha256()
    with open(filepath, "rb") as f:
        while True:
            chunk = f.read(chunk_size)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def verify_pcap_hash(filepath: str, expected_sha256: str) -> tuple[bool, str]:
    """Verify a PCAP file's SHA-256 hash without parsing packet contents.
    Returns (match: bool, actual_hash: str)."""
    if not os.path.exists(filepath):
        raise FileNotFoundError(f"PCAP file not found: {filepath}")
    actual = compute_file_sha256(filepath)
    return actual == expected_sha256, actual


# ---------------------------------------------------------------------------
# Validation result
# ---------------------------------------------------------------------------

@dataclass
class ValidationResult:
    valid: bool
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    source_id: str | None = None
    source_type: str | None = None

    def to_dict(self) -> dict:
        return {
            "valid": self.valid,
            "errors": self.errors,
            "warnings": self.warnings,
            "source_id": self.source_id,
            "source_type": self.source_type,
        }


# ---------------------------------------------------------------------------
# Source manifest validation (L1-001, L1-002)
# ---------------------------------------------------------------------------

def validate_source_manifest(manifest: dict) -> ValidationResult:
    """Validate a source manifest against the schema and business rules."""
    errors = []
    warnings = []

    # Schema validation
    schema_errors = _validate_against_schema(manifest, "source_manifest.schema.json")
    errors.extend(schema_errors)

    source_id = manifest.get("source_id")
    source_type = manifest.get("source_type")

    # ID format check
    if source_id and not _SOURCE_ID_RE.match(source_id):
        errors.append(f"Invalid source_id format: {source_id}. Expected SRC-XXXX-NNN.")

    # Type-specific validation
    if source_type == "pcap_file":
        pcap = manifest.get("pcap_metadata", {})
        fname = pcap.get("filename", "")
        if fname and _is_path_traversal(fname):
            errors.append(f"Path traversal detected in PCAP filename: {fname}")
        if fname and not _SAFE_FILENAME_RE.match(fname):
            errors.append(f"Unsafe PCAP filename: {fname}. Must match pattern [a-zA-Z0-9_-.]+.pcap(ng)")
        sha = pcap.get("sha256", "")
        if sha and not _SHA256_RE.match(sha):
            errors.append(f"Invalid SHA-256 hash format: {sha}")

    elif source_type == "lab_fixture":
        lab = manifest.get("lab_metadata", {})
        scenario_id = lab.get("scenario_id", "")
        if scenario_id and not _SCENARIO_ID_RE.match(scenario_id):
            errors.append(f"Invalid scenario_id format: {scenario_id}")
        targets = lab.get("allowed_targets", [])
        target_errors = validate_lab_targets(targets)
        errors.extend(target_errors)
        network = lab.get("network_isolation")
        if network and network not in ("isolated_only", "air_gapped"):
            errors.append(f"Lab network must be isolated_only or air_gapped, got: {network}")

    elif source_type == "live_span":
        span = manifest.get("span_metadata", {})
        if not span.get("hardware_verified", False):
            warnings.append(
                "SPAN hardware_verified is false. Live/SPAN source cannot be "
                "operationally verified until hardware evidence is supplied."
            )

    # Clock check
    clock = manifest.get("clock", {})
    if not clock.get("ntp_synced"):
        warnings.append("Clock NTP sync not confirmed. Timestamps may drift.")

    return ValidationResult(
        valid=len(errors) == 0,
        errors=errors,
        warnings=warnings,
        source_id=source_id,
        source_type=source_type,
    )


# ---------------------------------------------------------------------------
# PCAP provenance validation (L1-003)
# ---------------------------------------------------------------------------

def validate_pcap_provenance(record: dict, *, verify_file: bool = False) -> ValidationResult:
    """Validate a PCAP provenance record. Optionally verify the file hash
    WITHOUT parsing untrusted packet payloads."""
    errors = []
    warnings = []

    schema_errors = _validate_against_schema(record, "pcap_provenance.schema.json")
    errors.extend(schema_errors)

    pcap_id = record.get("pcap_id", "")
    if pcap_id and not _PCAP_ID_RE.match(pcap_id):
        errors.append(f"Invalid pcap_id format: {pcap_id}")

    filename = record.get("filename", "")
    if filename and _is_path_traversal(filename):
        errors.append(f"Path traversal detected in filename: {filename}")

    sha = record.get("sha256", "")
    if sha and not _SHA256_RE.match(sha):
        errors.append(f"Invalid SHA-256 format: {sha}")

    source_id = record.get("source_id", "")
    if source_id and not _SOURCE_ID_RE.match(source_id):
        errors.append(f"PCAP references invalid source_id: {source_id}")

    # Optional file-level hash verification (no payload parsing)
    if verify_file and filename and sha:
        pcap_dir = os.getenv("XHNIDS_PCAP_DIR", "")
        if pcap_dir:
            filepath = os.path.join(pcap_dir, filename)
            try:
                match, actual = verify_pcap_hash(filepath, sha)
                if not match:
                    errors.append(
                        f"PCAP hash mismatch: expected {sha}, got {actual}"
                    )
            except FileNotFoundError:
                warnings.append(f"PCAP file not found at {filepath} — hash not verified")
        else:
            warnings.append("XHNIDS_PCAP_DIR not set — file hash verification skipped")

    return ValidationResult(
        valid=len(errors) == 0,
        errors=errors,
        warnings=warnings,
        source_id=source_id,
        source_type="pcap_file",
    )


# ---------------------------------------------------------------------------
# Lab scenario validation (L1-004)
# ---------------------------------------------------------------------------

def validate_lab_scenario(scenario: dict) -> ValidationResult:
    """Validate a lab scenario definition — no commands, no public targets."""
    errors = []
    warnings = []

    schema_errors = _validate_against_schema(scenario, "lab_scenario.schema.json")
    errors.extend(schema_errors)

    scenario_id = scenario.get("scenario_id", "")
    if scenario_id and not _SCENARIO_ID_RE.match(scenario_id):
        errors.append(f"Invalid scenario_id format: {scenario_id}")

    # Reject any fields that could contain executable commands
    for forbidden_key in ("command", "cmd", "shell", "exec", "script", "run"):
        if forbidden_key in scenario:
            errors.append(
                f"Forbidden field '{forbidden_key}' found in scenario. "
                "Lab scenarios must not contain executable commands."
            )

    # Validate targets are private
    targets = scenario.get("allowed_targets", [])
    target_errors = validate_lab_targets(targets)
    errors.extend(target_errors)

    # Network must be isolated
    network = scenario.get("network")
    if network and network not in ("isolated_only", "air_gapped"):
        errors.append(f"Lab network must be isolated, got: {network}")

    # Duration safety
    duration = scenario.get("max_duration_seconds", 0)
    if duration > 3600:
        errors.append(f"Scenario duration {duration}s exceeds maximum of 3600s")

    return ValidationResult(
        valid=len(errors) == 0,
        errors=errors,
        warnings=warnings,
        source_id=None,
        source_type="lab_fixture",
    )


# ---------------------------------------------------------------------------
# Hardware evidence checklist (L1-005)
# ---------------------------------------------------------------------------

@dataclass
class HardwareEvidenceChecklist:
    """Checklist for live/SPAN hardware verification. Must be filled by a
    human operator before live sources are marked operationally verified."""

    span_port_confirmed: bool = False
    span_direction_verified: bool = False  # ingress, egress, or both
    traffic_visible_on_sensor: bool = False
    utc_clock_synced: bool = False
    isolation_verified: bool = False  # sensor cannot inject traffic
    verification_date: str | None = None
    verified_by: str | None = None
    notes: str = ""

    @property
    def complete(self) -> bool:
        return all([
            self.span_port_confirmed,
            self.span_direction_verified,
            self.traffic_visible_on_sensor,
            self.utc_clock_synced,
            self.isolation_verified,
            self.verification_date is not None,
            self.verified_by is not None,
        ])

    @property
    def missing_items(self) -> list[str]:
        items = []
        if not self.span_port_confirmed:
            items.append("SPAN port configuration not confirmed")
        if not self.span_direction_verified:
            items.append("SPAN traffic direction not verified")
        if not self.traffic_visible_on_sensor:
            items.append("Traffic visibility on sensor not confirmed")
        if not self.utc_clock_synced:
            items.append("UTC clock synchronization not verified")
        if not self.isolation_verified:
            items.append("Sensor isolation not verified (must be read-only)")
        if not self.verification_date:
            items.append("Verification date not recorded")
        if not self.verified_by:
            items.append("Verifier identity not recorded")
        return items

    def to_dict(self) -> dict:
        return {
            "complete": self.complete,
            "span_port_confirmed": self.span_port_confirmed,
            "span_direction_verified": self.span_direction_verified,
            "traffic_visible_on_sensor": self.traffic_visible_on_sensor,
            "utc_clock_synced": self.utc_clock_synced,
            "isolation_verified": self.isolation_verified,
            "verification_date": self.verification_date,
            "verified_by": self.verified_by,
            "notes": self.notes,
            "missing_items": self.missing_items,
        }
