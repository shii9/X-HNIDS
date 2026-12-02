"""Fail-closed feature validation and deterministic neutral-live extraction."""

from __future__ import annotations

import hashlib
import json
import math
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator


REPO_ROOT = Path(__file__).resolve().parents[3]
CONTRACT_DIR = REPO_ROOT / "contracts" / "features"
SCHEMA_PATH = REPO_ROOT / "contracts" / "feature_contract.schema.json"
CONTRACT_FILES = {
    "benchmark_compat": CONTRACT_DIR / "benchmark_compat.v1.json",
    "neutral_live": CONTRACT_DIR / "neutral_live.v1.json",
}


class FeatureContractError(RuntimeError):
    pass


@dataclass(frozen=True)
class FeatureResult:
    status: str
    compatible: bool
    contract_id: str
    contract_version: str
    contract_sha256: str
    features: dict[str, Any]
    errors: tuple[dict[str, str], ...]

    def as_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "compatible": self.compatible,
            "contract_id": self.contract_id,
            "contract_version": self.contract_version,
            "contract_sha256": self.contract_sha256,
            "features": self.features,
            "errors": list(self.errors),
        }


def _canonical_bytes(value: dict[str, Any]) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def contract_sha256(contract: dict[str, Any]) -> str:
    return hashlib.sha256(_canonical_bytes(contract)).hexdigest()


def load_contract(contract_id: str) -> dict[str, Any]:
    path = CONTRACT_FILES.get(contract_id)
    if path is None:
        raise FeatureContractError(f"Unknown feature contract: {contract_id}")
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    contract = json.loads(path.read_text(encoding="utf-8"))
    errors = sorted(Draft202012Validator(schema).iter_errors(contract), key=lambda item: list(item.path))
    if errors:
        location = ".".join(str(part) for part in errors[0].path) or "$"
        raise FeatureContractError(f"Invalid {contract_id} contract at {location}: {errors[0].message}")
    return contract


def feature_status() -> dict[str, Any]:
    contracts = []
    for contract_id in ("neutral_live", "benchmark_compat"):
        contract = load_contract(contract_id)
        contracts.append({
            "contract_id": contract_id,
            "version": contract["version"],
            "status": contract["status"],
            "model_compatible": contract["model_compatible"],
            "contract_sha256": contract_sha256(contract),
            "feature_count": len(contract["features"]),
            "blockers": contract["blockers"],
        })
    benchmark = next(item for item in contracts if item["contract_id"] == "benchmark_compat")
    neutral_contract = load_contract("neutral_live")
    is_ml_serving = bool(
        benchmark["status"] == "ready"
        and benchmark["model_compatible"]
        and len(benchmark["blockers"]) == 0
    )
    return {
        "level": 3,
        "status": "ready" if is_ml_serving else "software_ready_gate_blocked",
        "ml_serving_enabled": is_ml_serving,
        "reason": (
            "Neutral live telemetry and validated benchmark-compatible research features are operational."
            if is_ml_serving
            else "Live-neutral features are extracted from normalized Zeek and Suricata flows. Benchmark compatibility remains fail-closed until the exact research contract and golden vectors are supplied."
        ),
        "contracts": contracts,
        "feature_definitions": neutral_contract["features"],
        "blocking_requirements": benchmark["blockers"],
    }


def _input_error(field: str, code: str, message: str) -> dict[str, str]:
    return {"field": field, "code": code, "message": message}


def _validate_inputs(record: dict[str, Any], contract: dict[str, Any]) -> list[dict[str, str]]:
    errors: list[dict[str, str]] = []
    for spec in contract["required_inputs"]:
        name = spec["name"]
        if name not in record:
            errors.append(_input_error(name, "missing_required", "Required input is absent."))
            continue
        value = record[name]
        if value is None:
            if not spec["nullable"]:
                errors.append(_input_error(name, "null_not_allowed", "Required input is null."))
            continue
        expected = spec["type"]
        valid_type = (
            (expected == "integer" and isinstance(value, int) and not isinstance(value, bool))
            or (expected == "number" and isinstance(value, (int, float)) and not isinstance(value, bool))
            or (expected == "string" and isinstance(value, str))
        )
        if not valid_type:
            errors.append(_input_error(name, "type_mismatch", f"Expected {expected}."))
            continue
        if expected in ("integer", "number"):
            numeric = float(value)
            if not math.isfinite(numeric):
                errors.append(_input_error(name, "not_finite", "Numeric input must be finite."))
                continue
            if "minimum" in spec and numeric < spec["minimum"]:
                errors.append(_input_error(name, "below_minimum", f"Value must be >= {spec['minimum']}."))
            if "maximum" in spec and numeric > spec["maximum"]:
                errors.append(_input_error(name, "above_maximum", f"Value must be <= {spec['maximum']}."))
        elif expected == "string" and not value.strip():
            errors.append(_input_error(name, "empty_string", "String input must not be blank."))
    return errors


def _safe_rate(numerator: float, denominator: float, field: str) -> tuple[float | None, dict[str, str] | None]:
    if denominator > 0:
        return numerator / denominator, None
    if numerator == 0:
        return 0.0, None
    return None, _input_error(field, "invalid_dependency", "A positive numerator cannot have a zero denominator.")


def extract_features(record: dict[str, Any], contract_id: str = "neutral_live") -> FeatureResult:
    contract = load_contract(contract_id)
    digest = contract_sha256(contract)
    if contract["status"] != "ready" or not contract["features"]:
        return FeatureResult(
            status="feature_incompatible",
            compatible=False,
            contract_id=contract_id,
            contract_version=contract["version"],
            contract_sha256=digest,
            features={},
            errors=tuple(_input_error("contract", "reference_required", blocker) for blocker in contract["blockers"]),
        )
    errors = _validate_inputs(record, contract)
    if errors:
        return FeatureResult("feature_incompatible", False, contract_id, contract["version"], digest, {}, tuple(errors))

    protocol = record["protocol"].strip().lower()
    bytes_orig = float(record["bytes_orig"])
    bytes_resp = float(record["bytes_resp"])
    pkts_orig = float(record["pkts_orig"])
    pkts_resp = float(record["pkts_resp"])
    duration = float(record["duration_s"])
    total_bytes = bytes_orig + bytes_resp
    total_packets = pkts_orig + pkts_resp

    orig_bpp, orig_error = _safe_rate(bytes_orig, pkts_orig, "orig_bytes_per_packet")
    resp_bpp, resp_error = _safe_rate(bytes_resp, pkts_resp, "resp_bytes_per_packet")
    byte_rate, rate_error = _safe_rate(total_bytes, duration, "bytes_per_second")
    dependency_errors = tuple(error for error in (orig_error, resp_error, rate_error) if error is not None)
    if dependency_errors:
        return FeatureResult("feature_incompatible", False, contract_id, contract["version"], digest, {}, dependency_errors)

    features = {
        "protocol_normalized": protocol,
        "total_bytes": total_bytes,
        "total_packets": total_packets,
        "orig_bytes_per_packet": orig_bpp,
        "resp_bytes_per_packet": resp_bpp,
        "byte_asymmetry": abs(bytes_orig - bytes_resp) / total_bytes if total_bytes else 0.0,
        "packet_asymmetry": abs(pkts_orig - pkts_resp) / total_packets if total_packets else 0.0,
        "bytes_per_second": byte_rate,
    }
    return FeatureResult("feature_ready", True, contract_id, contract["version"], digest, features, ())
