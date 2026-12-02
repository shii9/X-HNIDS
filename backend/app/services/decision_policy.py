"""Fail-closed validation for the offline-produced Level 5 decision policy.

Only JSON metadata is parsed here. No estimator is deserialized, no threshold is
selected, and no calibration is fitted in the request path.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from functools import lru_cache
import hashlib
import json
from pathlib import Path
import re
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker


MAX_JSON_BYTES = 1_000_000
APPROVED_STATES = {"approved", "active"}
ARTIFACT_NAMES = (
    "calibration",
    "abstention_policy",
    "correlation_policy",
    "golden_decisions",
)
CORRELATION_SOURCES = {"model", "anomaly", "suricata", "context"}


class DecisionPolicyValidationError(ValueError):
    """Raised when a decision policy cannot cross the validation boundary."""


@dataclass(frozen=True)
class ValidatedDecisionPolicy:
    manifest_path: Path
    bundle_root: Path
    manifest: dict[str, Any]
    artifacts: dict[str, Path]

    @property
    def lifecycle_status(self) -> str:
        return str(self.manifest["approval"]["status"])


def _schema_path() -> Path:
    return Path(__file__).resolve().parents[3] / "contracts" / "decision_policy.schema.json"


def _load_json(path: Path) -> Any:
    try:
        if not path.is_file():
            raise DecisionPolicyValidationError(f"JSON file does not exist: {path}")
        if path.stat().st_size > MAX_JSON_BYTES:
            raise DecisionPolicyValidationError(f"JSON file exceeds {MAX_JSON_BYTES} bytes: {path}")
        return json.loads(path.read_text(encoding="utf-8"))
    except DecisionPolicyValidationError:
        raise
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise DecisionPolicyValidationError(f"Invalid UTF-8 JSON in {path.name}: {exc}") from exc


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _resolve_artifact(root: Path, relative_path: str) -> Path:
    supplied = Path(relative_path)
    if supplied.is_absolute() or ".." in supplied.parts:
        raise DecisionPolicyValidationError(
            f"Artifact path must stay inside the policy bundle: {relative_path}"
        )
    resolved = (root / supplied).resolve(strict=False)
    try:
        resolved.relative_to(root)
    except ValueError as exc:
        raise DecisionPolicyValidationError(
            f"Artifact path escapes the policy bundle: {relative_path}"
        ) from exc
    if resolved.suffix.lower() != ".json":
        raise DecisionPolicyValidationError(f"Decision policy artifacts must be JSON: {relative_path}")
    if not resolved.is_file():
        raise DecisionPolicyValidationError(f"Artifact does not exist: {relative_path}")
    return resolved


def _require_object(value: Any, artifact: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise DecisionPolicyValidationError(f"{artifact} must contain a JSON object")
    return value


def _validate_semantics(name: str, value: Any) -> None:
    if name == "calibration":
        item = _require_object(value, name)
        if item.get("validated_offline") is not True or not isinstance(item.get("method"), str):
            raise DecisionPolicyValidationError(
                "calibration must declare a method and validated_offline=true"
            )
        if not isinstance(item.get("class_order"), list) or not item["class_order"]:
            raise DecisionPolicyValidationError("calibration.class_order must be a non-empty array")
    elif name == "abstention_policy":
        item = _require_object(value, name)
        if item.get("validated_offline") is not True or not isinstance(item.get("rules"), list) or not item["rules"]:
            raise DecisionPolicyValidationError(
                "abstention_policy must contain offline-validated rules"
            )
    elif name == "correlation_policy":
        item = _require_object(value, name)
        sources = item.get("sources")
        if item.get("preserve_source_meaning") is not True or set(sources or []) != CORRELATION_SOURCES:
            raise DecisionPolicyValidationError(
                "correlation_policy must preserve all independent evidence sources"
            )
        if not isinstance(item.get("rules"), list) or not item["rules"]:
            raise DecisionPolicyValidationError("correlation_policy.rules must be non-empty")
    elif name == "golden_decisions":
        if not isinstance(value, list) or len(value) < 10:
            raise DecisionPolicyValidationError("At least 10 golden decisions are required")
        for index, decision in enumerate(value):
            if not isinstance(decision, dict) or not all(
                isinstance(decision.get(field), str) and decision[field]
                for field in ("input_ref", "expected_output_sha256")
            ):
                raise DecisionPolicyValidationError(
                    f"golden_decisions[{index}] requires input_ref and expected_output_sha256"
                )
            if not re.fullmatch(r"[a-f0-9]{64}", decision["expected_output_sha256"]):
                raise DecisionPolicyValidationError(
                    f"golden_decisions[{index}].expected_output_sha256 must be SHA-256"
                )


@lru_cache(maxsize=16)
def _cached_validate_decision_policy(manifest_str: str, manifest_mtime: float) -> ValidatedDecisionPolicy:
    manifest_file = Path(manifest_str)
    manifest = _load_json(manifest_file)
    if not isinstance(manifest, dict):
        raise DecisionPolicyValidationError("Decision policy manifest must contain a JSON object")
    schema = _load_json(_schema_path())
    errors = sorted(
        Draft202012Validator(schema, format_checker=FormatChecker()).iter_errors(manifest),
        key=lambda error: list(error.path),
    )
    if errors:
        first = errors[0]
        location = ".".join(str(part) for part in first.absolute_path) or "<root>"
        raise DecisionPolicyValidationError(
            f"Manifest schema error at {location}: {first.message}"
        )

    approval = manifest["approval"]
    if approval["status"] in APPROVED_STATES:
        if not all(approval.get(field) for field in ("approved_by", "approved_at", "evidence_ref")):
            raise DecisionPolicyValidationError(
                "Approved policies require approved_by, approved_at, and evidence_ref"
            )
        try:
            datetime.fromisoformat(approval["approved_at"].replace("Z", "+00:00"))
        except (TypeError, ValueError) as exc:
            raise DecisionPolicyValidationError("approval.approved_at must be ISO-8601") from exc

    root = manifest_file.parent.resolve()
    artifacts: dict[str, Path] = {}
    seen: set[Path] = set()
    for name in ARTIFACT_NAMES:
        declaration = manifest["artifacts"][name]
        path = _resolve_artifact(root, declaration["path"])
        if path in seen:
            raise DecisionPolicyValidationError(f"Artifact path is reused: {declaration['path']}")
        seen.add(path)
        actual = _sha256(path)
        if actual != declaration["sha256"]:
            raise DecisionPolicyValidationError(
                f"Checksum mismatch for {name}: expected {declaration['sha256']}, got {actual}"
            )
        _validate_semantics(name, _load_json(path))
        artifacts[name] = path

    return ValidatedDecisionPolicy(manifest_file, root, manifest, artifacts)


def validate_decision_policy(manifest_path: str | Path) -> ValidatedDecisionPolicy:
    """Validate schema, approval evidence, path confinement, hashes, and policy semantics."""
    manifest_file = Path(manifest_path).resolve(strict=False)
    mtime = manifest_file.stat().st_mtime if manifest_file.is_file() else 0.0
    return _cached_validate_decision_policy(str(manifest_file), mtime)

