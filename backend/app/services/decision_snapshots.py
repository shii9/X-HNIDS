"""Append-only, content-addressed Level 5 decision snapshots."""
import hashlib
import json
import re
from typing import Any, Callable

from sqlalchemy import event, select
from sqlalchemy.orm import Session

from ..db import DecisionSnapshot
from .decision_fusion import decision_readiness


SNAPSHOT_CONTRACT_VERSION = "decision-snapshot/1.0"
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_DISPLAY_STATES = {"known_attack", "suspicious", "unknown"}
_SEVERITIES = {"low", "medium", "high", "critical"}


class DecisionSnapshotBlocked(RuntimeError):
    """Raised when the approved Level 5 decision path is not active."""


class DecisionSnapshotInvalid(ValueError):
    """Raised when a snapshot violates the immutable contract."""


class DecisionSnapshotImmutable(RuntimeError):
    """Raised when code attempts to mutate a persisted snapshot."""


@event.listens_for(DecisionSnapshot, "before_update")
def _prevent_snapshot_update(*_args: Any) -> None:
    raise DecisionSnapshotImmutable("Decision snapshots are append-only and cannot be updated.")


@event.listens_for(DecisionSnapshot, "before_delete")
def _prevent_snapshot_delete(*_args: Any) -> None:
    raise DecisionSnapshotImmutable("Decision snapshots are append-only and cannot be deleted.")


def _canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _require_hash(name: str, value: Any) -> str:
    if not isinstance(value, str) or not _SHA256.fullmatch(value):
        raise DecisionSnapshotInvalid(f"{name} must be a lowercase SHA-256 value.")
    return value


def validate_snapshot_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """Validate and normalize a future approved decision snapshot."""
    required = {
        "model_bundle_id",
        "model_contract_hash",
        "feature_contract_hash",
        "input_hash",
        "source_refs",
        "branch_evidence",
        "predicted_class",
        "confidence",
        "novelty_evidence",
        "abstained",
        "abstention_reason",
        "display_state",
        "correlated_severity",
        "evidence_refs",
    }
    missing = sorted(required - payload.keys())
    extra = sorted(payload.keys() - required)
    if missing or extra:
        raise DecisionSnapshotInvalid(
            f"Snapshot fields do not match the contract; missing={missing}, extra={extra}."
        )

    normalized = dict(payload)
    if not isinstance(normalized["model_bundle_id"], str) or not normalized["model_bundle_id"].strip():
        raise DecisionSnapshotInvalid("model_bundle_id must be a non-empty string.")
    normalized["model_bundle_id"] = normalized["model_bundle_id"].strip()
    for name in ("model_contract_hash", "feature_contract_hash", "input_hash"):
        normalized[name] = _require_hash(name, normalized[name])
    if not isinstance(normalized["source_refs"], list) or not all(
        isinstance(item, str) and item for item in normalized["source_refs"]
    ):
        raise DecisionSnapshotInvalid("source_refs must be a non-empty-string array.")
    if not isinstance(normalized["branch_evidence"], dict):
        raise DecisionSnapshotInvalid("branch_evidence must be an object.")
    if not isinstance(normalized["evidence_refs"], list) or not all(
        isinstance(item, str) and item for item in normalized["evidence_refs"]
    ):
        raise DecisionSnapshotInvalid("evidence_refs must be a string array.")
    if not isinstance(normalized["abstained"], bool):
        raise DecisionSnapshotInvalid("abstained must be boolean.")
    if normalized["display_state"] not in _DISPLAY_STATES:
        raise DecisionSnapshotInvalid("display_state is not supported.")
    if normalized["correlated_severity"] is not None and normalized["correlated_severity"] not in _SEVERITIES:
        raise DecisionSnapshotInvalid("correlated_severity is not supported.")

    confidence = normalized["confidence"]
    if confidence is not None and (
        isinstance(confidence, bool) or not isinstance(confidence, (int, float)) or not 0 <= confidence <= 1
    ):
        raise DecisionSnapshotInvalid("confidence must be null or a number between 0 and 1.")
    if normalized["abstained"]:
        if normalized["predicted_class"] is not None:
            raise DecisionSnapshotInvalid("An abstained decision cannot publish predicted_class.")
        if not isinstance(normalized["abstention_reason"], str) or not normalized["abstention_reason"]:
            raise DecisionSnapshotInvalid("An abstained decision requires abstention_reason.")
        if normalized["display_state"] == "known_attack":
            raise DecisionSnapshotInvalid("An abstained decision cannot display known_attack.")
    else:
        if not isinstance(normalized["predicted_class"], str) or not normalized["predicted_class"]:
            raise DecisionSnapshotInvalid("A classified decision requires predicted_class.")
        if confidence is None:
            raise DecisionSnapshotInvalid("A classified decision requires confidence.")
        if normalized["abstention_reason"] is not None:
            raise DecisionSnapshotInvalid("A classified decision cannot include abstention_reason.")

    return normalized


def persist_decision_snapshot(
    db: Session,
    payload: dict[str, Any],
    *,
    readiness_provider: Callable[[], dict[str, Any]] = decision_readiness,
) -> DecisionSnapshot:
    """Persist an approved decision idempotently; never exposed as a public write API."""
    readiness = readiness_provider()
    if not readiness.get("decision_enabled"):
        raise DecisionSnapshotBlocked("Level 5 decision serving is not approved.")
    normalized = validate_snapshot_payload(payload)
    envelope = {
        "contract_version": SNAPSHOT_CONTRACT_VERSION,
        "decision": normalized,
    }
    serialized = _canonical_json(envelope)
    content_sha256 = hashlib.sha256(serialized.encode("utf-8")).hexdigest()
    existing = db.scalar(
        select(DecisionSnapshot).where(DecisionSnapshot.content_sha256 == content_sha256)
    )
    if existing is not None:
        return existing

    snapshot = DecisionSnapshot(
        snapshot_id=f"ds_{content_sha256[:32]}",
        content_sha256=content_sha256,
        contract_version=SNAPSHOT_CONTRACT_VERSION,
        model_bundle_id=normalized["model_bundle_id"],
        model_contract_hash=normalized["model_contract_hash"],
        feature_contract_hash=normalized["feature_contract_hash"],
        input_hash=normalized["input_hash"],
        source_refs_json=_canonical_json(normalized["source_refs"]),
        branch_evidence_json=_canonical_json(normalized["branch_evidence"]),
        decision_payload_json=_canonical_json(normalized),
    )
    db.add(snapshot)
    db.flush()
    return snapshot


def serialize_snapshot(snapshot: DecisionSnapshot) -> dict[str, Any]:
    return {
        "snapshot_id": snapshot.snapshot_id,
        "content_sha256": snapshot.content_sha256,
        "contract_version": snapshot.contract_version,
        "model_bundle_id": snapshot.model_bundle_id,
        "model_contract_hash": snapshot.model_contract_hash,
        "feature_contract_hash": snapshot.feature_contract_hash,
        "input_hash": snapshot.input_hash,
        "source_refs": json.loads(snapshot.source_refs_json),
        "branch_evidence": json.loads(snapshot.branch_evidence_json),
        "decision": json.loads(snapshot.decision_payload_json),
        "created_at": snapshot.created_at,
    }
