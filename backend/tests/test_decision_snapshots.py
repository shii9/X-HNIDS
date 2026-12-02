import pytest

from app.db import DecisionSnapshot
from app.services.decision_snapshots import (
    DecisionSnapshotBlocked,
    DecisionSnapshotImmutable,
    DecisionSnapshotInvalid,
    persist_decision_snapshot,
    serialize_snapshot,
    validate_snapshot_payload,
)


def _payload(**changes):
    value = {
        "model_bundle_id": "approved-bundle-v1",
        "model_contract_hash": "a" * 64,
        "feature_contract_hash": "b" * 64,
        "input_hash": "c" * 64,
        "source_refs": ["flow:event-1"],
        "branch_evidence": {"classical": {"class": "attack", "probability": 0.94}},
        "predicted_class": "attack",
        "confidence": 0.91,
        "novelty_evidence": {"score": 0.12},
        "abstained": False,
        "abstention_reason": None,
        "display_state": "known_attack",
        "correlated_severity": "high",
        "evidence_refs": ["alert:42"],
    }
    value.update(changes)
    return value


def _ready():
    return {"decision_enabled": True}


def test_snapshot_persistence_is_blocked_when_level5_is_not_approved(db_session):
    with pytest.raises(DecisionSnapshotBlocked):
        persist_decision_snapshot(
            db_session,
            _payload(),
            readiness_provider=lambda: {"decision_enabled": False},
        )
    assert db_session.query(DecisionSnapshot).count() == 0


def test_snapshot_contract_rejects_contradictory_decisions():
    with pytest.raises(DecisionSnapshotInvalid, match="cannot publish predicted_class"):
        validate_snapshot_payload(
            _payload(abstained=True, abstention_reason="low_confidence")
        )
    with pytest.raises(DecisionSnapshotInvalid, match="requires confidence"):
        validate_snapshot_payload(_payload(confidence=None))
    with pytest.raises(DecisionSnapshotInvalid, match="lowercase SHA-256"):
        validate_snapshot_payload(_payload(input_hash="not-a-hash"))


def test_snapshot_is_content_addressed_idempotent_and_serializable(db_session):
    first = persist_decision_snapshot(db_session, _payload(), readiness_provider=_ready)
    db_session.commit()
    second = persist_decision_snapshot(db_session, _payload(), readiness_provider=_ready)

    assert first.snapshot_id == second.snapshot_id
    assert first.snapshot_id.startswith("ds_")
    assert len(first.content_sha256) == 64
    assert db_session.query(DecisionSnapshot).count() == 1
    serialized = serialize_snapshot(first)
    assert serialized["decision"]["predicted_class"] == "attack"
    assert serialized["source_refs"] == ["flow:event-1"]


def test_snapshot_rows_reject_update_and_delete(db_session):
    snapshot = persist_decision_snapshot(db_session, _payload(), readiness_provider=_ready)
    db_session.commit()

    snapshot.model_bundle_id = "changed"
    with pytest.raises(DecisionSnapshotImmutable):
        db_session.commit()
    db_session.rollback()

    persisted = db_session.get(DecisionSnapshot, snapshot.snapshot_id)
    db_session.delete(persisted)
    with pytest.raises(DecisionSnapshotImmutable):
        db_session.commit()
    db_session.rollback()
    assert db_session.get(DecisionSnapshot, snapshot.snapshot_id) is not None


def test_snapshot_read_apis_are_empty_and_public_writes_are_disabled(client):
    status = client.get("/api/v1/decisions/snapshots/status")
    listing = client.get("/api/v1/decisions/snapshots")
    missing = client.get("/api/v1/decisions/snapshots/ds_missing")
    write = client.post("/api/v1/decisions/snapshots", json=_payload())

    assert status.status_code == 200
    assert status.json() == {
        "contract_version": "decision-snapshot/1.0",
        "storage_ready": True,
        "append_only": True,
        "content_addressed": True,
        "public_write_enabled": False,
        "snapshot_count": 0,
    }
    assert listing.status_code == 200
    assert listing.json() == []
    assert missing.status_code == 404
    assert write.status_code == 405
