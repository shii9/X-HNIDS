"""Level 2 — Durable Event Queue.

Provides a replay-safe, file-backed event queue for network telemetry events.

Design:
  - Incoming events are written to an append-only JSONL file before DB insert.
  - If DB insert fails, events remain in the queue for retry.
  - Committed events are marked with a 'committed' flag in a separate index.
  - The queue can be replayed from any uncommitted position after a restart.
  - Dead-letter file captures events that fail after MAX_RETRY_ATTEMPTS.

This prevents silent event loss when:
  - The backend restarts mid-ingest
  - The database is temporarily unavailable
  - A parser error causes an exception during batch processing
"""

import json
import os
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

# Default queue directory relative to the project root
_DEFAULT_QUEUE_DIR = Path(__file__).resolve().parents[3] / "data" / "event_queue"

MAX_RETRY_ATTEMPTS: int = int(os.getenv("XHNIDS_QUEUE_MAX_RETRY", "3"))
QUEUE_FLUSH_INTERVAL_SECONDS: float = float(os.getenv("XHNIDS_QUEUE_FLUSH_S", "5.0"))


class DurableEventQueue:
    """File-backed append-only event queue with replay and dead-letter support.
    
    Thread-safe via a per-queue lock.
    """

    def __init__(self, name: str, queue_dir: str | Path | None = None) -> None:
        self.name = name
        self._dir = Path(queue_dir or _DEFAULT_QUEUE_DIR) / name
        self._dir.mkdir(parents=True, exist_ok=True)

        self._queue_file = self._dir / "queue.jsonl"
        self._committed_file = self._dir / "committed.txt"
        self._dead_letter_file = self._dir / "dead_letter.jsonl"
        self._retry_file = self._dir / "retry_counts.json"
        self._lock = threading.Lock()

        self._retry_counts: dict[int, int] = self._load_retry_counts()
        # Load committed sequence IDs from disk
        self._committed_ids: set[int] = self._load_committed_ids()
        self._dead_letter_ids: set[int] = self._load_dead_letter_ids()

    # ------------------------------------------------------------------
    # Persistence helpers
    # ------------------------------------------------------------------

    def _load_committed_ids(self) -> set[int]:
        """Load the set of sequence IDs that have already been committed to DB."""
        if not self._committed_file.exists():
            return set()
        committed = set()
        with open(self._committed_file, encoding="utf-8") as fh:
            for line in fh:
                try:
                    committed.add(int(line.strip()))
                except ValueError:
                    pass
        return committed

    def _append_committed(self, seq_id: int) -> None:
        """Append a committed sequence ID to the committed index file."""
        with open(self._committed_file, "a", encoding="utf-8") as fh:
            fh.write(f"{seq_id}\n")
            fh.flush()
            os.fsync(fh.fileno())

    def _load_dead_letter_ids(self) -> set[int]:
        if not self._dead_letter_file.exists():
            return set()
        result: set[int] = set()
        with open(self._dead_letter_file, encoding="utf-8") as fh:
            for line in fh:
                try:
                    value = json.loads(line)
                    result.add(int(value["seq_id"]))
                except (json.JSONDecodeError, KeyError, TypeError, ValueError):
                    continue
        return result

    def _load_retry_counts(self) -> dict[int, int]:
        if not self._retry_file.exists():
            return {}
        try:
            raw = json.loads(self._retry_file.read_text(encoding="utf-8"))
            return {int(key): int(value) for key, value in raw.items()}
        except (OSError, json.JSONDecodeError, TypeError, ValueError):
            return {}

    def _persist_retry_counts(self) -> None:
        temporary = self._retry_file.with_suffix(".tmp")
        temporary.write_text(json.dumps(self._retry_counts, sort_keys=True), encoding="utf-8")
        os.replace(temporary, self._retry_file)

    def retry_count(self, seq_id: int) -> int:
        with self._lock:
            return self._retry_counts.get(seq_id, 0)

    def increment_retry(self, seq_id: int) -> int:
        with self._lock:
            value = self._retry_counts.get(seq_id, 0) + 1
            self._retry_counts[seq_id] = value
            self._persist_retry_counts()
            return value

    def _next_sequence_id(self) -> int:
        """Return next sequence ID based on current queue file line count."""
        if not self._queue_file.exists():
            return 0
        with open(self._queue_file, encoding="utf-8") as fh:
            return sum(1 for _ in fh)

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def enqueue(self, events: list[dict[str, Any]], sensor_id: str, origin: str) -> list[int]:
        """Append events to the durable queue. Returns list of sequence IDs.
        
        Guarantees: events are fsynced to disk before returning.
        """
        with self._lock:
            seq_start = self._next_sequence_id()
            seq_ids = []
            with open(self._queue_file, "a", encoding="utf-8") as fh:
                for i, event in enumerate(events):
                    seq_id = seq_start + i
                    envelope = {
                        "seq_id": seq_id,
                        "sensor_id": sensor_id,
                        "origin": origin,
                        "enqueued_utc": datetime.now(timezone.utc).isoformat(),
                        "payload": event,
                    }
                    fh.write(json.dumps(envelope, default=str) + "\n")
                    seq_ids.append(seq_id)
                fh.flush()
                os.fsync(fh.fileno())
            return seq_ids

    def commit(self, seq_id: int) -> None:
        """Mark a sequence ID as successfully committed to the database."""
        with self._lock:
            if seq_id in self._committed_ids:
                return
            self._committed_ids.add(seq_id)
            self._append_committed(seq_id)
            if self._retry_counts.pop(seq_id, None) is not None:
                self._persist_retry_counts()

    def commit_batch(self, seq_ids: list[int]) -> None:
        """Commit multiple sequence IDs at once."""
        with self._lock:
            new_ids = [seq_id for seq_id in seq_ids if seq_id not in self._committed_ids]
            for seq_id in new_ids:
                self._committed_ids.add(seq_id)
                self._retry_counts.pop(seq_id, None)
            with open(self._committed_file, "a", encoding="utf-8") as fh:
                for seq_id in new_ids:
                    fh.write(f"{seq_id}\n")
                fh.flush()
                os.fsync(fh.fileno())
            self._persist_retry_counts()

    def get_pending(self, limit: int = 500) -> list[dict[str, Any]]:
        """Return uncommitted envelopes up to 'limit' items.
        
        Used for replay/retry after a restart or failure.
        """
        if not self._queue_file.exists():
            return []
        pending = []
        with self._lock:
            committed = self._committed_ids.copy()
        with open(self._queue_file, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    envelope = json.loads(line)
                    if envelope.get("seq_id") not in committed:
                        pending.append(envelope)
                        if len(pending) >= limit:
                            break
                except json.JSONDecodeError:
                    pass
        return pending

    def mark_dead_letter(self, envelope: dict[str, Any], reason: str) -> None:
        """Move an event to the dead-letter file after MAX_RETRY_ATTEMPTS."""
        with self._lock:
            entry = {**envelope, "dead_letter_reason": reason, "dead_letter_utc": datetime.now(timezone.utc).isoformat()}
            with open(self._dead_letter_file, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry, default=str) + "\n")
                fh.flush()
                os.fsync(fh.fileno())
            # Mark as committed so it's not retried again
            seq_id = int(envelope.get("seq_id", -1))
            self._dead_letter_ids.add(seq_id)
            if seq_id not in self._committed_ids:
                self._committed_ids.add(seq_id)
                self._append_committed(seq_id)
            self._retry_counts.pop(seq_id, None)
            self._persist_retry_counts()

    def stats(self) -> dict[str, Any]:
        """Return queue statistics."""
        with self._lock:
            total = 0
            if self._queue_file.exists():
                with open(self._queue_file, encoding="utf-8") as fh:
                    total = sum(1 for _ in fh)
            dead_letter = len(self._dead_letter_ids)
            committed = len(self._committed_ids - self._dead_letter_ids)
            pending = total - len(self._committed_ids)
            return {
                "queue_name": self.name,
                "total_enqueued": total,
                "committed": committed,
                "pending": max(0, pending),
                "dead_letter": dead_letter,
            }


# ---------------------------------------------------------------------------
# Replay processor
# ---------------------------------------------------------------------------

def replay_pending(
    queue: DurableEventQueue,
    processor: Callable[[dict[str, Any]], bool],
    *,
    batch_size: int = 50,
) -> dict[str, Any]:
    """Replay pending (uncommitted) events through the given processor function.
    
    processor(envelope) returns True when the event is safely persisted or was
    already present. The full envelope includes sensor_id and origin.
    Events that fail MAX_RETRY_ATTEMPTS are sent to dead-letter.
    """
    pending = queue.get_pending(limit=batch_size)
    if not pending:
        return {"replayed": 0, "committed": 0, "dead_lettered": 0}

    replayed = 0
    committed_count = 0
    dead_lettered = 0

    for envelope in pending:
        seq_id = envelope.get("seq_id", -1)
        attempts = queue.retry_count(seq_id)

        if attempts >= MAX_RETRY_ATTEMPTS:
            queue.mark_dead_letter(envelope, reason=f"Exceeded {MAX_RETRY_ATTEMPTS} retry attempts.")
            dead_lettered += 1
            continue

        try:
            if processor(envelope):
                queue.commit(seq_id)
                committed_count += 1
            else:
                queue.increment_retry(seq_id)
        except Exception as exc:
            attempts = queue.increment_retry(seq_id)
            if attempts >= MAX_RETRY_ATTEMPTS:
                queue.mark_dead_letter(envelope, reason=str(exc))
                dead_lettered += 1

        replayed += 1

    return {"replayed": replayed, "committed": committed_count, "dead_lettered": dead_lettered}


# ---------------------------------------------------------------------------
# Named queue instances
# ---------------------------------------------------------------------------

zeek_flow_queue = DurableEventQueue("zeek_flows")
suricata_alert_queue = DurableEventQueue("suricata_alerts")
suricata_flow_queue = DurableEventQueue("suricata_flows")
