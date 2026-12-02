"""Bounded, restart-safe reader for Suricata EVE JSON lines.

The cursor advances only after the caller confirms downstream acceptance.
Malformed lines are quarantined without being interpreted as alerts.
"""
from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable


@dataclass(frozen=True)
class EveBatch:
    events: list[dict[str, Any]]
    malformed: int
    start_offset: int
    end_offset: int
    rotated: bool


class EveFileTailer:
    def __init__(
        self,
        eve_path: str | Path,
        state_dir: str | Path,
        *,
        max_events: int = 500,
        max_bytes: int = 5 * 1024 * 1024,
        max_line_bytes: int = 1024 * 1024,
    ) -> None:
        if max_events < 1 or max_bytes < 1 or max_line_bytes < 1:
            raise ValueError("Tailer bounds must be positive.")
        self.eve_path = Path(eve_path).resolve()
        self.state_dir = Path(state_dir).resolve()
        self.state_dir.mkdir(parents=True, exist_ok=True)
        state_name = hashlib.sha256(str(self.eve_path).encode()).hexdigest()[:16]
        self.cursor_path = self.state_dir / f"{state_name}.cursor.json"
        self.dead_letter_path = self.state_dir / f"{state_name}.dead-letter.jsonl"
        self.max_events = max_events
        self.max_bytes = max_bytes
        self.max_line_bytes = max_line_bytes

    def _identity(self) -> dict[str, int]:
        stat = self.eve_path.stat()
        return {"device": int(stat.st_dev), "inode": int(stat.st_ino)}

    def _load_cursor(self) -> dict[str, Any]:
        if not self.cursor_path.exists():
            return {"offset": 0, "identity": None}
        try:
            value = json.loads(self.cursor_path.read_text(encoding="utf-8"))
            return {"offset": max(0, int(value.get("offset", 0))), "identity": value.get("identity")}
        except (OSError, json.JSONDecodeError, TypeError, ValueError):
            return {"offset": 0, "identity": None}

    def _write_cursor(self, offset: int, identity: dict[str, int]) -> None:
        temporary = self.cursor_path.with_suffix(".tmp")
        payload = json.dumps({"offset": offset, "identity": identity}, sort_keys=True)
        with temporary.open("w", encoding="utf-8") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, self.cursor_path)

    def _quarantine(self, raw_line: bytes, reason: str, offset: int) -> None:
        entry = {
            "offset": offset,
            "reason": reason,
            "raw_sha256": hashlib.sha256(raw_line).hexdigest(),
            "preview": raw_line[:4096].decode("utf-8", errors="replace"),
        }
        with self.dead_letter_path.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(entry, ensure_ascii=False) + "\n")
            stream.flush()
            os.fsync(stream.fileno())

    def read_batch(self) -> EveBatch:
        if not self.eve_path.is_file():
            raise FileNotFoundError(f"EVE JSON file not found: {self.eve_path}")
        identity = self._identity()
        state = self._load_cursor()
        offset = int(state["offset"])
        size = self.eve_path.stat().st_size
        rotated = state.get("identity") not in (None, identity) or offset > size
        if rotated:
            offset = 0

        events: list[dict[str, Any]] = []
        malformed = 0
        consumed = 0
        end_offset = offset
        with self.eve_path.open("rb") as stream:
            stream.seek(offset)
            while len(events) < self.max_events and consumed < self.max_bytes:
                line_start = stream.tell()
                raw_line = stream.readline(self.max_line_bytes + 1)
                if not raw_line:
                    break
                if len(raw_line) > self.max_line_bytes and not raw_line.endswith(b"\n"):
                    self._quarantine(raw_line, "line exceeds maximum bytes", line_start)
                    malformed += 1
                    while raw_line and not raw_line.endswith(b"\n"):
                        raw_line = stream.readline(self.max_line_bytes + 1)
                    end_offset = stream.tell()
                    consumed = end_offset - offset
                    continue
                if consumed + len(raw_line) > self.max_bytes and (events or malformed):
                    break
                end_offset = stream.tell()
                consumed = end_offset - offset
                try:
                    value = json.loads(raw_line)
                    if not isinstance(value, dict):
                        raise ValueError("EVE record must be an object")
                    events.append(value)
                except (UnicodeError, json.JSONDecodeError, ValueError) as exc:
                    self._quarantine(raw_line, str(exc), line_start)
                    malformed += 1

        return EveBatch(events, malformed, offset, end_offset, rotated)

    def commit(self, batch: EveBatch) -> None:
        if not self.eve_path.is_file():
            raise FileNotFoundError(f"EVE JSON file not found: {self.eve_path}")
        self._write_cursor(batch.end_offset, self._identity())

    def poll(self, processor: Callable[[list[dict[str, Any]]], Any]) -> dict[str, Any]:
        batch = self.read_batch()
        if batch.events:
            processor(batch.events)
        self.commit(batch)
        return {
            "events": len(batch.events),
            "malformed": batch.malformed,
            "start_offset": batch.start_offset,
            "end_offset": batch.end_offset,
            "rotated": batch.rotated,
        }
