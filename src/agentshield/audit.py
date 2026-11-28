from __future__ import annotations

import hashlib
import json
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class HashChainAuditLog:
    """Local JSONL hash chain; tamper-evident, not immutable storage."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def _last_hash(self) -> str:
        if not self.path.exists() or self.path.stat().st_size == 0:
            return "0" * 64
        last_line = self.path.read_text(encoding="utf-8").splitlines()[-1]
        return json.loads(last_line)["event_hash"]

    def append(self, event_type: str, payload: dict[str, Any]) -> str:
        with self._lock:
            previous_hash = self._last_hash()
            event = {
                "event_id": str(uuid.uuid4()),
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "event_type": event_type,
                "payload": payload,
                "previous_hash": previous_hash,
            }
            canonical = json.dumps(event, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
            event["event_hash"] = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
            with self.path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(event, sort_keys=True, ensure_ascii=False) + "\n")
            return event["event_id"]

    def verify(self) -> dict[str, Any]:
        previous_hash = "0" * 64
        count = 0
        if not self.path.exists():
            return {"valid": True, "events": 0, "reason": "empty_log"}
        with self.path.open(encoding="utf-8") as handle:
            for line_number, line in enumerate(handle, start=1):
                try:
                    event = json.loads(line)
                    if not isinstance(event, dict):
                        return {"valid": False, "events": count, "reason": "malformed_event", "line": line_number}
                    supplied_hash = event.pop("event_hash")
                    if not isinstance(supplied_hash, str):
                        return {"valid": False, "events": count, "reason": "malformed_event", "line": line_number}
                    if event.get("previous_hash") != previous_hash:
                        return {"valid": False, "events": count, "reason": "previous_hash_mismatch", "line": line_number}
                    canonical = json.dumps(event, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
                    calculated = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
                    if calculated != supplied_hash:
                        return {"valid": False, "events": count, "reason": "event_hash_mismatch", "line": line_number}
                    previous_hash = supplied_hash
                    count += 1
                except (ValueError, KeyError, TypeError, AttributeError):
                    return {"valid": False, "events": count, "reason": "malformed_event", "line": line_number}
        return {"valid": True, "events": count, "last_hash": previous_hash}
