from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import json
from pathlib import Path
from typing import List


@dataclass(frozen=True)
class AuditEvent:
    timestamp: str
    session_id: str
    tool_name: str
    action: str
    allowed: bool
    reason: str


class AuditLogger:
    """Records structured JSON-line audit events for security decisions."""

    def __init__(self, log_path: str | Path | None = None) -> None:
        self._events: List[AuditEvent] = []
        self._log_path: Path | None = Path(log_path) if log_path is not None else None
        if self._log_path is not None:
            self._log_path.parent.mkdir(parents=True, exist_ok=True)

    @property
    def log_path(self) -> Path | None:
        return self._log_path

    def record(
        self,
        *,
        session_id: str,
        tool_name: str,
        action: str,
        allowed: bool,
        reason: str,
    ) -> AuditEvent:
        event = AuditEvent(
            timestamp=datetime.now(timezone.utc).isoformat(),
            session_id=session_id,
            tool_name=tool_name,
            action=action,
            allowed=allowed,
            reason=reason,
        )
        self._events.append(event)
        if self._log_path is not None:
            with self._log_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(asdict(event), ensure_ascii=True) + "\n")
        return event

    @property
    def events(self) -> List[AuditEvent]:
        return list(self._events)

    def to_jsonl(self) -> str:
        return "\n".join(json.dumps(asdict(e), ensure_ascii=True) for e in self._events)
