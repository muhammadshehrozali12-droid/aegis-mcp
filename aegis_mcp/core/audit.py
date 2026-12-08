from __future__ import annotations

from dataclasses import dataclass, asdict
from datetime import datetime, timezone
import json
from typing import Any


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

    def __init__(self) -> None:
        self._events: list[AuditEvent] = []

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
        return event

    @property
    def events(self) -> list[AuditEvent]:
        return list(self._events)

    def to_jsonl(self) -> str:
        return "\n".join(json.dumps(asdict(e), ensure_ascii=True) for e in self._events)
