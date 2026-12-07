from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum


class TaintLevel(IntEnum):
    CLEAN = 0
    INTERNAL_SECRET = 1
    UNTRUSTED_EXTERNAL = 2


@dataclass
class TaintSession:
    session_id: str
    current_level: TaintLevel = TaintLevel.CLEAN
    taint_sources: list[str] = field(default_factory=list)

    def ingest(self, source_label: str, level: TaintLevel) -> TaintLevel:
        if level > self.current_level:
            self.current_level = level
        if level == TaintLevel.UNTRUSTED_EXTERNAL and source_label not in self.taint_sources:
            self.taint_sources.append(source_label)
        return self.current_level

    @property
    def is_tainted(self) -> bool:
        return self.current_level == TaintLevel.UNTRUSTED_EXTERNAL


class TaintPolicyEngine:
    """Blocks risky operations once a session has ingested untrusted external data."""

    HIGH_RISK_ACTIONS = frozenset(
        {"outbound_network", "file_write", "file_delete", "shell_exec"}
    )

    def evaluate_action(self, session: TaintSession, action: str) -> tuple[bool, str]:
        if session.is_tainted and action in self.HIGH_RISK_ACTIONS:
            sources = ", ".join(session.taint_sources) or "unknown_external"
            return False, f"TAINT_FLOW_BLOCKED:{action}:sources=[{sources}]"
        return True, "ALLOWED"
