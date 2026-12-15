from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
import json
from pathlib import Path
from typing import Iterable


class RuntimeSuspendedError(PermissionError):
    """Raised when a suspended agent or tool is invoked."""


@dataclass
class RuntimeController:
    """Lightweight runtime kill-switch, tool filter, and audit summary helper."""

    suspended_agents: set[str] = field(default_factory=set)
    suspended_tools: set[str] = field(default_factory=set)

    def suspend_agent(self, agent_id: str) -> None:
        if agent_id.strip():
            self.suspended_agents.add(agent_id.strip())

    def resume_agent(self, agent_id: str) -> None:
        self.suspended_agents.discard(agent_id.strip())

    def suspend_tool(self, tool_name: str) -> None:
        if tool_name.strip():
            self.suspended_tools.add(tool_name.strip())

    def resume_tool(self, tool_name: str) -> None:
        self.suspended_tools.discard(tool_name.strip())

    def is_suspended(self, *, agent_id: str | None = None, tool_name: str | None = None) -> str | None:
        if agent_id and agent_id.strip() in self.suspended_agents:
            return f"agent '{agent_id.strip()}' is suspended"
        if tool_name and tool_name.strip() in self.suspended_tools:
            return f"tool '{tool_name.strip()}' is suspended"
        return None

    def check_active(self, *, agent_id: str | None = None, tool_name: str | None = None) -> None:
        reason = self.is_suspended(agent_id=agent_id, tool_name=tool_name)
        if reason:
            raise RuntimeSuspendedError(reason)

    def filter_allowed_tools(
        self,
        tool_names: Iterable[str],
        *,
        allowed_tools: Iterable[str] | None = None,
    ) -> list[str]:
        allow_set = {t.strip() for t in allowed_tools} if allowed_tools is not None else None
        result: list[str] = []
        for name in tool_names:
            clean = name.strip()
            if not clean or clean in self.suspended_tools:
                continue
            if allow_set is not None and clean not in allow_set:
                continue
            result.append(clean)
        return result


def summarize_audit_events(events: Iterable[dict]) -> dict:
    total = 0
    allowed = 0
    blocked = 0
    redactions = 0
    by_tool: Counter[str] = Counter()
    by_reason: Counter[str] = Counter()

    for ev in events:
        if not isinstance(ev, dict):
            continue
        total += 1
        decision = str(ev.get("decision") or ev.get("status") or ev.get("outcome") or "").lower()
        if decision in {"allow", "allowed", "ok", "pass", "passed"}:
            allowed += 1
        elif decision in {"block", "blocked", "deny", "denied", "error", "suspended"}:
            blocked += 1

        if ev.get("redacted") or ev.get("secrets_redacted"):
            redactions += 1

        tool = ev.get("tool") or ev.get("tool_name") or ev.get("action")
        if tool:
            by_tool[str(tool)] += 1

        reason = ev.get("reason") or ev.get("violation") or ev.get("error")
        if reason and decision not in {"allow", "allowed", "ok", "pass", "passed"}:
            by_reason[str(reason)] += 1

    return {
        "total_events": total,
        "allowed": allowed,
        "blocked": blocked,
        "redaction_events": redactions,
        "top_tools": dict(by_tool.most_common(10)),
        "top_reasons": dict(by_reason.most_common(10)),
    }


def summarize_audit_jsonl(log_path: str | Path) -> dict:
    path = Path(log_path)
    if not path.exists():
        return summarize_audit_events([])
    rows: list[dict] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            parsed = json.loads(line)
            if isinstance(parsed, dict):
                rows.append(parsed)
        except json.JSONDecodeError:
            continue
    return summarize_audit_events(rows)
