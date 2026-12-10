from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
import json
import re
from typing import Any

from aegis_mcp.core.capability import CapabilityToken
from aegis_mcp.core.gateway import SecurityGateway
from aegis_mcp.core.taint_engine import TaintLevel, TaintSession


SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("OPENAI_KEY", re.compile(r"\bsk-[A-Za-z0-9_-]{12,}\b")),
    ("GITHUB_PAT", re.compile(r"\bghp_[A-Za-z0-9]{12,}\b")),
    ("AWS_ACCESS_KEY", re.compile(r"\bAKIA[0-9A-Z]{12,}\b")),
    ("BEARER_TOKEN", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._-]{12,}\b")),
    ("PRIVATE_KEY", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("ENV_SECRET", re.compile(r"(?im)^\s*(?:API_KEY|SECRET_KEY|PASSWORD|AUTH_TOKEN|ACCESS_TOKEN)\s*=\s*\S+")),
)


def scan_output_for_secrets(result: Any) -> str | None:
    text = result if isinstance(result, str) else json.dumps(result, ensure_ascii=True, default=str)
    for label, pattern in SECRET_PATTERNS:
        if pattern.search(text):
            return f"SECRET_LEAK_DETECTED:{label}"
    return None


@dataclass(frozen=True)
class ToolSpec:
    name: str
    action: str
    handler: Callable[[dict[str, Any]], Any]
    taints_on_read: bool = False


class AegisMCPServer:
    """Wraps registered MCP-style tools behind SecurityGateway enforcement."""

    def __init__(self, gateway: SecurityGateway) -> None:
        self.gateway = gateway
        self._tools: dict[str, ToolSpec] = {}

    def register_tool(
        self,
        name: str,
        action: str,
        handler: Callable[[dict[str, Any]], Any],
        *,
        taints_on_read: bool = False,
    ) -> None:
        self._tools[name] = ToolSpec(
            name=name,
            action=action,
            handler=handler,
            taints_on_read=taints_on_read,
        )

    def call_tool(
        self,
        *,
        token: CapabilityToken,
        session: TaintSession,
        tool_name: str,
        arguments: dict[str, Any],
    ) -> dict[str, Any]:
        spec = self._tools.get(tool_name)
        if spec is None:
            return {"ok": False, "error": "UNKNOWN_TOOL", "tool": tool_name}

        decision = self.gateway.authorize_call(
            token=token,
            session=session,
            tool_name=spec.name,
            action=spec.action,
            arguments=arguments,
        )
        if not decision.allowed:
            return {
                "ok": False,
                "error": decision.reason,
                "session_id": decision.session_id,
                "tool": spec.name,
            }

        result = spec.handler(arguments)
        leak_reason = scan_output_for_secrets(result)
        if leak_reason is not None:
            audit = getattr(self.gateway, "audit", None)
            if audit is not None and hasattr(audit, "record"):
                audit.record(
                    session_id=session.session_id,
                    tool_name=spec.name,
                    action=spec.action,
                    allowed=False,
                    reason=leak_reason,
                )
            return {
                "ok": False,
                "error": leak_reason,
                "session_id": session.session_id,
                "tool": spec.name,
            }

        if spec.taints_on_read:
            session.ingest(
                source_label=f"tool:{spec.name}",
                level=TaintLevel.UNTRUSTED_EXTERNAL,
            )

        return {"ok": True, "tool": spec.name, "result": result}
