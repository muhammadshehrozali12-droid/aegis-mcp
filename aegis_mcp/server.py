from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from aegis_mcp.core.capability import CapabilityToken
from aegis_mcp.core.gateway import SecurityGateway
from aegis_mcp.core.taint_engine import TaintSession


@dataclass(frozen=True)
class ToolSpec:
    name: str
    action: str
    handler: Callable[[dict[str, Any]], Any]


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
    ) -> None:
        self._tools[name] = ToolSpec(name=name, action=action, handler=handler)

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
        return {"ok": True, "tool": spec.name, "result": result}
