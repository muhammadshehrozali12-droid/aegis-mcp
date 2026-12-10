from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

from aegis_mcp.server import AegisMCPServer


@dataclass(frozen=True)
class ToolSpec:
    name: str
    action: str
    handler: Callable[[dict[str, Any]], Any]


def register_callables(server: AegisMCPServer, specs: list[ToolSpec]) -> None:
    for spec in specs:
        server.register_tool(spec.name, spec.action, spec.handler)
