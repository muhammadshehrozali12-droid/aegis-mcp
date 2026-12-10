from __future__ import annotations

from aegis_mcp.adapters import ToolSpec, register_callables
from aegis_mcp.core.capability import CapabilityAuthority
from aegis_mcp.core.gateway import SecurityGateway
from aegis_mcp.core.taint_engine import TaintSession
from aegis_mcp.server import AegisMCPServer


def test_callable_adapter_registers_and_enforces_gateway():
    authority = CapabilityAuthority()
    gateway = SecurityGateway(authority=authority)
    server = AegisMCPServer(gateway)

    register_callables(
        server,
        [ToolSpec("greet", "read_only", lambda args: f"hi:{args.get('name', '')}")],
    )

    session = TaintSession(session_id="sess-adp")
    token = authority.issue_token(
        token_id="tok-adp-1",
        session_id="sess-adp",
        tool_name="greet",
        arguments={"name": "ali"},
        ttl_seconds=60,
    )
    res = server.call_tool(
        tool_name="greet",
        arguments={"name": "ali"},
        token=token,
        session=session,
    )
    assert res["ok"] is True
    assert res["result"] == "hi:ali"
