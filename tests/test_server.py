from aegis_mcp.core.capability import CapabilityAuthority
from aegis_mcp.core.gateway import SecurityGateway
from aegis_mcp.core.taint_engine import TaintSession
from aegis_mcp.server import AegisMCPServer


def test_mcp_server_executes_allowed_tool_and_flags_unknown():
    authority = CapabilityAuthority()
    gateway = SecurityGateway(authority=authority)
    server = AegisMCPServer(gateway)
    server.register_tool("echo", "read_only", lambda args: args.get("text", ""))

    session = TaintSession(session_id="sess-srv")
    args = {"text": "hello"}
    token = authority.issue_token(
        token_id="tok-srv-1",
        session_id="sess-srv",
        tool_name="echo",
        arguments=args,
        ttl_seconds=60,
    )

    ok_res = server.call_tool(token=token, session=session, tool_name="echo", arguments=args)
    assert ok_res["ok"] is True
    assert ok_res["result"] == "hello"

    missing_res = server.call_tool(token=token, session=session, tool_name="missing_tool", arguments=args)
    assert missing_res["ok"] is False
    assert missing_res["error"] == "UNKNOWN_TOOL"
