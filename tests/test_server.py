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


def test_mcp_server_blocks_dangerous_shell_call():
    authority = CapabilityAuthority()
    gateway = SecurityGateway(authority=authority)
    server = AegisMCPServer(gateway)
    server.register_tool("run_cmd", "shell_exec", lambda args: args.get("cmd", ""))

    session = TaintSession(session_id="sess-srv-block")
    bad_args = {"cmd": "rm -rf /tmp/test"}
    token = authority.issue_token(
        token_id="tok-srv-2",
        session_id="sess-srv-block",
        tool_name="run_cmd",
        arguments=bad_args,
        ttl_seconds=60,
    )

    res = server.call_tool(token=token, session=session, tool_name="run_cmd", arguments=bad_args)
    assert res["ok"] is False
    assert str(res["error"]).startswith("DANGEROUS_SHELL_PATTERN")
