import io
import json

from aegis_mcp.core.capability import CapabilityAuthority
from aegis_mcp.core.gateway import SecurityGateway
from aegis_mcp.core.taint_engine import TaintSession
from aegis_mcp.server import AegisMCPServer
from aegis_mcp.transport import MCPStdioServer


def _build_transport():
    auth = CapabilityAuthority()
    server = AegisMCPServer(gateway=SecurityGateway(authority=auth))
    server.register_tool(
        name="read_note",
        action="file_read",
        handler=lambda args: f"note:{args.get('name', '')}",
    )
    session = TaintSession(session_id="sess-1")
    args = {"name": "readme"}
    token = auth.issue_token(
        token_id="tok-1",
        session_id="sess-1",
        tool_name="read_note",
        arguments=args,
        ttl_seconds=60,
    )
    transport = MCPStdioServer(server, tokens={"tok-1": token}, sessions={"sess-1": session})
    return transport


def test_stdio_transport_lists_tools_and_executes_allowed_call():
    transport = _build_transport()
    req_list = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}) + "\n"
    req_call = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "read_note",
                "arguments": {"name": "readme", "_token_id": "tok-1", "_session_id": "sess-1"},
            },
        }
    ) + "\n"

    out = io.StringIO()
    transport.serve_stream(io.StringIO(req_list + req_call), out)
    lines = [json.loads(x) for x in out.getvalue().strip().splitlines()]

    assert lines[0]["id"] == 1
    assert any(t["name"] == "read_note" for t in lines[0]["result"]["tools"])
    assert lines[1]["id"] == 2
    assert lines[1]["result"] == {"ok": True, "tool": "read_note", "result": "note:readme"}
