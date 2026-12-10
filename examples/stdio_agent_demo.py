from __future__ import annotations

import io
import json
from pathlib import Path
import tempfile

from aegis_mcp.core.audit import AuditLogger
from aegis_mcp.core.capability import CapabilityAuthority
from aegis_mcp.core.gateway import SecurityGateway
from aegis_mcp.core.taint_engine import TaintSession
from aegis_mcp.server import AegisMCPServer
from aegis_mcp.transport import MCPStdioServer


def main() -> None:
    authority = CapabilityAuthority()
    with tempfile.NamedTemporaryFile(suffix=".jsonl", delete=False) as tmp:
        log_path = tmp.name

    audit = AuditLogger(log_path=log_path)
    gateway = SecurityGateway(authority=authority, audit_logger=audit)
    server = AegisMCPServer(gateway)

    server.register_tool(
        "read_note",
        "read_only",
        lambda args: f"note:{args.get('name', '')}",
    )
    server.register_tool(
        "run_cmd",
        "shell_exec",
        lambda args: args.get("cmd", ""),
    )

    session = TaintSession(session_id="sess-stdio-demo")
    safe_args = {"name": "architecture"}
    blocked_args = {"cmd": "rm -rf /tmp/demo"}

    safe_token = authority.issue_token(
        token_id="tok-stdio-safe",
        session_id="sess-stdio-demo",
        tool_name="read_note",
        arguments=safe_args,
        ttl_seconds=120,
    )
    blocked_token = authority.issue_token(
        token_id="tok-stdio-blocked",
        session_id="sess-stdio-demo",
        tool_name="run_cmd",
        arguments=blocked_args,
        ttl_seconds=120,
    )

    transport = MCPStdioServer(
        server,
        tokens={"tok-stdio-safe": safe_token, "tok-stdio-blocked": blocked_token},
        sessions={"sess-stdio-demo": session},
    )

    requests = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "read_note",
                "arguments": {**safe_args, "_token_id": "tok-stdio-safe", "_session_id": "sess-stdio-demo"},
            },
        },
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "run_cmd",
                "arguments": {**blocked_args, "_token_id": "tok-stdio-blocked", "_session_id": "sess-stdio-demo"},
            },
        },
    ]

    incoming = io.StringIO("".join(json.dumps(r) + "\n" for r in requests))
    outgoing = io.StringIO()
    transport.serve_stream(incoming, outgoing)

    for line in outgoing.getvalue().strip().splitlines():
        print("RPC_RESPONSE:", line)

    audit_lines = Path(log_path).read_text(encoding="utf-8").strip().splitlines()
    print("AUDIT_EVENTS:", len(audit_lines))
    for entry in audit_lines:
        print("AUDIT_JSONL:", entry)


if __name__ == "__main__":
    main()
