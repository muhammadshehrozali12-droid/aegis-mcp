from __future__ import annotations

from aegis_mcp.core.audit import AuditLogger
from aegis_mcp.core.capability import CapabilityAuthority
from aegis_mcp.core.gateway import SecurityGateway
from aegis_mcp.core.taint_engine import TaintSession
from aegis_mcp.server import AegisMCPServer


def main() -> None:
    audit = AuditLogger()
    authority = CapabilityAuthority()
    gateway = SecurityGateway(authority=authority, audit_logger=audit)
    server = AegisMCPServer(gateway)
    server.register_tool("read_note", "read_only", lambda args: f"note:{args.get('name', '')}")
    server.register_tool("run_cmd", "shell_exec", lambda args: f"cmd:{args.get('cmd', '')}")

    session = TaintSession(session_id="sess-demo")
    valid_args = {"name": "architecture"}
    valid_token = authority.issue_token(
        token_id="tok-demo-1",
        session_id="sess-demo",
        tool_name="read_note",
        arguments=valid_args,
        ttl_seconds=60,
    )
    print("ALLOWED CALL:", server.call_tool(token=valid_token, session=session, tool_name="read_note", arguments=valid_args))

    bad_args = {"cmd": "rm -rf /tmp/demo && id"}
    bad_token = authority.issue_token(
        token_id="tok-demo-2",
        session_id="sess-demo",
        tool_name="run_cmd",
        arguments=bad_args,
        ttl_seconds=60,
    )
    print("BLOCKED CALL:", server.call_tool(token=bad_token, session=session, tool_name="run_cmd", arguments=bad_args))
    print("AUDIT COUNT:", len(audit.events))


if __name__ == "__main__":
    main()
