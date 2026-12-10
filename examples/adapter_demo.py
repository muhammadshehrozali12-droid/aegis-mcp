from __future__ import annotations

from aegis_mcp.adapters import ToolSpec, register_callables
from aegis_mcp.core.capability import CapabilityAuthority
from aegis_mcp.core.gateway import SecurityGateway
from aegis_mcp.core.taint_engine import TaintSession
from aegis_mcp.server import AegisMCPServer


def main() -> None:
    authority = CapabilityAuthority()
    gateway = SecurityGateway(authority=authority)
    server = AegisMCPServer(gateway)

    register_callables(
        server,
        [
            ToolSpec("lookup_doc", "read_only", lambda args: f"doc:{args.get('id', '')}"),
            ToolSpec("run_shell", "shell_exec", lambda args: args.get("cmd", "")),
        ],
    )

    session = TaintSession(session_id="sess-adapter-1")
    tok_ok = authority.issue_token(
        token_id="tok-doc-1",
        session_id="sess-adapter-1",
        tool_name="lookup_doc",
        arguments={"id": "readme"},
        ttl_seconds=120,
    )
    print(
        "ALLOWED_CALL:",
        server.call_tool(
            tool_name="lookup_doc",
            arguments={"id": "readme"},
            token=tok_ok,
            session=session,
        ),
    )

    tok_bad = authority.issue_token(
        token_id="tok-sh-1",
        session_id="sess-adapter-1",
        tool_name="run_shell",
        arguments={"cmd": "rm -rf /"},
        ttl_seconds=120,
    )
    print(
        "BLOCKED_CALL:",
        server.call_tool(
            tool_name="run_shell",
            arguments={"cmd": "rm -rf /"},
            token=tok_bad,
            session=session,
        ),
    )


if __name__ == "__main__":
    main()
