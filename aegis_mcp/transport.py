from __future__ import annotations

import json
from typing import Any, IO, Mapping

from aegis_mcp.core.capability import CapabilityToken
from aegis_mcp.core.taint_engine import TaintSession
from aegis_mcp.server import AegisMCPServer


class MCPStdioServer:
    """Minimal JSON-RPC / stdio transport wrapper over AegisMCPServer."""

    def __init__(
        self,
        mcp_server: AegisMCPServer,
        *,
        tokens: Mapping[str, CapabilityToken] | None = None,
        sessions: Mapping[str, TaintSession] | None = None,
    ) -> None:
        self.mcp_server = mcp_server
        self.tokens: dict[str, CapabilityToken] = dict(tokens or {})
        self.sessions: dict[str, TaintSession] = dict(sessions or {})

    def handle_request(self, payload: dict[str, Any]) -> dict[str, Any]:
        req_id = payload.get("id")
        method = payload.get("method")
        params = payload.get("params") or {}

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "serverInfo": {"name": "aegis-mcp", "version": "0.1.0"},
                },
            }

        if method == "tools/list":
            tools = [
                {"name": name, "action": spec.action}
                for name, spec in self.mcp_server._tools.items()
            ]
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": tools}}

        if method == "tools/call":
            tool_name = params.get("name", "")
            raw_args = dict(params.get("arguments") or {})
            token = raw_args.pop("_token", None)
            token_id = raw_args.pop("_token_id", None)
            session = raw_args.pop("_session", None)
            session_id = raw_args.pop("_session_id", None)

            if not isinstance(token, CapabilityToken) and isinstance(token_id, str):
                token = self.tokens.get(token_id)
            if not isinstance(session, TaintSession) and isinstance(session_id, str):
                session = self.sessions.get(session_id)

            if not isinstance(token, CapabilityToken) or not isinstance(session, TaintSession):
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32602, "message": "MISSING_OR_INVALID_AUTH_CONTEXT"},
                }

            outcome = self.mcp_server.call_tool(
                token=token,
                session=session,
                tool_name=tool_name,
                arguments=raw_args,
            )
            return {"jsonrpc": "2.0", "id": req_id, "result": outcome}

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"UNSUPPORTED_METHOD:{method}"},
        }

    def serve_stream(self, input_stream: IO[str], output_stream: IO[str]) -> None:
        for line in input_stream:
            line = line.strip()
            if not line:
                continue
            try:
                payload = json.loads(line)
                response = self.handle_request(payload if isinstance(payload, dict) else {})
            except json.JSONDecodeError:
                response = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": "PARSE_ERROR"},
                }
            output_stream.write(json.dumps(response, ensure_ascii=True) + "\n")
            output_stream.flush()
