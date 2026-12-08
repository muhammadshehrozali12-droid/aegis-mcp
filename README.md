# aegis-mcp

Zero-trust security proxy for AI agents and MCP tools using Ed25519 capability envelopes, DIFC taint tracking, AST inspection, and isolation guardrails.

## Key Features
- Ed25519 Capability Envelopes (aegis_mcp/core/capability.py): Signed, short-lived, single-use capability tokens bound to session_id, tool_name, and canonical argument hashes (SHA-256) to block replay attacks, argument tampering, and expired tokens.
- DIFC Taint Lattice Engine (aegis_mcp/core/taint_engine.py): Tracks session taint levels (CLEAN, INTERNAL_SECRET, UNTRUSTED_EXTERNAL) and blocks high-risk actions (outbound_network, file_write, file_delete, shell_exec) once untrusted external data enters a session.
- Automated Test Suite (tests/): Verifies replay detection, argument tampering rejection, token expiration, clean-session high-risk execution, and taint-induced exfiltration blocking.

## Running Tests

`PYTHONPATH=. pytest -v`

## License

Apache-2.0 (see LICENSE).
