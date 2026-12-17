# Aegis MCP (`0.2.0`)

Developer-friendly, 5-layer security framework for AI agents and Model Context Protocol (MCP) tool calls.

## 5-Layer Security Pipeline
1. Kill-Switch & Identity/Scope Enforcement (`RuntimeController`, `PrincipalContext`)
2. Schema Digest, Argument & Policy Inspection (tampering check, path traversal, dangerous commands, prompt injection/exfiltration)
3. Rate Limiting & High-Risk Action Gating (`ActionGateAndRateLimiter`, `human_approved=True`)
4. Guarded Execution & Output Secret Redaction (`[REDACTED_SECRET]`)
5. Structured JSONL Audit Logging (`build_mcp_audit_record`, `audit_log_path`)

## Quickstart
Initialize `AegisGuard(profile="balanced", audit_log_path="audit.jsonl")`, decorate tools with `@guard.protect("read_config", required_scopes=("tools:read",))`, or call `guard.run_tool(...)`.

## MCP JSON Config
Set command `python` with args `["-m", "aegis_mcp.server"]` and env `{"AEGIS_PROFILE": "balanced"}` in your MCP client config.

## Policy Profiles & Tests
Profiles: `strict`, `balanced`, `read_only`. Run tests with `PYTHONPATH=. pytest -q`.
