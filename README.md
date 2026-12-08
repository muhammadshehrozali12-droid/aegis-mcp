# aegis-mcp

Policy and security enforcement gateway for MCP-style tool execution in Python.

## Overview

`aegis-mcp` evaluates tool invocations before execution across six checks:

1. **Session binding:** verifies that the capability token matches the active session.
2. **Rate limiting:** enforces per-session, per-tool sliding-window limits.
3. **Capability verification:** checks token validity, expiration, single-use/replay protection, and argument integrity.
4. **Argument inspection:** flags unsafe shell patterns, path traversal, and risky inputs.
5. **Taint and policy evaluation:** tracks untrusted session state and applies explicit policy rules.
6. **Audit logging:** records authorization decisions, including JSONL output.

## Project Structure

- `aegis_mcp/core/gateway.py` — `SecurityGateway` and `GatewayDecision`
- `aegis_mcp/core/capability.py` — capability token issuance and verification
- `aegis_mcp/core/taint_engine.py` — session taint tracking and action checks
- `aegis_mcp/core/inspector.py` — argument inspection
- `aegis_mcp/core/rate_limiter.py` — sliding-window rate limiter
- `aegis_mcp/core/policy.py` — `PolicyRule` and `PolicyEvaluator`
- `aegis_mcp/core/audit.py` — `AuditLogger` and JSONL formatting
- `aegis_mcp/server.py` — `AegisMCPServer` and `ToolSpec`
- `examples/demo.py` — runnable example showing an allowed call and a blocked dangerous shell call
- `tests/` — 15 unit tests covering core modules, gateway decisions, and server calls
- `.github/workflows/ci.yml` — GitHub Actions workflow running `pytest` and `examples/demo.py`
- `pyproject.toml` — package metadata and pytest configuration

## Current Scope and Limitations

- State such as rate-limit windows, capability tokens, and audit records is kept in memory unless wired to external stores.
- Designed as a clean, synchronous reference implementation with zero external runtime dependencies.

## Running Tests and Demo

```bash
PYTHONPATH=. pytest -v
PYTHONPATH=. python examples/demo.py
```
