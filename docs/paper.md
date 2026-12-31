# Aegis-MCP: A Multi-Layer Security Gateway and Policy Enforcement Reference Architecture for AI Agent Tool Calls

**Author:** Shehroz Ali Rathore (`muhammadshehrozali12-droid`)
**Status:** Technical Report / System Draft (commit `4b33271`, tag `v0.2.0` baseline)

## Abstract
Autonomous AI agents invoke external tools via MCP-style interfaces, risking prompt injection, replayable grants, obfuscated payloads, taint propagation, and secret leaks. We present **Aegis-MCP**, a Python security gateway and stdio reference server combining Ed25519 capability tokens, argument/encoded-payload inspection, taint tracking, policy profiles, guard decorators, structured output redaction, rate limiting, and JSONL audit logging. Across 34 tests (0.58s), core enforcement paths are verified while OS sandboxing, distributed state, and external enterprise control planes remain out of scope.

## 1. Threat Model
- Replayed, forged, expired, or cross-session tool calls.
- Command/path injection and encoded payloads.
- Confused-deputy exfiltration from tainted sessions.
- Credential leakage in tool outputs.

## 2. Architecture
- **Core (`aegis_mcp/core/`):** `audit.py`, `capability.py`, `gateway.py`, `inspector.py`, `mcp_security_suite.py`, `policy.py`, `policy_profiles.py`, `rate_limiter.py`, `runtime_control.py`, `taint_engine.py`.
- **Layers:** `guard.py`, `server.py`, `transport.py`, `cli.py`, `adapters/callable_adapter.py`, `telemetry/__init__.py`.
- **Examples:** `demo.py`, `adapter_demo.py`, `stdio_agent_demo.py`.

## 3. Verification & Limitations
- **Tests:** 34 passed in 0.58s (`pytest -q`).
- **Limits:** No OS/container isolation guarantee (Docker/seccomp), no built-in Redis/PostgreSQL state, SSE, external KMS, or RBAC.

## 4. Reproducibility
- Repo: `muhammadshehrozali12-droid/aegis-mcp` (`main`, commit `4b33271`).
- Commands: `git rev-parse --short HEAD`, `pytest -q`.
