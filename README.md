# Aegis MCP

Policy, capability, and taint enforcement gateway for MCP-style tool execution in Python.

## Key Security Controls

- **Signed Capability Tokens (Ed25519):** Short-lived, session-bound, single-use/replay-protected, and argument-hash-bound tokens (`CapabilityAuthority`).
- **Argument & Encoded Payload Inspection:** Inspects tool arguments across action contexts (`shell_exec`, `file_read`, `file_write`, `file_delete`, `outbound_network`) including URL-decoded and Base64-decoded payloads (`ArgumentInspector`).
- **Taint Lattice & Session Tracking:** Tracks untrusted inputs and tool outputs via `TaintSession.ingest(...)` and `TaintPolicyEngine`, blocking high-risk or exfiltration actions once a session is tainted.
- **Output Secret Scanning:** Scans tool results for sensitive keys/credentials before returning them (`scan_output_for_secrets`).
- **Rate Limiting & Tamper-Evident Audit Logs:** Enforces sliding-window call limits (`SlidingWindowRateLimiter`) and records decisions to JSONL (`AuditLogger`).
- **stdio Transport & Callable Adapter:** Includes an MCP-style JSON-RPC stdio server (`MCPStdioServer`) and `register_callables` / `ToolSpec` adapter helpers.

## Quickstart

Install from PyPI (v0.2.0):

    pip install muhammadshehrozali-aegis-mcp-gateway==0.2.0

PyPI Project: [https://pypi.org/project/muhammadshehrozali-aegis-mcp-gateway/0.2.0/](https://pypi.org/project/muhammadshehrozali-aegis-mcp-gateway/0.2.0/)

Run the test suite:

```bash
PYTHONPATH=. pytest -v
```

Run the end-to-end stdio agent demo:

```bash
PYTHONPATH=. python examples/stdio_agent_demo.py
```

Run the callable adapter demo:

```bash
PYTHONPATH=. python examples/adapter_demo.py
```

## CLI Usage

Inspect an argument value:

```bash
PYTHONPATH=. python -m aegis_mcp.cli inspect-arg --action shell_exec "rm -rf /tmp/demo"
```

Verify a JSONL audit log:

```bash
PYTHONPATH=. python -m aegis_mcp.cli verify-audit path/to/audit.jsonl
```

## Current Scope & Limitations (v0.2.0)

- Designed as a Python gateway library and stdio reference server; production deployments should pair it with OS/container sandboxing and external secret/key management.
- Signature and policy rules are in-process and deterministic; custom organizational policies can be layered on top of `TaintPolicyEngine` and `SecurityGateway`.
