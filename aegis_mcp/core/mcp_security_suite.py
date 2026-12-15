from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
import time
from typing import Any, Iterable


class MCPSecurityError(PermissionError):
    """Raised when an MCP security control blocks an action."""


@dataclass(frozen=True)
class PrincipalContext:
    agent_id: str
    delegated_user: str
    scopes: frozenset[str] = frozenset()
    token_expires_at: float | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def verify_auth(self, *, now: float | None = None, required_scopes: Iterable[str] = ()) -> None:
        current = time.time() if now is None else now
        if not self.agent_id.strip():
            raise MCPSecurityError("missing agent identity")
        if not self.delegated_user.strip():
            raise MCPSecurityError("missing delegating user identity")
        if self.token_expires_at is not None and current >= self.token_expires_at:
            raise MCPSecurityError("agent/user session token expired")
        missing = {s.strip() for s in required_scopes if s.strip()} - set(self.scopes)
        if missing:
            raise MCPSecurityError(f"missing required scopes: {sorted(missing)}")


def authorize_and_filter_tools(
    principal: PrincipalContext,
    tools: Iterable[dict[str, Any]],
    role_permissions: dict[str, set[str]] | None = None,
    *,
    role: str | None = None,
) -> list[dict[str, Any]]:
    allowed_scopes = set(principal.scopes)
    if role and role_permissions and role in role_permissions:
        allowed_scopes |= set(role_permissions[role])

    visible: list[dict[str, Any]] = []
    for tool in tools:
        if not isinstance(tool, dict):
            continue
        name = str(tool.get("name", "")).strip()
        if not name:
            continue
        req = {str(x).strip() for x in tool.get("required_scopes", ()) if str(x).strip()}
        if req and not req.issubset(allowed_scopes):
            continue
        visible.append(tool)
    return visible


def compute_schema_digest(schema: Any) -> str:
    canonical = json.dumps(schema, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def verify_tool_schema_and_args(
    tool_name: str,
    schema: dict[str, Any],
    expected_digest: str,
    arguments: dict[str, Any],
    *,
    max_arg_bytes: int = 65536,
) -> dict[str, Any]:
    actual_digest = compute_schema_digest(schema)
    if actual_digest != expected_digest:
        raise MCPSecurityError(f"tool schema digest mismatch for '{tool_name}' (possible tampering/shadowing)")

    if not isinstance(arguments, dict):
        raise MCPSecurityError("tool call arguments must be an object")

    encoded = json.dumps(arguments, default=str).encode("utf-8")
    if len(encoded) > max_arg_bytes:
        raise MCPSecurityError(f"tool arguments exceed max size ({max_arg_bytes} bytes)")

    required_fields = schema.get("required", [])
    if isinstance(required_fields, list):
        missing_fields = [f for f in required_fields if f not in arguments]
        if missing_fields:
            raise MCPSecurityError(f"missing required arguments: {missing_fields}")

    return {"tool": tool_name, "schema_digest": actual_digest, "arg_bytes": len(encoded)}


@dataclass
class ActionGateAndRateLimiter:
    high_risk_tools: set[str] = field(default_factory=lambda: {"delete_file", "run_shell", "transfer_funds", "prod_deploy"})
    max_calls_per_window: int = 30
    window_seconds: float = 60.0
    _history: dict[str, list[float]] = field(default_factory=dict)

    def check_gate_and_rate(
        self,
        actor_key: str,
        tool_name: str,
        *,
        human_approved: bool = False,
        now: float | None = None,
    ) -> None:
        current = time.time() if now is None else now
        bucket = [t for t in self._history.get(actor_key, []) if (current - t) < self.window_seconds]
        if len(bucket) >= self.max_calls_per_window:
            raise MCPSecurityError(f"rate limit exceeded for '{actor_key}'")
        bucket.append(current)
        self._history[actor_key] = bucket

        if tool_name in self.high_risk_tools and not human_approved:
            raise MCPSecurityError(f"high-risk tool '{tool_name}' requires explicit human approval")


@dataclass(frozen=True)
class SandboxSpec:
    sandbox_id: str
    runtime_mode: str = "isolated-container"
    network_egress: str = "restricted"
    read_only_rootfs: bool = True


def build_mcp_audit_record(
    *,
    principal: PrincipalContext,
    tool_name: str,
    decision: str,
    reason: str,
    sandbox: SandboxSpec | None = None,
    redacted: bool = False,
    payload_preview: str = "",
) -> dict[str, Any]:
    preview = payload_preview[:200]
    return {
        "ts": time.time(),
        "agent_id": principal.agent_id,
        "delegated_user": principal.delegated_user,
        "tool": tool_name,
        "decision": decision,
        "reason": reason,
        "redacted": bool(redacted),
        "sandbox": {
            "id": sandbox.sandbox_id,
            "mode": sandbox.runtime_mode,
            "egress": sandbox.network_egress,
            "read_only_rootfs": sandbox.read_only_rootfs,
        }
        if sandbox
        else None,
        "preview": preview,
    }
