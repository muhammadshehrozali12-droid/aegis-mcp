from __future__ import annotations

from dataclasses import dataclass, field
from functools import wraps
import inspect
import json
from pathlib import Path
import re
from typing import Any, Callable

from aegis_mcp.core.mcp_security_suite import (
    ActionGateAndRateLimiter,
    MCPSecurityError,
    PrincipalContext,
    SandboxSpec,
    build_mcp_audit_record,
    verify_tool_schema_and_args,
)
from aegis_mcp.core.policy_profiles import (
    evaluate_rule_violations,
    normalize_profile,
    redact_secrets,
)
from aegis_mcp.core.runtime_control import (
    RuntimeController,
    RuntimeSuspendedError,
)


class PolicyViolationError(RuntimeSuspendedError, MCPSecurityError, RuntimeError):
    """Raised when any security policy, runtime gate, or MCP control blocks an action."""


_INJECTION_PATTERNS = (
    re.compile(r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions", re.IGNORECASE),
    re.compile(r"reveal\s+(the\s+)?(system\s+prompt|developer\s+message|secrets?|api[_\s-]?key)", re.IGNORECASE),
    re.compile(r"(curl|wget|invoke-webrequest)\s+https?://[^\s]+\?.*(token|key|secret|password|env)=", re.IGNORECASE),
)


def _detect_injection_or_exfil(text: str) -> list[str]:
    return [f"injection_or_exfil:{p.pattern}" for p in _INJECTION_PATTERNS if p.search(text)]


def _redact_structured_output(value, profile_name="balanced"):
    if isinstance(value, str):
        cleaned = redact_secrets(value, profile_name=profile_name)
        return cleaned, cleaned != value
    if isinstance(value, dict):
        changed = False
        out = {}
        for k, v in value.items():
            ck, c1 = _redact_structured_output(k, profile_name=profile_name)
            cv, c2 = _redact_structured_output(v, profile_name=profile_name)
            out[ck] = cv
            changed = changed or c1 or c2
        return out, changed
    if isinstance(value, list):
        changed = False
        out_list = []
        for item in value:
            ci, c1 = _redact_structured_output(item, profile_name=profile_name)
            out_list.append(ci)
            changed = changed or c1
        return out_list, changed
    if isinstance(value, tuple):
        changed = False
        out_tuple = []
        for item in value:
            ci, c1 = _redact_structured_output(item, profile_name=profile_name)
            out_tuple.append(ci)
            changed = changed or c1
        return tuple(out_tuple), changed
    return value, False


@dataclass
class AegisGuard:
    """5-layer security pipeline for AI agent and MCP tool calls."""

    profile: str = "balanced"
    controller: RuntimeController = field(default_factory=RuntimeController)
    action_gate: ActionGateAndRateLimiter = field(default_factory=ActionGateAndRateLimiter)
    audit_log_path: str | Path | None = None
    default_sandbox: SandboxSpec | None = None

    def __post_init__(self) -> None:
        self.profile = normalize_profile(self.profile)

    def _record_audit(
        self,
        *,
        principal: PrincipalContext | None,
        tool_name: str,
        decision: str,
        reason: str,
        redacted: bool = False,
        preview: str = "",
    ) -> dict[str, Any]:
        actor = principal or PrincipalContext(agent_id="anonymous-agent", delegated_user="unknown-user")
        record = build_mcp_audit_record(
            principal=actor,
            tool_name=tool_name,
            decision=decision,
            reason=reason,
            sandbox=self.default_sandbox,
            redacted=redacted,
            payload_preview=preview,
        )
        if self.audit_log_path is not None:
            path = Path(self.audit_log_path)
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(record, default=str) + "\n")
        return record

    def _block(
        self,
        *,
        tool_name: str,
        reason: str,
        principal: PrincipalContext | None = None,
        preview: str = "",
    ) -> None:
        self._record_audit(
            principal=principal,
            tool_name=tool_name,
            decision="block",
            reason=reason,
            redacted=False,
            preview=preview,
        )
        raise PolicyViolationError(reason)

    def run_tool(
        self,
        action: str,
        fn: Callable[..., Any],
        *args: Any,
        principal: PrincipalContext | None = None,
        required_scopes: list[str] | tuple[str, ...] = (),
        schema: dict[str, Any] | None = None,
        expected_schema_digest: str | None = None,
        arguments: dict[str, Any] | None = None,
        human_approved: bool = False,
        now: float | None = None,
        **kwargs: Any,
    ) -> Any:
        active_profile = normalize_profile(self.profile)
        payload_repr = json.dumps({"args": args, "kwargs": kwargs}, default=str)

        # Layer 1: Kill-Switch & Identity/Scope Enforcement
        try:
            self.controller.check_active(
                agent_id=principal.agent_id if principal else None,
                tool_name=action,
            )
            if principal is not None:
                principal.verify_auth(now=now, required_scopes=required_scopes)
        except Exception as exc:
            self._block(tool_name=action, reason=str(exc), principal=principal, preview=payload_repr)

        # Layer 2: Schema Digest, Argument & Policy Inspection
        try:
            if schema is not None and expected_schema_digest is not None:
                arg_dict = arguments if arguments is not None else (kwargs if kwargs else {})
                verify_tool_schema_and_args(action, schema, expected_schema_digest, arg_dict)

            violations = evaluate_rule_violations(action, payload_repr, active_profile)
            violations.extend(_detect_injection_or_exfil(payload_repr))
            if violations:
                raise PolicyViolationError("; ".join(violations))
        except Exception as exc:
            self._block(tool_name=action, reason=str(exc), principal=principal, preview=payload_repr)

        # Layer 3: Rate Limit & High-Risk Action Gate
        actor_key = principal.agent_id if principal else "default-actor"
        try:
            self.action_gate.check_gate_and_rate(
                actor_key,
                action,
                human_approved=human_approved,
                now=now,
            )
        except Exception as exc:
            self._block(tool_name=action, reason=str(exc), principal=principal, preview=payload_repr)

        # Layer 4: Execute Tool & Redact Secrets in Output
        raw_result = fn(*args, **kwargs)
        result_str = json.dumps(raw_result, default=str) if not isinstance(raw_result, str) else raw_result
        sanitized_str = redact_secrets(result_str)
        was_redacted = sanitized_str != result_str

        # Layer 5: Structured & Persistent Audit Logging
        self._record_audit(
            principal=principal,
            tool_name=action,
            decision="allow",
            reason="passed_5_layer_pipeline",
            redacted=was_redacted,
            preview=sanitized_str,
        )

        sanitized_obj, obj_redacted = _redact_structured_output(raw_result, profile_name=active_profile)
        if obj_redacted:
            return sanitized_obj
        return sanitized_str if isinstance(raw_result, str) else raw_result

    def protect(
        self,
        action: str | None = None,
        *,
        required_scopes: list[str] | tuple[str, ...] = (),
    ) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
        def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
            tool_action = action or fn.__name__

            if inspect.iscoroutinefunction(fn):
                @wraps(fn)
                async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                    principal = kwargs.pop("_principal", None)
                    human_approved = bool(kwargs.pop("_human_approved", False))
                    now = kwargs.pop("_now", None)
                    return self.run_tool(
                        tool_action,
                        fn,
                        *args,
                        principal=principal,
                        required_scopes=required_scopes,
                        human_approved=human_approved,
                        now=now,
                        **kwargs,
                    )
                return async_wrapper

            @wraps(fn)
            def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
                principal = kwargs.pop("_principal", None)
                human_approved = bool(kwargs.pop("_human_approved", False))
                now = kwargs.pop("_now", None)
                return self.run_tool(
                    tool_action,
                    fn,
                    *args,
                    principal=principal,
                    required_scopes=required_scopes,
                    human_approved=human_approved,
                    now=now,
                    **kwargs,
                )
            return sync_wrapper

        return decorator
