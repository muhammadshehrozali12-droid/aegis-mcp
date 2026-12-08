from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from aegis_mcp.core.audit import AuditLogger
from aegis_mcp.core.capability import CapabilityAuthority, CapabilityToken
from aegis_mcp.core.inspector import ArgumentInspector
from aegis_mcp.core.rate_limiter import SlidingWindowRateLimiter
from aegis_mcp.core.taint_engine import TaintPolicyEngine, TaintSession


@dataclass(frozen=True)
class GatewayDecision:
    allowed: bool
    reason: str
    session_id: str
    tool_name: str


class SecurityGateway:
    """Enforces rate limits, capability tokens, argument inspection, taint policy, and audit logging."""

    def __init__(
        self,
        authority: CapabilityAuthority,
        taint_engine: TaintPolicyEngine | None = None,
        inspector: ArgumentInspector | None = None,
        audit_logger: AuditLogger | None = None,
        rate_limiter: SlidingWindowRateLimiter | None = None,
    ) -> None:
        self.authority = authority
        self.taint_engine = taint_engine or TaintPolicyEngine()
        self.inspector = inspector or ArgumentInspector()
        self.audit_logger = audit_logger
        self.rate_limiter = rate_limiter

    def _finish(
        self,
        *,
        session_id: str,
        tool_name: str,
        action: str,
        allowed: bool,
        reason: str,
    ) -> GatewayDecision:
        if self.audit_logger is not None:
            self.audit_logger.record(
                session_id=session_id,
                tool_name=tool_name,
                action=action,
                allowed=allowed,
                reason=reason,
            )
        return GatewayDecision(
            allowed=allowed,
            reason=reason,
            session_id=session_id,
            tool_name=tool_name,
        )

    def authorize_call(
        self,
        *,
        token: CapabilityToken,
        session: TaintSession,
        tool_name: str,
        action: str,
        arguments: dict[str, Any],
    ) -> GatewayDecision:
        if token.session_id != session.session_id:
            return self._finish(
                session_id=session.session_id,
                tool_name=tool_name,
                action=action,
                allowed=False,
                reason="SESSION_MISMATCH",
            )

        if self.rate_limiter is not None:
            rl = self.rate_limiter.check_and_consume(session.session_id, tool_name)
            if not rl.allowed:
                return self._finish(
                    session_id=session.session_id,
                    tool_name=tool_name,
                    action=action,
                    allowed=False,
                    reason=rl.reason,
                )

        ok, reason = self.authority.verify_and_consume(
            token=token,
            expected_session_id=session.session_id,
            tool_name=tool_name,
            arguments=arguments,
        )
        if not ok:
            return self._finish(
                session_id=session.session_id,
                tool_name=tool_name,
                action=action,
                allowed=False,
                reason=reason,
            )

        inspection = self.inspector.inspect(action, arguments)
        if not inspection.safe:
            return self._finish(
                session_id=session.session_id,
                tool_name=tool_name,
                action=action,
                allowed=False,
                reason=inspection.reason,
            )

        taint_ok, taint_reason = self.taint_engine.evaluate_action(session, action)
        if not taint_ok:
            return self._finish(
                session_id=session.session_id,
                tool_name=tool_name,
                action=action,
                allowed=False,
                reason=taint_reason,
            )

        return self._finish(
            session_id=session.session_id,
            tool_name=tool_name,
            action=action,
            allowed=True,
            reason="ALLOWED",
        )
