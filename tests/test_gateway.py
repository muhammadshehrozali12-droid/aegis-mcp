from aegis_mcp.core.capability import CapabilityAuthority
from aegis_mcp.core.gateway import SecurityGateway
from aegis_mcp.core.taint_engine import TaintLevel, TaintSession


def test_gateway_allows_valid_call_and_blocks_tainted_high_risk():
    authority = CapabilityAuthority()
    gateway = SecurityGateway(authority=authority)

    session = TaintSession(session_id="sess-1")
    args = {"path": "/tmp/out.txt"}

    token = authority.issue_token(
        token_id="tok-1",
        session_id="sess-1",
        tool_name="write_file",
        arguments=args,
        ttl_seconds=60,
    )
    allowed = gateway.authorize_call(
        token=token,
        session=session,
        tool_name="write_file",
        action="file_write",
        arguments=args,
    )
    assert allowed.allowed is True
    assert allowed.reason == "ALLOWED"

    session.ingest("external_doc", TaintLevel.UNTRUSTED_EXTERNAL)
    token2 = authority.issue_token(
        token_id="tok-2",
        session_id="sess-1",
        tool_name="send_webhook",
        arguments={"url": "https://example.com"},
        ttl_seconds=60,
    )
    blocked = gateway.authorize_call(
        token=token2,
        session=session,
        tool_name="send_webhook",
        action="outbound_network",
        arguments={"url": "https://example.com"},
    )
    assert blocked.allowed is False
    assert blocked.reason.startswith("TAINT_FLOW_BLOCKED:outbound_network")


def test_gateway_blocks_session_mismatch():
    authority = CapabilityAuthority()
    gateway = SecurityGateway(authority=authority)

    session = TaintSession(session_id="sess-actual")
    token = authority.issue_token(
        token_id="tok-3",
        session_id="sess-other",
        tool_name="read_file",
        arguments={"path": "/etc/hosts"},
        ttl_seconds=60,
    )

    res = gateway.authorize_call(
        token=token,
        session=session,
        tool_name="read_file",
        action="file_read",
        arguments={"path": "/etc/hosts"},
    )
    assert res.allowed is False
    assert res.reason == "SESSION_MISMATCH"


def test_gateway_blocks_dangerous_arg_and_records_audit():
    from aegis_mcp.core.audit import AuditLogger

    authority = CapabilityAuthority()
    audit = AuditLogger()
    gateway = SecurityGateway(authority=authority, audit_logger=audit)
    session = TaintSession(session_id="sess-sec")
    args = {"cmd": "rm -rf /tmp/test"}
    token = authority.issue_token(
        token_id="tok-sec-1",
        session_id="sess-sec",
        tool_name="run_shell",
        arguments=args,
        ttl_seconds=60,
    )
    res = gateway.authorize_call(
        token=token,
        session=session,
        tool_name="run_shell",
        action="shell_exec",
        arguments=args,
    )
    assert res.allowed is False
    assert res.reason.startswith("DANGEROUS_SHELL_PATTERN")
    assert len(audit.events) == 1
    assert audit.events[0].allowed is False
    assert audit.events[0].tool_name == "run_shell"


def test_gateway_blocks_when_rate_limit_exceeded():
    from aegis_mcp.core.audit import AuditLogger
    from aegis_mcp.core.capability import CapabilityAuthority
    from aegis_mcp.core.rate_limiter import SlidingWindowRateLimiter
    from aegis_mcp.core.taint_engine import TaintSession

    authority = CapabilityAuthority()
    audit = AuditLogger()
    limiter = SlidingWindowRateLimiter(max_calls=1, window_seconds=60.0)
    gateway = SecurityGateway(authority=authority, audit_logger=audit, rate_limiter=limiter)
    session = TaintSession(session_id="sess-rl")
    args = {"path": "/tmp/file.txt"}

    tok1 = authority.issue_token(token_id="tok-rl-1", session_id="sess-rl", tool_name="read_file", arguments=args, ttl_seconds=60)
    res1 = gateway.authorize_call(token=tok1, session=session, tool_name="read_file", action="file_read", arguments=args)
    assert res1.allowed is True

    tok2 = authority.issue_token(token_id="tok-rl-2", session_id="sess-rl", tool_name="read_file", arguments=args, ttl_seconds=60)
    res2 = gateway.authorize_call(token=tok2, session=session, tool_name="read_file", action="file_read", arguments=args)
    assert res2.allowed is False
    assert res2.reason == "RATE_LIMIT_EXCEEDED"
    assert audit.events[-1].reason == "RATE_LIMIT_EXCEEDED"
