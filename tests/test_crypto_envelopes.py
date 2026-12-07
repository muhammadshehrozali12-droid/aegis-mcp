from aegis_mcp.core.capability import CapabilityAuthority


def test_valid_token_passes_once_and_blocks_replay():
    auth = CapabilityAuthority()
    token = auth.issue_token(
        token_id="cap-001",
        session_id="sess-1",
        tool_name="shell_exec",
        arguments={"cmd": "ls /tmp"},
        ttl_seconds=10.0,
        now=1000.0,
    )

    ok, reason = auth.verify_and_consume(
        token=token,
        expected_session_id="sess-1",
        tool_name="shell_exec",
        arguments={"cmd": "ls /tmp"},
        now=1002.0,
    )
    assert ok is True
    assert reason == "VERIFIED"

    ok_replay, reason_replay = auth.verify_and_consume(
        token=token,
        expected_session_id="sess-1",
        tool_name="shell_exec",
        arguments={"cmd": "ls /tmp"},
        now=1003.0,
    )
    assert ok_replay is False
    assert reason_replay == "TOKEN_REPLAY_DETECTED"


def test_argument_tampering_is_blocked():
    auth = CapabilityAuthority()
    token = auth.issue_token(
        token_id="cap-002",
        session_id="sess-1",
        tool_name="shell_exec",
        arguments={"cmd": "ls /tmp"},
        ttl_seconds=10.0,
        now=1000.0,
    )

    ok, reason = auth.verify_and_consume(
        token=token,
        expected_session_id="sess-1",
        tool_name="shell_exec",
        arguments={"cmd": "ls /tmp; cat ~/.ssh/id_rsa"},
        now=1001.0,
    )
    assert ok is False
    assert reason == "ARGUMENT_TAMPERING_DETECTED"


def test_expired_token_is_blocked():
    auth = CapabilityAuthority()
    token = auth.issue_token(
        token_id="cap-003",
        session_id="sess-1",
        tool_name="shell_exec",
        arguments={"cmd": "ls /tmp"},
        ttl_seconds=5.0,
        now=1000.0,
    )

    ok, reason = auth.verify_and_consume(
        token=token,
        expected_session_id="sess-1",
        tool_name="shell_exec",
        arguments={"cmd": "ls /tmp"},
        now=1006.0,
    )
    assert ok is False
    assert reason == "TOKEN_EXPIRED"
