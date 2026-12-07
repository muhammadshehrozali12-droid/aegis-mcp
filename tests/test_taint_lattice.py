from aegis_mcp.core.taint_engine import TaintLevel, TaintPolicyEngine, TaintSession


def test_clean_session_allows_high_risk_action():
    session = TaintSession(session_id="sess-clean")
    session.ingest("user_prompt", TaintLevel.CLEAN)
    engine = TaintPolicyEngine()

    allowed, reason = engine.evaluate_action(session, "outbound_network")
    assert allowed is True
    assert reason == "ALLOWED"


def test_untrusted_input_taints_session_and_blocks_exfiltration():
    session = TaintSession(session_id="sess-tainted")
    session.ingest("github_issue_402", TaintLevel.UNTRUSTED_EXTERNAL)
    engine = TaintPolicyEngine()

    allowed, reason = engine.evaluate_action(session, "outbound_network")
    assert allowed is False
    assert reason.startswith("TAINT_FLOW_BLOCKED:outbound_network")
