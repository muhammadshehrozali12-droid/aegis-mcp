from aegis_mcp.core.policy import PolicyEvaluator, PolicyRule


def test_policy_evaluator_blocks_tainted_matching_rule():
    evaluator = PolicyEvaluator(
        rules=[
            PolicyRule(
                name="block-tainted-net-send",
                tool_name="http_client",
                action="network_send",
                block_when_tainted=True,
                reason="TAINTED_NETWORK_BLOCKED",
            )
        ]
    )

    allowed, reason = evaluator.evaluate(
        tool_name="http_client",
        action="network_send",
        is_tainted=False,
    )
    assert allowed is True
    assert reason == "POLICY_OK"

    blocked, block_reason = evaluator.evaluate(
        tool_name="http_client",
        action="network_send",
        is_tainted=True,
    )
    assert blocked is False
    assert block_reason == "TAINTED_NETWORK_BLOCKED"
