from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class PolicyRule:
    name: str
    tool_name: str | None = None
    action: str | None = None
    block_when_tainted: bool = False
    reason: str = "POLICY_DENIED"


class PolicyEvaluator:
    """Evaluates explicit allow/deny rules against a tool call and session state."""

    def __init__(self, rules: list[PolicyRule] | None = None) -> None:
        self.rules: list[PolicyRule] = list(rules) if rules is not None else []

    def evaluate(
        self,
        *,
        tool_name: str,
        action: str,
        is_tainted: bool,
    ) -> tuple[bool, str]:
        for rule in self.rules:
            if rule.tool_name is not None and rule.tool_name != tool_name:
                continue
            if rule.action is not None and rule.action != action:
                continue
            if rule.block_when_tainted and is_tainted:
                return False, rule.reason
        return True, "POLICY_OK"
