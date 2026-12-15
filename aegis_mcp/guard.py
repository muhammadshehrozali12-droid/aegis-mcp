from __future__ import annotations
from functools import wraps
import json
from typing import Any, Callable, TypeVar
from aegis_mcp.core.policy_profiles import evaluate_rule_violations, get_profile, sanitize_output_text

F = TypeVar("F", bound=Callable[..., Any])

class PolicyViolationError(PermissionError):
    def __init__(self, action: str, profile: str, reasons: list[str]) -> None:
        self.action = action
        self.profile = profile
        self.reasons = reasons
        super().__init__(f"Blocked {action} under profile {profile}: {", ".join(reasons)}")

class AegisGuard:
    def __init__(self, profile: str = "balanced") -> None:
        self.profile = get_profile(profile).name

    def protect(self, action: str = "tool_call", profile: str | None = None) -> Callable[[F], F]:
        active_profile = get_profile(profile or self.profile).name
        def decorator(fn: F) -> F:
            @wraps(fn)
            def wrapper(*args: Any, **kwargs: Any) -> Any:
                serialized = json.dumps({"args": args, "kwargs": kwargs}, default=str)
                violations = evaluate_rule_violations(action, serialized, active_profile)
                if violations:
                    raise PolicyViolationError(action, active_profile, violations)
                result = fn(*args, **kwargs)
                if isinstance(result, str):
                    cleaned, _ = sanitize_output_text(result, active_profile)
                    return cleaned
                return result
            return wrapper  # type: ignore[return-value]
        return decorator
