from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass
import time


@dataclass(frozen=True)
class RateLimitDecision:
    allowed: bool
    reason: str
    remaining: int


class SlidingWindowRateLimiter:
    """Limits tool invocations per session within a rolling time window."""

    def __init__(self, max_calls: int = 20, window_seconds: float = 60.0) -> None:
        if max_calls < 1:
            raise ValueError("max_calls must be at least 1")
        if window_seconds <= 0:
            raise ValueError("window_seconds must be positive")
        self.max_calls = max_calls
        self.window_seconds = window_seconds
        self._history: dict[tuple[str, str], deque[float]] = defaultdict(deque)

    def check_and_consume(
        self,
        session_id: str,
        tool_name: str,
        now: float | None = None,
    ) -> RateLimitDecision:
        current = time.monotonic() if now is None else now
        key = (session_id, tool_name)
        bucket = self._history[key]

        cutoff = current - self.window_seconds
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()

        if len(bucket) >= self.max_calls:
            return RateLimitDecision(
                allowed=False,
                reason="RATE_LIMIT_EXCEEDED",
                remaining=0,
            )

        bucket.append(current)
        remaining = self.max_calls - len(bucket)
        return RateLimitDecision(
            allowed=True,
            reason="WITHIN_RATE_LIMIT",
            remaining=remaining,
        )
