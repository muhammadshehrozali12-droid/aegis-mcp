from aegis_mcp.core.rate_limiter import SlidingWindowRateLimiter


def test_rate_limiter_blocks_burst_and_recovers_after_window():
    limiter = SlidingWindowRateLimiter(max_calls=2, window_seconds=10.0)

    r1 = limiter.check_and_consume("sess-1", "read_file", now=100.0)
    assert r1.allowed is True
    assert r1.remaining == 1

    r2 = limiter.check_and_consume("sess-1", "read_file", now=101.0)
    assert r2.allowed is True
    assert r2.remaining == 0

    r3 = limiter.check_and_consume("sess-1", "read_file", now=102.0)
    assert r3.allowed is False
    assert r3.reason == "RATE_LIMIT_EXCEEDED"

    r4 = limiter.check_and_consume("sess-1", "read_file", now=111.0)
    assert r4.allowed is True
