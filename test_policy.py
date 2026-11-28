"""Unit tests for real policy enforcement and real byte accounting (no network)."""
from policy import (
    PolicyInput, evaluate, QUOTA_EXCEEDED, CONNECTION_LIMIT, EXPIRED,
    USER_BLOCKED, USER_DELETED, OK,
)
from traffic import TrafficAccumulator


def base(**kw):
    d = dict(user_id=1, status="active", expires_at=0,
             traffic_limit_bytes=1000, traffic_used_bytes=0,
             max_connections=1, active_connections=0)
    d.update(kw)
    return PolicyInput(**d)


def test_active_user_allowed():
    d = evaluate(base(), 0)
    assert d.allowed and d.code == OK


def test_blocked_and_deleted_denied():
    assert evaluate(base(status="blocked"), 0).code == USER_BLOCKED
    assert evaluate(base(status="deleted"), 0).code == USER_DELETED


def test_expiry_denied_at_boundary():
    assert evaluate(base(expires_at=100), 101).code == EXPIRED


def test_quota_denied_and_live_bytes_counted():
    assert evaluate(base(traffic_used_bytes=999), 0, live_bytes=1).code == QUOTA_EXCEEDED
    assert evaluate(base(traffic_used_bytes=500), 0, live_bytes=499).allowed


def test_connection_limit_counts_pending():
    d = evaluate(base(max_connections=1, active_connections=1), 0)
    assert d.code == CONNECTION_LIMIT
    assert evaluate(base(max_connections=2, active_connections=1), 0).allowed


def test_accumulator_counts_real_bytes_by_direction_and_window():
    a = TrafficAccumulator(window_seconds=300, clock=lambda: 1000)
    a.add(1, 7, 100, 250)
    a.add(1, 7, 50, 75)
    assert a.live_bytes() == {1: 475}
    rows = a.collect(now=1300, force=True)
    assert len(rows) == 1
    assert rows[0].bytes_in == 150 and rows[0].bytes_out == 325
    assert a.total_pending() == 0
