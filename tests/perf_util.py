"""Helpers shared by the test_perf_*.py tests"""

import contextlib

import pytest
import sqlalchemy

from bsgs import cache


@pytest.fixture
def clock(monkeypatch):
    """A controllable replacement for the monotonic clock used by the caches/throttles"""

    class Clock:
        now = 1000.0

        def advance(self, secs):
            self.now += secs

    c = Clock()
    monkeypatch.setattr(cache.time, 'monotonic', lambda: c.now)
    return c


@contextlib.contextmanager
def statements(db):
    """Collects every SQL statement run on the engine while the context is active"""
    seen = []

    def log(conn, cursor, statement, parameters, context, executemany):
        seen.append(' '.join(statement.split()))

    sqlalchemy.event.listen(db.engine, "before_cursor_execute", log)
    try:
        yield seen
    finally:
        sqlalchemy.event.remove(db.engine, "before_cursor_execute", log)
