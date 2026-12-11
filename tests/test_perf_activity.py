from bsgs import cache, config
from bsgs.db import query
from bsgs.model.user import User
from perf_util import clock  # noqa: F401


def last_active(user):
    return query("SELECT last_active FROM users WHERE id = :u", u=user.id).first()[0]


def room_last_active(user, room):
    row = query(
        'SELECT last_active FROM room_users WHERE "user" = :u AND room = :r', u=user.id, r=room.id
    ).first()
    return row[0] if row else None


def set_last_active(user, t):
    query("UPDATE users SET last_active = :t WHERE id = :u", t=t, u=user.id)


def test_touch_first_call_writes(db, user, clock):
    # The test `user` fixture was just created, which counts as the first touch.
    set_last_active(user, 1.0)
    cache.clear_all()

    u = User(session_id=user.session_id, touch=True)
    assert last_active(u) > 1e9


def test_touch_throttled_within_interval(db, user, clock):
    cache.clear_all()
    set_last_active(user, 1.0)
    User(session_id=user.session_id, touch=True)
    assert last_active(user) > 1e9

    # A second object for the same user, soon after: no write
    set_last_active(user, 2.0)
    clock.advance(config.ACTIVITY_WRITE_INTERVAL - 1)
    u = User(session_id=user.session_id, touch=True)
    u.touch()
    assert last_active(user) == 2.0

    # ... but once the interval has passed, the next touch writes
    clock.advance(2)
    User(session_id=user.session_id, touch=True)
    assert last_active(user) > 1e9


def test_touch_once_per_object(db, user, clock):
    cache.clear_all()
    u = User(session_id=user.session_id, touch=True)
    set_last_active(user, 3.0)
    u.touch()
    u.touch()
    assert last_active(user) == 3.0


def test_touch_force(db, user, clock):
    cache.clear_all()
    u = User(session_id=user.session_id, touch=True)
    set_last_active(user, 3.0)
    u.touch(force=True)
    assert last_active(user) > 1e9


def test_touch_users_are_independent(db, user, user2, clock):
    cache.clear_all()
    User(session_id=user.session_id, touch=True)
    set_last_active(user2, 4.0)
    User(session_id=user2.session_id, touch=True)
    assert last_active(user2) > 1e9


def test_touch_new_user_not_rewritten(db, clock):
    # A just auto-vivified user is not touched again (the insert set last_active already):
    sid = 'bd' + '12' * 32
    u = User(session_id=sid, touch=True)
    set_last_active(u, 5.0)
    User(session_id=sid, touch=True)
    assert last_active(u) == 5.0


def test_touch_interval_zero_always_writes(db, user, clock, monkeypatch):
    monkeypatch.setattr(config, 'ACTIVITY_WRITE_INTERVAL', 0)
    cache.clear_all()
    for i in range(3):
        set_last_active(user, 6.0)
        User(session_id=user.session_id, touch=True)
        assert last_active(user) > 1e9


def test_room_activity_throttled(db, user, room, room2, clock):
    cache.clear_all()
    assert room_last_active(user, room) is None

    user.update_room_activity(room)
    first = room_last_active(user, room)
    assert first > 1e9

    # Within the interval: no write
    query('UPDATE room_users SET last_active = 7.0 WHERE "user" = :u', u=user.id)
    clock.advance(config.ACTIVITY_WRITE_INTERVAL - 1)
    user.update_room_activity(room)
    assert room_last_active(user, room) == 7.0

    # A different room is tracked independently, and does get written:
    user.update_room_activity(room2)
    assert room_last_active(user, room2) > 1e9

    # Once the interval is up it is written again:
    clock.advance(2)
    user.update_room_activity(room)
    assert room_last_active(user, room) > 1e9


def test_room_activity_users_independent(db, user, user2, room, clock):
    cache.clear_all()
    user.update_room_activity(room)
    user2.update_room_activity(room)
    assert room_last_active(user, room) > 1e9
    assert room_last_active(user2, room) > 1e9


def test_room_activity_interval_zero_always_writes(db, user, room, clock, monkeypatch):
    monkeypatch.setattr(config, 'ACTIVITY_WRITE_INTERVAL', 0)
    user.update_room_activity(room)
    for i in range(3):
        query('UPDATE room_users SET last_active = 8.0 WHERE "user" = :u', u=user.id)
        user.update_room_activity(room)
        assert room_last_active(user, room) > 1e9


def test_active_users_counts_unaffected(db, user, user2, room, clock):
    """The active user count is in days, so a minute of throttling must not change it"""
    cache.clear_all()
    for u in (user, user2):
        u.update_room_activity(room)
        clock.advance(10)
        u.update_room_activity(room)  # skipped
    assert room.active_users_last(60) == 2
