import time

import pytest

from bsgs import cache, config
from bsgs.db import insert_and_get_pk, query
from bsgs.model.room import Room, get_deletions_deprecated
from bsgs.model.user import SystemUser
from perf_util import statements
from util import pad64

# The poll cache must never change what a poll returns, so most of these tests compare what the
# model returns with the cache on against what it returns with the cache off, or against what the
# database really contains.


def fresh(room):
    """A freshly loaded Room, like each request gets"""
    return Room(token=room.token)


def post(room, user, n, **kwargs):
    return room.add_post(user, f"data {n}".encode(), pad64(f"sig {n}"), **kwargs)


def insert_raw_message(room, user, *, filtered=False):
    """Inserts a message behind the model's back (as if by another process, or a database tool)"""
    # insert_and_get_pk uses RETURNING: .lastrowid is meaningless (0) under psycopg2/PostgreSQL.
    return insert_and_get_pk(
        """
        INSERT INTO messages (room, "user", data, data_size, signature, filtered)
        VALUES (:r, :u, :d, 3, :s, :f)
        """,
        "id",
        r=room.id,
        u=user.id,
        d=b'raw',
        s=b'\0' * 64,
        f=filtered,
    )


@pytest.fixture
def busy_room(room, user, user2, mod, no_rate_limit):
    """
    A room with a bit of everything: normal posts, a whisper to `user`, a mods-only whisper, a
    filtered message, an edit, and a deletion.
    """
    m1 = post(room, user, 1)
    post(room, mod, 2, whisper_to=user)
    post(room, mod, 3, whisper_mods=True)
    post(room, user2, 4)
    insert_raw_message(room, user2, filtered=True)
    m6 = post(room, user, 6)
    post(room, mod, 7, whisper_to=user2)
    room.delete_posts([m1['id']], mod)
    room.edit_post(user, m6['id'], b"edited", pad64("sig edited"))
    post(room, user2, 8)
    return room


def test_results_identical_with_cache_on_and_off(busy_room, user, user2, mod, monkeypatch):
    room = busy_room
    viewers = (None, user, user2, mod)

    def collect():
        out = {}
        r = fresh(room)
        max_id = query("SELECT MAX(id) FROM messages WHERE room = :r", r=room.id).first()[0]
        for i, viewer in enumerate(viewers):
            for after in range(0, max_id + 3):
                out['after', i, after] = r.get_messages_for(viewer, after=after)
            for seq in range(0, r.message_sequence + 3):
                out['seq', i, seq] = r.get_messages_for(viewer, sequence=seq)
            out['recent', i] = r.get_messages_for(viewer, recent=True)
        for since in [None, 0] + list(range(1, r.message_sequence + 3)):
            out['del', since] = get_deletions_deprecated(r, since)
        return out

    monkeypatch.setattr(config, 'POLL_CACHE', False)
    cache.clear_all()
    expected = collect()

    monkeypatch.setattr(config, 'POLL_CACHE', True)
    cache.clear_all()
    cold = collect()
    warm = collect()  # now with everything cached

    assert cold == expected
    assert warm == expected
    # (make sure the comparison isn't vacuous)
    assert any(v for k, v in expected.items() if k[0] == 'after')
    assert any(v for k, v in expected.items() if k[0] == 'del')


def test_nothing_new_skips_the_message_query(db, room, user, no_rate_limit):
    last = post(room, user, 1)['id']
    seq = fresh(room).message_sequence

    with statements(db) as sql:
        assert fresh(room).get_messages_for(user, after=last) == []
        assert fresh(room).get_messages_for(user, sequence=seq) == []
        assert get_deletions_deprecated(fresh(room), 0) == []
    # Computing the state takes one statement, once; the rest is answered from it
    assert len([s for s in sql if 'message_details' in s]) == 0
    assert len([s for s in sql if 'MAX(id)' in s]) == 1

    with statements(db) as sql:
        assert fresh(room).get_messages_for(user, after=last) == []
        assert fresh(room).get_messages_for(user, sequence=seq) == []
        assert get_deletions_deprecated(fresh(room), 0) == []
    assert not [s for s in sql if 'message_details' in s or 'MAX(id)' in s or 'FROM messages' in s]


def test_disabled_always_queries(db, room, user, no_rate_limit, monkeypatch):
    monkeypatch.setattr(config, 'POLL_CACHE', False)
    last = post(room, user, 1)['id']
    with statements(db) as sql:
        assert fresh(room).get_messages_for(user, after=last) == []
        assert get_deletions_deprecated(fresh(room), 5) == []
    assert len([s for s in sql if 'message_details' in s]) == 1
    assert len([s for s in sql if 'FROM messages' in s and 'data IS NULL' in s]) == 1
    assert not [s for s in sql if 'MAX(id)' in s]


def test_new_post_seen_by_fresh_room_without_hooks(db, room, user, user2, no_rate_limit):
    """A post made by another process (so: no in-process invalidation) shows up immediately"""
    last = post(room, user, 1)['id']
    seq = fresh(room).message_sequence
    assert fresh(room).get_messages_for(user, after=last) == []  # caches the state

    new_id = insert_raw_message(room, user2)

    got = fresh(room).get_messages_for(user, after=last)
    assert [m['id'] for m in got] == [new_id]
    got = fresh(room).get_messages_for(user, sequence=seq)
    assert [m['id'] for m in got] == [new_id]


def test_new_deletion_seen_by_fresh_room_without_hooks(db, room, user, no_rate_limit):
    ids = [post(room, user, i)['id'] for i in range(1, 4)]
    since = fresh(room).message_sequence
    assert get_deletions_deprecated(fresh(room), since) == []  # caches the state

    query("DELETE FROM message_details WHERE id = :m", m=ids[1])  # no hooks involved

    r = fresh(room)
    assert get_deletions_deprecated(r, since) == [{'deleted_message_id': ids[1], 'id': since + 1}]
    assert get_deletions_deprecated(r, since + 1) == []
    assert [m['id'] for m in r.get_messages_for(user, sequence=since)] == [ids[1]]


def test_edit_seen_by_fresh_room_without_hooks(db, room, user, no_rate_limit):
    mid = post(room, user, 1)['id']
    seq = fresh(room).message_sequence
    assert fresh(room).get_messages_for(user, sequence=seq) == []

    query("UPDATE messages SET data = :d WHERE id = :m", d=b'edited', m=mid)

    got = fresh(room).get_messages_for(user, sequence=seq)
    assert [m['id'] for m in got] == [mid]
    assert got[0]['edited']
    # A cursor by message id doesn't see edits (as before):
    assert fresh(room).get_messages_for(user, after=mid) == []


def test_long_lived_room_sees_own_posts(db, room, user, user2, no_rate_limit):
    """The Room objects of the test suite live across writes; the in-process hooks cover that"""
    first = post(room, user, 1)['id']
    seq = fresh(room).message_sequence  # (room.message_sequence itself is stale by now)
    assert room.get_messages_for(user, after=first) == []
    assert room.get_messages_for(user, sequence=seq) == []

    second = post(room, user2, 2)['id']  # `room` still has the old message_sequence
    assert [m['id'] for m in room.get_messages_for(user, after=first)] == [second]
    assert [m['id'] for m in room.get_messages_for(user, sequence=seq)] == [second]


def test_long_lived_room_sees_own_edits_and_deletes(db, room, user, mod, no_rate_limit):
    m1, m2 = (post(room, user, i)['id'] for i in (1, 2))
    seq = fresh(room).message_sequence
    assert room.get_messages_for(user, sequence=seq) == []
    assert get_deletions_deprecated(room, seq) == []

    room.edit_post(user, m1, b"edited", pad64("sig edited"))
    assert [m['id'] for m in room.get_messages_for(user, sequence=seq)] == [m1]

    seq += 1
    room.delete_posts([m2], mod)
    assert [m['id'] for m in room.get_messages_for(user, sequence=seq)] == [m2]
    assert get_deletions_deprecated(room, seq) == [{'deleted_message_id': m2, 'id': seq + 1}]

    seq += 1
    room.delete_all_posts(user, deleter=mod)
    assert [m['id'] for m in room.get_messages_for(user, sequence=seq)] == [m1]
    assert get_deletions_deprecated(room, seq) == [{'deleted_message_id': m1, 'id': seq + 1}]


def test_whispers_and_filtered_count_towards_the_state(db, room, user, user2, mod, no_rate_limit):
    """
    Whispers and filtered messages are invisible to most users, but they still need to move the
    state: a poll for someone else, which may have cached the state, must not hide them.
    """
    last = post(room, user, 1)['id']
    seq = fresh(room).message_sequence

    # Others poll first and cache the state at this point:
    assert fresh(room).get_messages_for(user2, after=last) == []
    assert fresh(room).get_messages_for(user2, sequence=seq) == []

    # Now a whisper to `user` (not user2) goes in, posted by another process:
    query(
        """
        INSERT INTO messages (room, "user", data, data_size, signature, whisper)
        VALUES (:r, :m, :d, 3, :s, :w)
        """,
        r=room.id,
        m=mod.id,
        d=b'psst',
        s=b'\0' * 64,
        w=user.id,
    )
    whisper_id = query("SELECT MAX(id) FROM messages").first()[0]

    assert fresh(room).get_messages_for(user2, after=last) == []
    assert fresh(room).get_messages_for(user2, sequence=seq) == []
    assert [m['id'] for m in fresh(room).get_messages_for(user, after=last)] == [whisper_id]
    assert [m['id'] for m in fresh(room).get_messages_for(user, sequence=seq)] == [whisper_id]
    assert [m['id'] for m in fresh(room).get_messages_for(user, recent=True)] == [whisper_id, last]

    # A filtered message is never shown to anyone, but must still produce a consistent answer:
    insert_raw_message(room, user2, filtered=True)
    for viewer in (None, user, user2, mod):
        assert [m['id'] for m in fresh(room).get_messages_for(viewer, after=whisper_id)] == []
        assert [m['id'] for m in fresh(room).get_messages_for(viewer, sequence=seq + 1)] == []


def test_deletion_of_whisper_counts(db, room, user, mod, no_rate_limit):
    w = post(room, mod, 1, whisper_to=user)['id']
    seq = fresh(room).message_sequence
    assert get_deletions_deprecated(fresh(room), seq) == []
    room.delete_posts([w], mod)
    assert get_deletions_deprecated(fresh(room), seq) == [{'deleted_message_id': w, 'id': seq + 1}]


def test_deletions_fast_path_cases(db, room, user, mod, no_rate_limit):
    ids = [post(room, user, i)['id'] for i in range(1, 5)]
    r = fresh(room)

    # No deletions at all:
    for since in (None, 0, 1, r.message_sequence, 10**6):
        assert get_deletions_deprecated(r, since) == []

    room.delete_posts([ids[0], ids[2]], mod)
    r = fresh(room)
    d1, d2 = r.message_sequence - 1, r.message_sequence
    expected = [{'deleted_message_id': ids[0], 'id': d1}, {'deleted_message_id': ids[2], 'id': d2}]
    assert get_deletions_deprecated(r, 0) == expected[::-1]  # no cursor: newest first
    assert get_deletions_deprecated(r, None) == expected[::-1]
    assert get_deletions_deprecated(r, 1) == expected
    assert get_deletions_deprecated(r, d1 - 1) == expected
    assert get_deletions_deprecated(r, d1) == expected[1:]
    assert get_deletions_deprecated(r, d2 - 1) == expected[1:]
    assert get_deletions_deprecated(r, d2) == []
    assert get_deletions_deprecated(r, d2 + 100) == []


def test_state_not_confused_by_other_rooms(db, room, room2, user, no_rate_limit):
    a = post(room, user, 1)['id']
    b = post(room2, user, 2)['id']
    c = post(room2, user, 3)['id']
    assert fresh(room).get_messages_for(user, after=a) == []
    assert [m['id'] for m in fresh(room2).get_messages_for(user, after=b)] == [c]
    assert fresh(room2).get_messages_for(user, after=c) == []
    assert [m['id'] for m in fresh(room).get_messages_for(user, after=a - 1)] == [a]


def test_recreated_room_with_same_id(db, room, room2, user, no_rate_limit):
    """If a room's database id is reused, state cached for the old room must not apply"""
    ids = [post(room, user, i)['id'] for i in range(1, 6)]
    for i in range(6, 11):
        post(room2, user, i)  # so that the new room's messages get higher ids than the old one's
    assert fresh(room).get_messages_for(user, after=ids[-1]) == []
    assert fresh(room).get_messages_for(user, sequence=5) == []
    assert get_deletions_deprecated(fresh(room), 0) == []

    # Delete the room behind the model's back (no cache hooks) and make a new one with the same id
    query("DELETE FROM rooms WHERE id = :r", r=room.id)
    time.sleep(0.01)  # `created` differs
    query("INSERT INTO rooms (id, token, name) VALUES (:r, 'again', 'Again')", r=room.id)
    new = Room(token='again')
    assert new.id == room.id
    new_ids = [insert_raw_message(new, user) for i in range(11, 16)]  # also without hooks
    assert fresh(new).message_sequence == 5  # the same message_sequence as the old room had

    # The cursor equals the old room's cached max id, which is lower than the new room's ids:
    got = fresh(new).get_messages_for(user, after=ids[-1])
    assert [m['id'] for m in got] == new_ids
    got = fresh(new).get_messages_for(user, sequence=0)
    assert [m['id'] for m in got] == new_ids


def test_room_delete_drops_cached_state(db, room, user, no_rate_limit):
    post(room, user, 1)
    fresh(room).get_messages_for(user, after=1)
    assert cache.room_poll_state.get(room.id, None) is not None
    room.delete()
    assert cache.room_poll_state.get(room.id, None) is None


def test_non_integer_cursors_are_not_shortcut(db, room, user, no_rate_limit):
    """Only real integers take the fast path; anything else goes to the database as before"""
    last = post(room, user, 1)['id']
    r = fresh(room)
    # None for both is an error, as ever
    with pytest.raises(RuntimeError):
        r.get_messages_for(user)
    # a True would compare as 1, so it must not be treated as an integer cursor
    assert r._nothing_newer(after=True) is False
    assert r._nothing_newer(sequence=True) is False
    assert r._nothing_newer(after=last) is True
    assert r._nothing_newer(after=last - 1) is False
    assert r._nothing_newer(after=None, sequence=None) is False


def test_import_hack_offsets_still_apply(db, room, user, no_rate_limit, monkeypatch):
    """Old message ids from an imported database are mapped before the fast path is consulted"""
    ids = [post(room, user, i)['id'] for i in range(1, 4)]
    assert fresh(room).get_messages_for(user, after=ids[-1]) == []  # warm the cache

    # Pretend ids <= 1000 are from the old database, offset such that old 1000 == ids[0].  The raw
    # cursor is far above the room's max id, but it means "after the first message".
    import bsgs.db

    monkeypatch.setattr(bsgs.db, 'ROOM_IMPORT_HACKS', {room.id: (1000, ids[0] - 1000)})
    got = fresh(room).get_messages_for(user, after=1000)
    assert [m['id'] for m in got] == ids[1:]
    got = fresh(room).get_messages_for(user, after=999)
    assert [m['id'] for m in got] == ids


def test_cache_cleared_on_engine_init(db, room, user, no_rate_limit):
    post(room, user, 1)
    fresh(room).get_messages_for(user, after=1)
    assert cache.room_poll_state.get(room.id, None) is not None
    db.init_engine(
        "sqlite://",
        creator=lambda: __import__('sqlite3').connect(
            'file:bsgs_cache_clear_test?mode=memory&cache=shared', uri=True
        ),
    )
    assert cache.room_poll_state.get(room.id, None) is None
