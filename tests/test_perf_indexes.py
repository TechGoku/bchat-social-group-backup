import pytest

from bsgs import migrations
from bsgs.db import query
from bsgs.migrations import perf_indexes
from bsgs.migrations.exc import DatabaseUpgradeRequired


def index_names(db):
    if db.engine.name == 'sqlite':
        rows = query("SELECT name FROM sqlite_master WHERE type = 'index'")
    else:
        rows = query("SELECT indexname FROM pg_indexes WHERE schemaname = current_schema()")
    return {r[0] for r in rows}


def drop_indexes(db):
    for name in perf_indexes.INDEXES:
        query(f"DROP INDEX {name}")


def test_new_databases_have_the_indexes(db):
    assert set(perf_indexes.INDEXES) <= index_names(db)


def test_migration_is_a_noop_when_indexes_exist(db):
    conn = db.get_conn()
    assert perf_indexes.migrate(conn, check_only=True) is False
    assert perf_indexes.migrate(conn, check_only=False) is False


def test_migration_adds_missing_indexes_once(db):
    drop_indexes(db)
    assert not set(perf_indexes.INDEXES) & index_names(db)

    conn = db.get_conn()
    with pytest.raises(DatabaseUpgradeRequired):
        perf_indexes.migrate(conn, check_only=True)
    assert not set(perf_indexes.INDEXES) & index_names(db)  # check_only doesn't change anything

    assert db.database_init() is True  # the real startup path, which runs all migrations
    assert set(perf_indexes.INDEXES) <= index_names(db)
    assert db.database_init() is False  # and only once
    assert migrations.migrate(db.get_conn(), check_only=True) is False


def test_migration_adds_only_the_missing_ones(db):
    query("DROP INDEX users_moderator")
    assert db.database_init() is True
    assert set(perf_indexes.INDEXES) <= index_names(db)


def test_results_do_not_depend_on_the_indexes(db, room, user, mod, no_rate_limit):
    from bsgs.model.room import Room, get_deletions_deprecated
    from util import pad64

    ids = [room.add_post(user, f"d{i}".encode(), pad64(f"s{i}"))['id'] for i in range(1, 6)]
    room.delete_posts([ids[0], ids[3]], mod)

    def collect():
        r = Room(token=room.token)
        return (
            [get_deletions_deprecated(r, since) for since in (None, 0, 1, 6, 7, 100)],
            r.get_mods(None),
            r.get_mods(mod),
        )

    with_indexes = collect()
    drop_indexes(db)
    assert collect() == with_indexes


@pytest.mark.parametrize(
    "sql, index",
    [
        (
            "SELECT id, seqno FROM messages WHERE room = 1 AND data IS NULL "
            "ORDER BY seqno DESC LIMIT 256",
            'messages_deleted',
        ),
        (
            "SELECT id, seqno FROM messages WHERE room = 1 AND seqno > 5 AND data IS NULL "
            "ORDER BY seqno ASC LIMIT 256",
            'messages_deleted',
        ),
        ("SELECT session_id FROM room_moderators WHERE room = 1", 'users_moderator'),
        ("SELECT * FROM inbox WHERE sender = 1 ORDER BY id", 'inbox_sender'),
    ],
)
def test_queries_use_the_indexes(db, sql, index):
    if db.engine.name != 'sqlite':
        pytest.skip("query plans are only checked on sqlite")
    plan = ' | '.join(row[3] for row in query("EXPLAIN QUERY PLAN " + sql))
    assert index in plan
