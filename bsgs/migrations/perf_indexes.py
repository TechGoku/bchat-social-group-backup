import logging
from .exc import DatabaseUpgradeRequired

# Indexes for hot queries; see docs/performance.md.  These are also in schema.sqlite/schema.pgsql
# (for new databases), and everything here is additive.
INDEXES = {
    # The deletions part of a legacy poll, `WHERE room = ? AND data IS NULL ORDER BY seqno`: without
    # this it walks every message of the room (deleted or not) until it finds enough deletions.
    'messages_deleted': "CREATE INDEX IF NOT EXISTS messages_deleted ON messages(room, seqno) "
    "WHERE data IS NULL",
    # The global moderators part of the room_moderators view (`FROM users ... WHERE moderator`):
    # without this it scans the whole users table for every room's moderator list.
    'users_moderator': "CREATE INDEX IF NOT EXISTS users_moderator ON users(id) WHERE moderator",
    # Outbox polling, `SELECT ... FROM inbox WHERE sender = ?`, which had no index at all.
    'inbox_sender': "CREATE INDEX IF NOT EXISTS inbox_sender ON inbox(sender)",
}


def migrate(conn, *, check_only):
    """Adds the indexes above if they are missing."""

    from .. import db

    if db.engine.name == "sqlite":
        existing = conn.execute("SELECT name FROM sqlite_master WHERE type = 'index'")
    else:
        existing = conn.execute(
            "SELECT indexname FROM pg_indexes WHERE schemaname = current_schema()"
        )
    existing = {row[0] for row in existing}

    missing = [name for name in INDEXES if name not in existing]
    if not missing:
        return False

    logging.warning(f"DB migration: adding indexes {', '.join(missing)}")
    if check_only:
        raise DatabaseUpgradeRequired(f"Add indexes {', '.join(missing)}")

    for name in missing:
        conn.execute(INDEXES[name])

    return True
