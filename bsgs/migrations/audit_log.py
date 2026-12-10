import logging
from .exc import DatabaseUpgradeRequired

# Tables for the hash-chained moderation audit log (see bsgs/audit.py).  This migration only adds
# tables, so older BSGS versions keep working on an upgraded database (they simply ignore them).
#
# Keep these in sync with the corresponding blocks at the end of schema.sqlite / schema.pgsql.

GENESIS = "0" * 64

SQLITE = [
    """
CREATE TABLE admin_audit_log (
    id INTEGER NOT NULL PRIMARY KEY, /* contiguous from 1; assigned from admin_audit_head.seq */
    at FLOAT NOT NULL,
    actor INTEGER, /* users.id; no foreign keys: entries outlive what they reference */
    actor_session_id TEXT,
    source TEXT NOT NULL, /* app, cli, or system */
    action TEXT NOT NULL,
    room INTEGER,
    room_token TEXT,
    target INTEGER,
    target_session_id TEXT,
    details TEXT NOT NULL, /* json */
    prev_hash TEXT NOT NULL,
    hash TEXT NOT NULL
)""",
    "CREATE INDEX admin_audit_log_room ON admin_audit_log(room, id)",
    "CREATE INDEX admin_audit_log_action ON admin_audit_log(action)",
    """
CREATE TRIGGER admin_audit_log_no_update BEFORE UPDATE ON admin_audit_log
BEGIN
    SELECT RAISE(ABORT, 'admin_audit_log is append-only');
END""",
    """
CREATE TRIGGER admin_audit_log_no_delete BEFORE DELETE ON admin_audit_log
BEGIN
    SELECT RAISE(ABORT, 'admin_audit_log is append-only');
END""",
    """
CREATE TABLE admin_audit_head (
    id INTEGER NOT NULL PRIMARY KEY CHECK(id = 0),
    seq INTEGER NOT NULL,
    hash TEXT NOT NULL
)""",
    f"INSERT INTO admin_audit_head (id, seq, hash) VALUES (0, 0, '{GENESIS}')",
]

PGSQL = [
    """
CREATE TABLE admin_audit_log (
    id BIGINT NOT NULL PRIMARY KEY,
    at FLOAT NOT NULL,
    actor BIGINT,
    actor_session_id TEXT,
    source TEXT NOT NULL,
    action TEXT NOT NULL,
    room BIGINT,
    room_token TEXT,
    target BIGINT,
    target_session_id TEXT,
    details TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    hash TEXT NOT NULL
)""",
    "CREATE INDEX admin_audit_log_room ON admin_audit_log(room, id)",
    "CREATE INDEX admin_audit_log_action ON admin_audit_log(action)",
    """
CREATE OR REPLACE FUNCTION trigger_admin_audit_log_append_only()
RETURNS TRIGGER LANGUAGE PLPGSQL AS $$BEGIN
    RAISE EXCEPTION 'admin_audit_log is append-only';
END;$$""",
    """
CREATE TRIGGER admin_audit_log_append_only BEFORE UPDATE OR DELETE ON admin_audit_log
FOR EACH ROW EXECUTE PROCEDURE trigger_admin_audit_log_append_only()""",
    """
CREATE TRIGGER admin_audit_log_no_truncate BEFORE TRUNCATE ON admin_audit_log
FOR EACH STATEMENT EXECUTE PROCEDURE trigger_admin_audit_log_append_only()""",
    """
CREATE TABLE admin_audit_head (
    id INTEGER NOT NULL PRIMARY KEY CHECK(id = 0),
    seq BIGINT NOT NULL,
    hash TEXT NOT NULL
)""",
    f"INSERT INTO admin_audit_head (id, seq, hash) VALUES (0, 0, '{GENESIS}')",
]


def migrate(conn, *, check_only):
    """Add the hash-chained audit log tables."""

    from .. import db

    # admin_audit_head is created last, so its presence means the whole (transactional) migration
    # was applied.
    if 'admin_audit_head' in db.metadata.tables:
        return False

    logging.warning("DB migration: adding audit log tables")
    if check_only:
        raise DatabaseUpgradeRequired("Add audit log tables")

    for stmt in SQLITE if db.engine.name == 'sqlite' else PGSQL:
        conn.execute(stmt)

    return True
