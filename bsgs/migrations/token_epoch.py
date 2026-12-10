import logging
from .exc import DatabaseUpgradeRequired


def migrate(conn, *, check_only):
    """
    Adds the legacy_token_epochs table used to revoke legacy auth tokens (see bsgs.legacy_token).
    Purely additive: older code ignores the table.
    """

    from .. import db

    if 'legacy_token_epochs' in db.metadata.tables:
        return False

    logging.warning("DB migration: adding legacy_token_epochs table")
    if check_only:
        raise DatabaseUpgradeRequired("Add legacy_token_epochs table")

    if db.engine.name == "sqlite":
        conn.execute(
            """
CREATE TABLE legacy_token_epochs (
    user INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    room INTEGER NOT NULL REFERENCES rooms(id) ON DELETE CASCADE,
    epoch INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY(user, room)
)
"""
        )
    else:
        conn.execute(
            """
CREATE TABLE legacy_token_epochs (
    "user" BIGINT NOT NULL REFERENCES users ON DELETE CASCADE,
    room BIGINT NOT NULL REFERENCES rooms ON DELETE CASCADE,
    epoch BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY("user", room)
)
"""
        )

    return True
