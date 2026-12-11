import logging
from .exc import DatabaseUpgradeRequired


def migrate(conn, *, check_only):
    """
    Adds the files(uploader, uploaded) index used by the per-user upload quota check.  Purely
    additive: older code ignores the index.
    """

    from .. import db

    if 'files_uploader' in {idx.name for idx in db.metadata.tables['files'].indexes}:
        return False

    logging.warning("DB migration: adding files_uploader index")
    if check_only:
        raise DatabaseUpgradeRequired("Add files_uploader index")

    conn.execute("CREATE INDEX IF NOT EXISTS files_uploader ON files(uploader, uploaded)")
    return True
