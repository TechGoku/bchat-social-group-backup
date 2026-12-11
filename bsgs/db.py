from . import config
from . import crypto
from .postfork import postfork
import os
import logging
import importlib.resources
import sqlalchemy
from sqlalchemy.sql.expression import bindparam

HAVE_FILE_ID_HACKS = False
# roomid => (max, offset).  Max is the highest message id that was in the old table; offset is the
# value we add to ids <= that max to calculate the new database message id.
ROOM_IMPORT_HACKS = {}


def get_conn():
    """Gets a connection from the database engine connection pool.  This is not intended to be used
    by flask endpoints: they should use web.appdb instead (which calls this upon first use)."""
    return engine.connect()


def query(query, *, dbconn=None, bind_expanding=None, **params):
    """Executes a query containing :param style placeholders (regardless of the actual underlying
    database placeholder style), binding them using the given params keyword arguments.

    Note that, if the query contains a literal : it must be escaped as \\:

    For example:

        rows = db.query(
            "SELECT * FROM table1 WHERE name = :name AND age >= :age",
            name="Joe",
            age=25)

    See sqlalchemy.text for details.

    bind_expanding can be passed a sequence of bind names that are "expanding" to a tuple, most
    commonly used to bind and expand the RHS of a `x IN :x` clause.

    Can execute on a specific connection by passing it as dbconn; if omitted, uses web.appdb.  (Note
    that dbconn *cannot* be used as a placeholder bind name).
    """

    if dbconn is None:
        from . import web

        dbconn = web.appdb

    q = sqlalchemy.text(query)

    if bind_expanding:
        q = q.bindparams(*(bindparam(c, expanding=True) for c in bind_expanding))

    return dbconn.execute(q, **params)


# Begins a (potentially nested) transaction.  Takes an optional connection; if omitted uses
# web.appdb.
def transaction(dbconn=None):
    if dbconn is None:
        from . import web

        dbconn = web.appdb
    return dbconn.begin_nested()


have_returning = True


def insert_and_get_pk(insert, _pk, *, dbconn=None, **params):
    """
    Performs an insert and returns the value of the primary key by appending a RETURNING clause, if
    supported, and otherwise falling back to using .lastrowid.

    Takes the query, primary key column name, and any parameters to bind

    Can optionally take the database connection by passing as a dbconn parameter (note that you may
    not use "dbconn" as a bind parameter).  If omitted uses web.appdb.
    """

    if have_returning:
        insert += f" RETURNING {_pk}"

    result = query(insert, dbconn=dbconn, **params)
    if have_returning:
        return result.first()[0]
    return result.lastrowid


def insert_and_get_row(insert, _table, _pk, *, dbconn=None, **params):
    """
    Performs an insert and returned the row by appending a `RETURNING *` clause, if supported, and
    otherwise fetching the row immediately after the insertion.

    Takes the query, table name, and primary key column name (the latter two are needed for the
    SELECT query when the db doesn't support RETURNING), and any parameters to bind.

    Can optionally take the database connection by passing as a dbconn parameter (note that you may
    not use "dbconn" as a bind parameter).  If omitted uses web.appdb.
    """

    if have_returning:
        insert += " RETURNING *"
        return query(insert, dbconn=dbconn, **params).first()

    with transaction(dbconn):
        pkval = insert_and_get_pk(insert, _pk, dbconn=dbconn, **params)
        return query(f"SELECT * FROM {_table} WHERE {_pk} = :pk", pk=pkval).first()


def database_init(create=None, upgrade=True):
    """
    Perform database initialization: constructs the schema, if necessary, and performs any required
    migrations.  This does so using its *own* database connection, and is intended to be called
    during initialization *before* forking happens during uwsgi startup.

    create -- if True then we require that the database tables not already exist and raise an error
    if they do; if False then we raise an error if the database looks empty.  If None/unspecified
    then we will automatically create tables if required.

    upgrade -- if True (or omitted) then we allow database upgrades to run, if False then we throw
    an exception if any database upgrade is required.

    Returns true if database creation or upgrades were performed.
    """

    global engine, metadata

    metadata.clear()
    metadata.reflect(bind=engine, views=True)

    conn = get_conn()

    created, migrated = False, False
    if 'messages' not in metadata.tables:
        if create is not None and not create:
            raise RuntimeError(
                "Empty database connection and database initialization disabled; aborting"
            )

        logging.warning("No database detected; creating new database schema")
        if engine.name == "sqlite":
            conn.connection.executescript(importlib.resources.read_text('bsgs', 'schema.sqlite'))
        elif engine.name == "postgresql":
            cur = conn.connection.cursor()
            cur.execute(importlib.resources.read_text('bsgs', 'schema.pgsql'))
            cur.close()
        else:
            err = f"Don't know how to create the database for {engine.name}"
            logging.critical(err)
            raise RuntimeError(err)

        created = True
        metadata.clear()
        metadata.reflect(bind=engine, views=True)

        if 'messages' not in metadata.tables:
            msg = (
                "Critical error: SQL schema creation failed; "
                f"tables: {', '.join(metadata.tables.keys())}"
            )
            logging.critical(msg)
            raise RuntimeError(msg)
    elif create:
        raise RuntimeError("Unable to initialize database: tables already exist")

    from . import migrations

    migrated = migrations.migrate(conn, check_only=not upgrade and not created)
    if migrated:
        metadata.clear()
        metadata.reflect(bind=engine, views=True)

    # Make sure the system admin users exists
    create_admin_user(conn)

    check_needs_blinding(conn)

    return created or migrated


def create_admin_user(dbconn):
    """
    We create a dummy user (with id 0) for system tasks such as changing moderators from
    command-line, and give it the server's x25519 pubkey (with ff prepended, *not* bd) as a fake
    default session_id.
    """
    query(
        """
        INSERT INTO users (id, session_id, moderator, admin, visible_mod)
            VALUES (0, :sid, TRUE, TRUE, FALSE)
        ON CONFLICT (id) DO UPDATE
            SET session_id = :sid, moderator = TRUE, admin = TRUE, visible_mod = FALSE
        """,
        sid="ff" + crypto.server_pubkey_hex,
        dbconn=dbconn,
    )


def check_needs_blinding(dbconn):
    if not config.REQUIRE_BLIND_KEYS:
        return

    with transaction(dbconn):
        for uid, sid in query(
            """
            SELECT id, session_id FROM users WHERE id IN (
                SELECT "user" FROM user_permission_overrides
                UNION
                SELECT "user" FROM user_permission_futures
                UNION
                SELECT "user" FROM user_ban_futures
                UNION
                SELECT id FROM users WHERE session_id LIKE 'bd%' AND (admin OR moderator OR banned)
                EXCEPT
                SELECT "user" FROM needs_blinding
            )
            """,
            dbconn=dbconn,
        ):
            pos_derived = crypto.compute_blinded_abs_id(sid)
            query(
                'INSERT INTO needs_blinding (blinded_abs, "user") VALUES (:blinded, :uid)',
                blinded=pos_derived,
                uid=uid,
                dbconn=dbconn,
            )


engine, engine_initial_pid, metadata = None, None, None


def init_engine(*args, **kwargs):
    """
    Initializes db.engine.  This is called automatically during import of this submodule when
    running as a uwsgi app, but needs to be called manually otherwise before any database-using code
    is invoked.

    This can also be called to reinitialize db.engine, but that usage should be confined to the test
    suite.

    Keyword arguments:
    bsgs_preinit - a callable to invoke after setting up `engine` but before calling
    `database_init()`.
    bsgs_skip_init - optional boolean; if specified and True then database_init() will not be
    called; the caller must call it manually before any other database functions are used.
    """
    global engine, engine_initial_pid, metadata, have_returning

    if engine is not None:
        engine.dispose()

    skip_init = kwargs.pop('bsgs_skip_init', False)
    preinit = kwargs.pop('bsgs_preinit', None)

    if not len(args) and not len(kwargs):
        if config.DB_URL == 'defer-init':
            return
        args = (config.DB_URL,)

    from . import cache

    # Cached values are keyed by database ids, which mean nothing in a different database.
    cache.clear_all()

    exec_opts_args = {}
    sqlite_file = False
    if args[0].startswith('postgresql'):
        exec_opts_args['isolation_level'] = 'READ COMMITTED'
    else:
        # SQLite's Python code is seriously broken, so we have to force off autocommit mode and turn
        # on driver-level autocommit (which we do below).
        exec_opts_args['autocommit'] = False

        sqlite_file = (
            args[0].startswith('sqlite:///')
            and args[0] != 'sqlite:///:memory:'
            and 'mode=memory' not in args[0]
            and 'creator' not in kwargs
        )
        if sqlite_file and 'poolclass' not in kwargs:
            # SQLAlchemy < 2.0 defaults to NullPool for sqlite files, which opens (and has sqlite
            # parse the whole schema for) a new connection on every request.  Pool them instead;
            # the pool hands each connection to one thread at a time, so the same-thread check is
            # unnecessary.
            kwargs['poolclass'] = sqlalchemy.pool.QueuePool
            kwargs.setdefault('pool_size', 8)
            kwargs.setdefault('max_overflow', 16)
            kwargs['connect_args'] = {'check_same_thread': False, **kwargs.get('connect_args', {})}

    engine = sqlalchemy.create_engine(*args, **kwargs).execution_options(**exec_opts_args)
    engine_initial_pid = os.getpid()
    metadata = sqlalchemy.MetaData()

    if engine.name == "sqlite":
        import sqlite3

        if sqlite3.sqlite_version_info < (3, 25, 0):
            raise RuntimeError(
                f"SQLite3 library version {'.'.join(sqlite3.sqlite_version_info)} "
                "is too old for pybsgs (3.25.0+ required)!"
            )

        have_returning = sqlite3.sqlite_version_info >= (3, 35, 0)

        @sqlalchemy.event.listens_for(engine, "connect")
        def sqlite_fix_connect(dbapi_connection, connection_record):
            # disable pysqlite's emitting of the BEGIN statement entirely.
            # also stops it from emitting COMMIT before any DDL.
            dbapi_connection.isolation_level = None
            # Enforce foreign keys.  It is very sad that this is not default.
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            # Per-connection tuning (none of these change query results):
            # - wait for a competing writer instead of failing with "database is locked"
            # - 16MB page cache, temp tables in memory, memory-mapped reads
            cursor.execute("PRAGMA busy_timeout=5000")
            cursor.execute("PRAGMA cache_size=-16000")
            cursor.execute("PRAGMA temp_store=MEMORY")
            cursor.execute("PRAGMA mmap_size=268435456")
            # In WAL mode `synchronous=NORMAL` skips the fsync on every commit (a crash can lose
            # the last few commits but cannot corrupt the database).  Outside WAL mode it is not
            # crash safe, so leave the default there.
            if cursor.execute("PRAGMA journal_mode").fetchone()[0].lower() == 'wal':
                cursor.execute(f"PRAGMA synchronous={config.SQLITE_SYNCHRONOUS.upper()}")
            cursor.close()

        @sqlalchemy.event.listens_for(engine, "begin")
        def do_begin(conn):
            # emit our own BEGIN
            conn.execute("BEGIN IMMEDIATE")

        if sqlite_file:
            # New databases are created in WAL mode by schema.sqlite, but databases created some
            # other way (e.g. by an old import) may still be in rollback-journal mode, where readers
            # and the writer block each other.  The setting is persistent, so this is a no-op after
            # the first start.
            raw = engine.raw_connection()
            try:
                cur = raw.cursor()
                mode = cur.execute("PRAGMA journal_mode").fetchone()[0].lower()
                if mode != 'wal':
                    mode = cur.execute("PRAGMA journal_mode=WAL").fetchone()[0].lower()
                    logging.warning(f"Switched sqlite database to WAL journal mode (now: {mode})")
                    if mode == 'wal':
                        cur.execute(f"PRAGMA synchronous={config.SQLITE_SYNCHRONOUS.upper()}")
                cur.close()
            finally:
                raw.close()

    else:
        have_returning = True

        # rooms.token is a 'citext' (case-insensitive text), which sqlalchemy doesn't recognize out
        # of the box.  Map it to a plain TEXT which is good enough for what we need (if we actually
        # needed to generate this wouldn't suffice: we'd have to use something like the
        # sqlalchemy-citext module).
        from sqlalchemy.dialects.postgresql.base import ischema_names

        if 'citext' not in ischema_names:
            ischema_names['citext'] = ischema_names['text']

    if preinit:
        preinit()

    if not skip_init:
        database_init()


if config.RUNNING_AS_APP:
    init_engine()


@postfork
def reset_db_postfork():
    """Clear any connections from the engine after forking because they aren't shareable."""
    if engine is None or os.getpid() == engine_initial_pid:
        return
    engine.dispose()
