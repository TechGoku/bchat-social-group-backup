# OxenMQ used to live here: workers sent notifications about posted/edited/deleted messages to the
# uwsgi mule over it.  Those commands only ever logged, and the OxenMQ listener served nothing, so
# OxenMQ has been removed entirely; what remains is the (cheap) hook the callers use.

test_suite = False  # No longer used, but still set by conftest.py


def send_mule(command, *args, prefix="worker."):
    """
    Used to send a command to the mule from a worker.  The mule has nothing to do for any of these
    commands (it only runs the periodic database cleanup), so this just logs the call.
    """
    if prefix:
        command = prefix + command

    from .web import app  # Imported here to avoid circular import

    app.logger.debug(f"Not sending {command}{args} to the mule: it has no use for it")
