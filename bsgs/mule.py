import time
import traceback

from .web import app
from . import cleanup

# This is the uwsgi "mule" that handles things not related to serving HTTP requests, which is
# currently just the periodic cleanup jobs (e.g. deleting expired files and messages).


def run():
    app.logger.info("Mule started.")

    next_run = time.monotonic() + cleanup.INTERVAL
    while True:
        time.sleep(max(0.0, next_run - time.monotonic()))

        # Whatever happens in a cleanup run, the mule has to keep going.
        try:
            cleanup.cleanup()
        except Exception:
            app.logger.error(
                "Periodic cleanup raised an exception:\n{}".format(traceback.format_exc())
            )

        # Run every INTERVAL seconds, but if a run took longer than that, don't try to catch up.
        next_run = max(next_run + cleanup.INTERVAL, time.monotonic())
