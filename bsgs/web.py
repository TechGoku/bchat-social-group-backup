import flask
from werkzeug.local import LocalProxy
from . import config
from .log_filter import AbbreviateIdsFilter
import coloredlogs

app = flask.Flask(__name__, template_folder=config.TEMPLATE_PATH, static_folder=config.STATIC_PATH)
coloredlogs.install(milliseconds=True, isatty=True, logger=app.logger, level=config.LOG_LEVEL)
# Never write full bchat ids or auth tokens to the log at INFO or above.
app.logger.addFilter(AbbreviateIdsFilter())

# Refuse oversized request bodies with a 413 before they are read into memory (the server is often
# directly reachable over HTTP, not only via onion requests).
app.config['MAX_CONTENT_LENGTH'] = config.max_request_size()

# Monkey-patch app.get/post/etc. for Flask <2 compatibility; this has to be before the imports,
# below, because they depend on this existing.
if not hasattr(flask.Flask, 'post'):

    def _add_route_shortcut(on, name):
        def meth(self, rule: str, **options):
            return self.route(rule, methods=[name.upper()], **options)

        setattr(on, name, meth)

    for method in ('get', 'post', 'put', 'delete', 'patch'):
        _add_route_shortcut(flask.Flask, method)
        _add_route_shortcut(flask.Blueprint, method)


def get_db_conn():
    if 'conn' not in flask.g:
        from . import db

        flask.g.conn = db.get_conn()

    return flask.g.conn


@app.teardown_appcontext
def teardown_db_conn(exception):
    conn = flask.g.pop('conn', None)

    if conn is not None:
        conn.close()


# An application-context, lazily evaluated database connection.  (Note that in some contexts, such
# as __main__.py, we may have replaced this with a non-lazy, actual current connection).
appdb = LocalProxy(get_db_conn)


from . import routes
from . import cleanup
