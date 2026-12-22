import configparser
import os
import re
import logging
import coloredlogs

logger = logging.getLogger("config")

# Set up colored logging; we come back to set the level once we know it
coloredlogs.install(milliseconds=True, isatty=True, logger=logger)

# Default config settings; most of these are configurable via config.ini (see it for details).
DB_URL = 'sqlite:///bsgs.db'
KEY_FILE = 'key_x25519'
URL_BASE = 'http://example.net'
HTTP_SHOW_INDEX = True
HTTP_SHOW_RECENT = True
OMQ_LISTEN = 'tcp://*:22028'  # Deprecated, unused
OMQ_INTERNAL = 'ipc://./omq.sock'  # Deprecated, unused
LOG_LEVEL = 'WARNING'
DM_EXPIRY = 15 * 86400.0  # Seconds, but specified in config file as days
UPLOAD_DEFAULT_EXPIRY = 15 * 86400.0  # Seconds (or None), but specified in config file as days
UPLOAD_FILENAME_MAX = 60
UPLOAD_FILENAME_KEEP_PREFIX = 40
UPLOAD_FILENAME_KEEP_SUFFIX = 17
UPLOAD_FILE_MAX_SIZE = 6_000_000
UPLOAD_FILENAME_BAD = re.compile(r"[^\w+\-.'()@\[\]]+")
ROOM_ACTIVE_PRUNE_THRESHOLD = 60 * 86400.0  # Seconds, but specified in config file as days
ROOM_DEFAULT_ACTIVE_THRESHOLD = 7 * 86400.0  # Seconds, but specified in config file as days
ACTIVITY_WRITE_INTERVAL = 60.0  # Seconds between a process's last-activity writes per user/room
POLL_CACHE = True  # Whether polls may skip queries when the room's message counter is unchanged
MODS_CACHE_TTL = 10.0  # Seconds; max staleness of room moderator lists (see docs/performance.md)
SQLITE_SYNCHRONOUS = 'normal'  # PRAGMA synchronous for sqlite databases in WAL mode
MESSAGE_HISTORY_PRUNE_THRESHOLD = 30 * 86400.0  # Seconds, but specified in config file as days
IMPORT_ADJUST_MS = 0
PROFANITY_FILTER = False
PROFANITY_SILENT = True
PROFANITY_CUSTOM = None
REQUIRE_BLIND_KEYS = False
TEMPLATE_PATH = 'templates'
STATIC_PATH = 'static'
UPLOAD_PATH = 'uploads'

# Security limits; see docs/security.md.  Defaults are chosen so that no real client can hit them.
MAX_REQUEST_SIZE = None  # Bytes; None = derived from UPLOAD_FILE_MAX_SIZE after loading the config
BATCH_MAX_REQUESTS = 200  # Max subrequests in one /batch or /sequence request
COMPACT_POLL_MAX_ROOMS = 256  # Max room requests in one legacy /compact_poll request
AUTH_WINDOW = 24 * 3600.0  # Seconds an X-BSGS-Timestamp may differ from the server time
LEGACY_TOKEN_EPOCH = 0  # Bump to revoke every legacy auth token at once
UPLOAD_QUOTA_WINDOW = 86400.0  # Seconds over which the per-user upload quota is counted
UPLOAD_QUOTA_COUNT = 500  # Max uploads per user per window (0 = unlimited)
UPLOAD_QUOTA_SIZE = 2_000_000_000  # Max bytes uploaded per user per window (0 = unlimited)

# Group administration API; see docs/admin-api.md.
ADMIN_CORS_ORIGINS = ()  # Browser origins allowed to call the API cross-origin; empty = none

# Will be true if we're running as a uwsgi app, false otherwise; used where we need to do things
# only in one case or another (e.g. database initialization only via app mode).
RUNNING_AS_APP = False
try:
    import uwsgi  # noqa: F401

    RUNNING_AS_APP = True
except ImportError:
    pass


def load_config():
    if 'BSGS_CONFIG' in os.environ:
        conf_ini = os.environ['BSGS_CONFIG']
        if conf_ini and not os.path.exists(conf_ini):
            raise RuntimeError(f"BSGS_CONFIG={conf_ini} specified, but path does not exist!")
    else:
        conf_ini = 'bsgs.ini'
        if not os.path.exists(conf_ini):
            logger.info("bsgs.ini does not exist; using all config defaults")
            conf_ini = None

    if not conf_ini:
        return

    logger.info(f"Loading config from {conf_ini}")
    cp = configparser.ConfigParser()
    cp.read(conf_ini)

    # Set log level up first (we'll set it again below, mainly to log it if we have debug logging
    # enabled).
    if 'log' in cp.sections() and 'level' in cp['log']:
        logger.setLevel(cp['log']['level'])

    def path_exists(path):
        return not path or os.path.exists(path)

    def val_or_none(v):
        return v or None

    def days_to_seconds(v):
        return float(v) * 86400.0

    def days_to_seconds_or_none(v):
        return days_to_seconds(v) if v else None

    truthy = ('y', 'yes', 'Y', 'Yes', 'true', 'True', 'on', 'On', '1')
    falsey = ('n', 'no', 'N', 'No', 'false', 'False', 'off', 'Off', '0')
    booly = truthy + falsey

    def bool_opt(name):
        return (name, lambda x: x in booly, lambda x: x in truthy)

    def is_non_negative_int(v):
        return re.fullmatch(r'[0-9]+', v.strip()) is not None

    def is_positive_int(v):
        return is_non_negative_int(v) and int(v) > 0

    def is_positive_number(v):
        try:
            return float(v) > 0
        except ValueError:
            return False

    def is_cors_origin_list(v):
        # Exact origins only (scheme://host[:port]): no wildcards, paths or trailing slashes.
        return all(
            re.fullmatch(r'https?://[^\s/*?#@]+', y.strip()) for y in v.splitlines() if y.strip()
        )

    def cors_origin_list(v):
        return tuple(y.strip().lower() for y in v.splitlines() if y.strip())

    # Map of: section => { param => ('GLOBAL', test lambda, value lambda) }
    # global is the string name of the global variable to set
    # test lambda returns True/False for validation (if None/omitted, accept anything)
    # value lambda extracts the value (if None/omitted use str value as-is)
    setting_map = {
        'db': {
            'url': ('DB_URL', lambda x: x.startswith('sqlite:///') or x.startswith('postgresql')),
            'sqlite_synchronous': (
                'SQLITE_SYNCHRONOUS',
                lambda x: x.lower() in ('off', 'normal', 'full', 'extra'),
                lambda x: x.lower(),
            ),
        },
        'crypto': {'key_file': ('KEY_FILE',)},
        'net': {
            'base_url': ('URL_BASE', lambda x: re.search('^https?://.', x)),
            'omq_listen': (
                'OMQ_LISTEN',
                lambda x: all(re.search('^(?:tcp|ipc)://.', y) for y in x.splitlines() if len(y)),
                lambda x: [y for y in x.splitlines() if len(y)],
            ),
            'omq_internal': ('OMQ_INTERNAL', lambda x: re.search('^(?:tcp|ipc)://.', x)),
            'http_show_index': bool_opt('HTTP_SHOW_INDEX'),
            'http_show_recent': bool_opt('HTTP_SHOW_RECENT'),
        },
        'files': {
            'expiry': ('UPLOAD_DEFAULT_EXPIRY', None, days_to_seconds_or_none),
            'max_size': ('UPLOAD_FILE_MAX_SIZE', None, int),
            'uploads_dir': ('UPLOAD_PATH', path_exists, val_or_none),
            'upload_quota_window': ('UPLOAD_QUOTA_WINDOW', is_positive_number, float),
            'upload_quota_count': ('UPLOAD_QUOTA_COUNT', is_non_negative_int, int),
            'upload_quota_size': ('UPLOAD_QUOTA_SIZE', is_non_negative_int, int),
        },
        'limits': {
            'max_request_size': ('MAX_REQUEST_SIZE', is_positive_int, int),
            'batch_max_requests': ('BATCH_MAX_REQUESTS', is_positive_int, int),
            'compact_poll_max_rooms': ('COMPACT_POLL_MAX_ROOMS', is_positive_int, int),
        },
        'rooms': {
            'active_threshold': ('ROOM_DEFAULT_ACTIVE_THRESHOLD', None, days_to_seconds),
            'active_prune_threshold': ('ROOM_ACTIVE_PRUNE_THRESHOLD', None, days_to_seconds),
            'activity_write_interval': ('ACTIVITY_WRITE_INTERVAL', None, float),
            'poll_cache': bool_opt('POLL_CACHE'),
            'moderator_cache_ttl': ('MODS_CACHE_TTL', None, float),
        },
        'direct_messages': {'expiry': ('DM_EXPIRY', None, days_to_seconds)},
        'users': {
            'require_blind_keys': bool_opt('REQUIRE_BLIND_KEYS'),
            # Capped at 24h because request nonces are only remembered for 24h: a longer window
            # would let a captured request be replayed once its nonce record expired.
            'auth_window': (
                'AUTH_WINDOW',
                lambda x: is_positive_number(x) and float(x) <= 86400,
                float,
            ),
            'legacy_token_epoch': ('LEGACY_TOKEN_EPOCH', is_non_negative_int, int),
        },
        'messages': {
            'history_prune_threshold': ('MESSAGE_HISTORY_PRUNE_THRESHOLD', None, days_to_seconds),
            'profanity_filter': bool_opt('PROFANITY_FILTER'),
            'profanity_silent': bool_opt('PROFANITY_SILENT'),
            'profanity_custom': ('PROFANITY_CUSTOM', path_exists, val_or_none),
        },
        'web': {
            'template_path': ('TEMPLATE_PATH', path_exists, val_or_none),
            'static_path': ('STATIC_PATH', path_exists, val_or_none),
        },
        'admin': {'cors_origins': ('ADMIN_CORS_ORIGINS', is_cors_origin_list, cors_origin_list)},
        'log': {'level': ('LOG_LEVEL',)},
    }

    for s in cp.sections():
        if s not in setting_map:
            logger.warning(f"Ignoring unknown section [{s}] in {conf_ini}")
            continue
        for opt in cp[s]:
            if opt not in setting_map[s]:
                logger.warning(f"Ignoring unknown config setting [{s}].{opt} in {conf_ini}")
                continue

            value = cp[s][opt]
            conf = setting_map[s][opt]

            assert isinstance(conf, tuple) and 1 <= len(conf) <= 3
            assert conf[0] in globals()

            logger.debug(f"Loaded config setting [{s}].{opt}={value}")

            if len(conf) >= 2 and conf[1]:
                if not conf[1](value):
                    raise RuntimeError(f"Invalid value [{s}].{opt}={value} in {conf_ini}")

            if len(conf) >= 3 and conf[2]:
                value = conf[2](value)

            logger.debug(f"Set config.{conf[0]} = {value}")
            globals()[conf[0]] = value

            if conf[0] in ('OMQ_LISTEN', 'OMQ_INTERNAL'):
                logger.warning(
                    f"Config setting [{s}].{opt} in {conf_ini} is deprecated and ignored: "
                    "OxenMQ is no longer used"
                )


def max_request_size():
    """
    The largest HTTP request body we accept.  Unless set explicitly this is derived from the upload
    limit: a legacy upload arrives base64-encoded (4/3 the size) inside an encrypted v3 onion
    request, so allow for that plus a generous margin for the envelope.
    """
    if MAX_REQUEST_SIZE:
        return MAX_REQUEST_SIZE
    return max(12_000_000, UPLOAD_FILE_MAX_SIZE * 4 // 3 + 4_000_000)


try:
    load_config()
except Exception as e:
    logger.critical(f"Failed to load config: {e}")
    raise
