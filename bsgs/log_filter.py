import logging
import re

# Bchat ids ('bd' + 64 hex), public keys, and legacy auth tokens (194 hex) are all long runs of hex
# digits.  Anything that long is abbreviated in log output (like model.User.__str__ does for ids:
# first 6 and last 4 characters) so that log files and log shippers never hold a full id or a
# usable auth token.
_LONG_HEX = re.compile(r'(?<![0-9A-Za-z])[0-9A-Fa-f]{64,}(?![0-9A-Za-z])')


def abbreviate(text: str) -> str:
    """Abbreviates every run of 64 or more hex digits in `text` to `first6…last4`."""
    return _LONG_HEX.sub(lambda m: f"{m.group()[:6]}…{m.group()[-4:]}", text)


class AbbreviateIdsFilter(logging.Filter):
    """
    Logging filter that abbreviates full ids/tokens in log records at INFO level and above (DEBUG
    output, which is for local debugging only, is left untouched).  Covers the message, its
    arguments, and any attached traceback (exceptions such as NoSuchUser embed the full id).
    """

    def filter(self, record: logging.LogRecord) -> bool:
        if record.levelno < logging.INFO:
            return True
        try:
            record.msg = abbreviate(record.getMessage())
            record.args = ()
            if record.exc_info and not record.exc_text:
                record.exc_text = logging.Formatter().formatException(record.exc_info)
            if record.exc_text:
                record.exc_text = abbreviate(record.exc_text)
            if record.stack_info:
                record.stack_info = abbreviate(record.stack_info)
        except Exception:  # never let logging itself break a request
            pass
        return True
