"""Tests for log redaction, key file handling, and web viewer headers (see docs/security.md)."""

import logging

import pytest

from bsgs.log_filter import abbreviate
from bsgs.model.exc import NoSuchUser
from bsgs.web import app

SID = 'bd' + '0123456789abcdef' * 4
TOKEN = ('ab' * 97)  # a legacy auth token is 97 bytes = 194 hex chars


def test_abbreviate():
    assert abbreviate(f"user {SID} did x") == "user bd0123…cdef did x"
    assert abbreviate(f"/room/r/all/{SID}") == "/room/r/all/bd0123…cdef"
    assert abbreviate(f"token={TOKEN}!") == "token=ababab…abab!"
    # Short values (nonces, room tokens, already abbreviated ids) are left alone:
    for s in ("U[bd0123…cdef]", "a" * 63, "deadbeef", "x" + "a" * 64):
        assert abbreviate(s) == s


def test_log_filter_applies_to_app_logger(caplog):
    with caplog.at_level(logging.INFO):
        app.logger.info("info %s", SID)
        app.logger.warning(f"warn {SID}")
        app.logger.error(f"token {TOKEN}")
        try:
            raise NoSuchUser(SID)
        except NoSuchUser:
            app.logger.warning("with traceback", exc_info=True)
    assert SID not in caplog.text and TOKEN not in caplog.text
    assert caplog.text.count("bd0123…cdef") == 3
    assert "ababab…abab" in caplog.text
    assert "NoSuchUser: No such user: bd0123…cdef" in caplog.text


def test_log_filter_leaves_debug_alone(caplog):
    with caplog.at_level(logging.DEBUG):
        app.logger.debug(f"debug {SID}")
    assert SID in caplog.text


def test_request_paths_are_abbreviated_in_logs(client, room, caplog):
    # The sub-request warning for a failed request includes the request path:
    req = [{"method": "DELETE", "path": f"/room/{room.token}/all/{SID}"}]
    with caplog.at_level(logging.INFO):
        r = client.post("/batch", json=req)
    assert r.status_code == 200 and r.json[0]['code'] == 401
    assert "Sub-request for DELETE" in caplog.text
    assert SID not in caplog.text
