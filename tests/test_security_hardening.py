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


# --- key file ---------------------------------------------------------------------------------

import os  # noqa: E402
import stat  # noqa: E402

from bsgs import crypto  # noqa: E402


@pytest.fixture
def open_umask():
    old = os.umask(0)
    yield
    os.umask(old)


def test_key_file_created_private_and_atomically(tmp_path, open_umask):
    path = str(tmp_path / "key_x25519")
    assert crypto.write_new_key_file(path, b"A" * 32)
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    assert open(path, 'rb').read() == b"A" * 32
    # No temporary files left behind:
    assert os.listdir(tmp_path) == ["key_x25519"]

    # Never overwrites an existing key (e.g. lost race with another worker starting up):
    assert not crypto.write_new_key_file(path, b"B" * 32)
    assert open(path, 'rb').read() == b"A" * 32
    assert os.listdir(tmp_path) == ["key_x25519"]


def test_key_file_permission_warning(tmp_path, caplog):
    path = str(tmp_path / "key_x25519")
    assert crypto.write_new_key_file(path, b"A" * 32)

    with caplog.at_level(logging.WARNING):
        assert not crypto.warn_if_key_file_exposed(path)
        assert "SECURITY WARNING" not in caplog.text

        for mode in (0o640, 0o644, 0o604, 0o660, 0o666):
            caplog.clear()
            os.chmod(path, mode)
            assert crypto.warn_if_key_file_exposed(path)
            assert "SECURITY WARNING" in caplog.text
            assert path in caplog.text and f"{mode:04o}" in caplog.text

        for mode in (0o400, 0o600, 0o700):
            caplog.clear()
            os.chmod(path, mode)
            assert not crypto.warn_if_key_file_exposed(path)
            assert caplog.text == ""

    # A missing file is not this function's problem:
    assert not crypto.warn_if_key_file_exposed(str(tmp_path / "nope"))


def test_persist_privkey_does_not_clobber(tmp_path, monkeypatch):
    path = tmp_path / "key"
    path.write_bytes(b"C" * 32)
    monkeypatch.setattr(crypto.config, "KEY_FILE", str(path))
    monkeypatch.setattr(crypto, "ephemeral_privkey", True)
    with pytest.raises(RuntimeError):
        crypto.persist_privkey()
    assert path.read_bytes() == b"C" * 32

    path.unlink()
    monkeypatch.setattr(crypto, "ephemeral_privkey", True)
    crypto.persist_privkey()
    assert path.read_bytes() == crypto._privkey.encode()
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    assert not crypto.ephemeral_privkey


# --- web viewer headers -----------------------------------------------------------------------

import re  # noqa: E402

from util import config_override  # noqa: E402

VIEWER_HEADER_NAMES = ('Content-Security-Policy', 'X-Content-Type-Options', 'Referrer-Policy')


def check_viewer_headers(r):
    csp = r.headers['Content-Security-Policy']
    directives = {d.split()[0]: d.split()[1:] for d in csp.split('; ')}
    assert directives['default-src'] == ["'self'"]
    assert directives['object-src'] == ["'none'"]
    assert directives['frame-ancestors'] == ["'none'"]
    # The whole point of moving the inline script out of the page:
    assert "'unsafe-inline'" not in csp
    assert r.headers['X-Content-Type-Options'] == 'nosniff'
    assert r.headers['Referrer-Policy'] == 'no-referrer'


def test_viewer_pages_have_security_headers(client, room):
    for url in ('/', '/r/test-room/', '/r/test-room/invite.png'):
        r = client.get(url)
        assert r.status_code == 200, url
        check_viewer_headers(r)


def test_viewer_static_and_errors_have_security_headers(client, room):
    for url in ('/static/view_room.js', '/static/view_room.css', '/static/protobuf.min.js'):
        r = client.get(url)
        assert r.status_code == 200, url
        check_viewer_headers(r)

    check_viewer_headers(client.get('/static/nonexistent.js'))

    # A room that isn't publicly readable: the 403 page has them too
    room.default_read = False
    r = client.get('/r/test-room/')
    assert r.status_code == 403
    check_viewer_headers(r)


def test_api_responses_have_no_viewer_headers(client, room, user):
    from request import bsgs_get

    responses = [
        client.get('/capabilities'),
        client.get('/rooms'),
        client.get('/room/test-room'),
        client.get('/legacy/rooms'),
        client.get('/legacy/rooms/test-room'),
        client.get('/nonexistent'),
        client.post('/batch', json=[]),
        bsgs_get(client, '/room/test-room', user),
    ]
    for r in responses:
        for h in VIEWER_HEADER_NAMES:
            assert h not in r.headers, (r.request.path, h)


def test_viewer_page_has_no_inline_script_or_style(client, room):
    html = client.get('/r/test-room/').get_data(as_text=True)
    scripts = re.findall(r'<script\b[^>]*>(.*?)</script>', html, re.S)
    assert scripts  # protobuf + viewer
    assert all(s.strip() == '' for s in scripts), "inline script content"
    assert all('src="/static/' in t for t in re.findall(r'<script\b[^>]*>', html))
    assert not re.search(r'<style\b', html)
    assert not re.search(r'\sstyle\s*=', html)
    assert not re.search(r'\son\w+\s*=', html)  # inline event handlers

    # The data the inline script used to set is now in data-* attributes:
    assert 'data-room="test-room"' in html
    assert 'data-poll-url="/room/test-room/messages/recent"' in html

    js = open(os.path.join(os.path.dirname(__file__), '..', 'bsgs', 'static', 'view_room.js')).read()
    assert 'dataset.pollUrl' in js and 'dataset.room' in js
    assert 'window.poll_room_url' not in js and 'window.view_room' not in js


def test_viewer_data_attributes_are_escaped(client):
    # (Room tokens are restricted to [\w-], but make sure the attribute values are escaped anyway.)
    from types import SimpleNamespace

    import flask

    room = SimpleNamespace(token='"><i onmouseover=x>', url='http://x')
    with app.test_request_context():
        html = flask.render_template("view_room.html", room=room, show_recent=True)
    assert '<i ' not in html and '&lt;i' in html
