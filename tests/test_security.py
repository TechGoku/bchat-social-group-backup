"""Tests for the security hardening settings and behaviours (see docs/security.md)."""

import contextlib

from bsgs import config
from bsgs.web import app

# Imported at collection time: test_onion_requests registers test routes on import, which Flask
# refuses once the app has handled a request.
from test_onion_requests import build_payload, decrypt_reply  # noqa: E402
from util import config_override  # noqa: E402


@contextlib.contextmanager
def max_content_length(n):
    old = app.config['MAX_CONTENT_LENGTH']
    app.config['MAX_CONTENT_LENGTH'] = n
    try:
        yield
    finally:
        app.config['MAX_CONTENT_LENGTH'] = old


def test_default_max_request_size_fits_legacy_upload():
    # A max-size legacy upload is base64 encoded (4/3 larger) and then wrapped in an onion request;
    # the default request limit has to leave room for both.
    assert app.config['MAX_CONTENT_LENGTH'] == config.max_request_size()
    assert config.max_request_size() >= config.UPLOAD_FILE_MAX_SIZE * 4 // 3 + 1_000_000


def test_oversized_request_rejected(client, db):
    with max_content_length(1000):
        r = client.post("/batch", data=b"[" + b" " * 2000 + b"]", content_type="application/json")
        assert r.status_code == 413

        r = client.post("/batch", data=b"[]", content_type="application/json")
        assert r.status_code == 200


# --- batch / onion nesting and size caps -----------------------------------------------------


def test_batch_subrequest_limit(client, room):
    req = [{"method": "GET", "path": "/capabilities"}] * 3
    with config_override(BATCH_MAX_REQUESTS=3):
        r = client.post("/batch", json=req)
        assert r.status_code == 200
        assert [x['code'] for x in r.json] == [200, 200, 200]
    with config_override(BATCH_MAX_REQUESTS=2):
        assert client.post("/batch", json=req).status_code == 400
        assert client.post("/sequence", json=req).status_code == 400


def test_batch_cannot_nest(client, room):
    for path in (
        "/batch",
        "/sequence",
        "//batch",
        "/Sequence?x=1",
        "/beldex/v3/lsrpc",
        "/beldex/v4/lsrpc",
        "/oxen/v4/lsrpc",
        "/loki/v3/lsrpc",
    ):
        req = [{"method": "POST", "path": path, "json": []}]
        assert client.post("/batch", json=req).status_code == 400, path
        assert client.post("/sequence", json=req).status_code == 400, path

    # Normal subrequests are unaffected:
    r = client.post("/batch", json=[{"method": "GET", "path": "/room/test-room"}])
    assert r.status_code == 200 and r.json[0]['code'] == 200


def test_onion_cannot_target_onion(client, room, monkeypatch):
    import bsgs.routes.onion_request as onion

    dispatched = []
    real_make_subrequest = onion.make_subrequest

    def spy(method, path, **kwargs):
        dispatched.append(path)
        return real_make_subrequest(method, path, **kwargs)

    monkeypatch.setattr(onion, "make_subrequest", spy)

    for v in (3, 4):
        for target in ("/beldex/v3/lsrpc", "/beldex/v4/lsrpc", "/oxen/v4/lsrpc"):
            req = {'method': 'POST', 'endpoint': target, 'headers': {}}
            if v == 3:
                req['body'] = 'x'
            data = build_payload(req, v=v, enc_type="xchacha20")
            r = client.post(f"/beldex/v{v}/lsrpc", data=data)
            assert r.status_code == 200
            if v == 3:
                assert decrypt_reply(r.data, v=3, enc_type="xchacha20")[0] == {'status_code': 400}
            else:
                info, body = decrypt_reply(r.data, v=4, enc_type="xchacha20")
                assert info['code'] == 400

    # The nested onion requests must be refused without ever being dispatched:
    assert dispatched == []

    # An onion request to /batch is the normal usage and must keep working:
    req = {'method': 'POST', 'endpoint': '/batch', 'headers': {'Content-Type': 'application/json'}}
    sub = b'[{"method":"GET","path":"/room/test-room"}]'
    r = client.post("/beldex/v4/lsrpc", data=build_payload(req, sub, v=4, enc_type="xchacha20"))
    info, body = decrypt_reply(r.data, v=4, enc_type="xchacha20")
    assert info['code'] == 200
    assert dispatched == ['/batch']


def test_compact_poll_room_limit(client, room):
    polls = {'requests': [{'room_id': 'test-room', 'auth_token': ''}] * 3}
    with config_override(COMPACT_POLL_MAX_ROOMS=3):
        r = client.post("/legacy/compact_poll", json=polls)
        assert r.status_code == 200
        assert len(r.json['results']) == 3
    with config_override(COMPACT_POLL_MAX_ROOMS=2):
        assert client.post("/legacy/compact_poll", json=polls).status_code == 400
