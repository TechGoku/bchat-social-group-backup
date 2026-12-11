"""Tests for the security hardening settings and behaviours (see docs/security.md)."""

import contextlib

import pytest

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


# --- legacy auth tokens ----------------------------------------------------------------------

import hmac  # noqa: E402

import nacl.bindings  # noqa: E402
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402
from nacl.signing import SigningKey  # noqa: E402

from bsgs import crypto, legacy_token, utils  # noqa: E402
from bsgs.db import query  # noqa: E402


@pytest.fixture(autouse=True)
def fresh_token_cache():
    legacy_token.clear_cache()
    yield
    legacy_token.clear_cache()


def solve_challenge(client, room, ed_key):
    """Fetches and decrypts a legacy auth token challenge the way a legacy client does."""
    x_priv = ed_key.to_curve25519_private_key()
    sid = 'bd' + x_priv.public_key.encode().hex()
    r = client.get(f"/legacy/auth_token_challenge?public_key={sid}", headers={"Room": room.token})
    assert r.status_code == 200
    ch = r.json['challenge']
    ct = utils.decode_base64(ch['ciphertext'])
    shared = nacl.bindings.crypto_scalarmult(
        x_priv.encode(), utils.decode_base64(ch['ephemeral_public_key'])
    )
    key = hmac.digest(b'BELDEX', shared, 'SHA256')
    return AESGCM(key).decrypt(ct[:12], ct[12:], None).hex()


def legacy_get(client, path, room, token):
    return client.get(path, headers={"Room": room.token, "Authorization": token})


def user_count():
    return query("SELECT COUNT(*) FROM users").first()[0]


def test_legacy_token_unchanged_by_default(client, room, room2, user):
    token = solve_challenge(client, room, user.ed_key)
    # With no revocations the issued token is byte-for-byte the original format...
    assert bytes.fromhex(token) == utils.make_legacy_token(user.session_id)
    # ...and, like before, works in every room:
    assert legacy_get(client, "/legacy/member_count", room, token).status_code == 200
    assert legacy_get(client, "/legacy/member_count", room2, token).status_code == 200


def test_challenge_does_not_create_users(client, room):
    before = user_count()
    key = SigningKey.generate()
    token = solve_challenge(client, room, key)
    assert user_count() == before

    # The row is created on the first authenticated request, as before:
    assert legacy_get(client, "/legacy/member_count", room, token).status_code == 200
    assert user_count() == before + 1


def test_challenge_validation(client, room):
    for bad in ("", "bd00", "05" + "00" * 32, "bd" + "zz" * 32):
        r = client.get(f"/legacy/auth_token_challenge?public_key={bad}", headers={"Room": room.token})
        assert r.status_code == 400, bad
    good = 'bd' + SigningKey.generate().to_curve25519_private_key().public_key.encode().hex()
    r = client.get(f"/legacy/auth_token_challenge?public_key={good}")
    assert r.status_code == 400
    r = client.get(f"/legacy/auth_token_challenge?public_key={good}", headers={"Room": "nope"})
    assert r.status_code == 404


def test_challenge_banned(client, room, user, mod, banned_user):
    # Globally banned:
    sid = banned_user.session_id
    r = client.get(f"/legacy/auth_token_challenge?public_key={sid}", headers={"Room": room.token})
    assert r.status_code == 403

    # Banned from this room only:
    room.ban_user(to_ban=user, mod=mod)
    sid = user.session_id
    r = client.get(f"/legacy/auth_token_challenge?public_key={sid}", headers={"Room": room.token})
    assert r.status_code == 403


def test_delete_auth_token_revokes_room_only(client, room, room2, user):
    token = solve_challenge(client, room, user.ed_key)
    assert legacy_get(client, "/legacy/member_count", room, token).status_code == 200

    r = client.delete("/legacy/auth_token", headers={"Room": room.token, "Authorization": token})
    assert r.status_code == 200
    assert r.json == {"status_code": 200}

    # Revoked for this room (both via headers and compact_poll) but not for other rooms:
    assert legacy_get(client, "/legacy/member_count", room, token).status_code == 401
    r = client.post(
        "/legacy/compact_poll",
        json={'requests': [{'room_id': room.token, 'auth_token': token}]},
    )
    assert r.json['results'][0]['status_code'] == 401
    assert legacy_get(client, "/legacy/member_count", room2, token).status_code == 200

    # A new challenge gives a new, room-bound token that works again:
    token2 = solve_challenge(client, room, user.ed_key)
    assert token2 != token
    assert legacy_get(client, "/legacy/member_count", room, token2).status_code == 200
    assert legacy_get(client, "/legacy/member_count", room2, token2).status_code == 401

    # Revoking an already revoked token fails authentication (the client just drops it):
    r = client.delete("/legacy/auth_token", headers={"Room": room.token, "Authorization": token})
    assert r.status_code == 401


def test_server_epoch_revokes_everything(client, room, room2, user):
    token = solve_challenge(client, room, user.ed_key)
    with config_override(LEGACY_TOKEN_EPOCH=1):
        legacy_token.clear_cache()
        assert legacy_get(client, "/legacy/member_count", room, token).status_code == 401
        assert legacy_get(client, "/legacy/member_count", room2, token).status_code == 401
        token2 = solve_challenge(client, room, user.ed_key)
        assert legacy_get(client, "/legacy/member_count", room, token2).status_code == 200
    legacy_token.clear_cache()
    # Going back to epoch 0 makes the original token valid again (and the epoch-1 one invalid):
    assert legacy_get(client, "/legacy/member_count", room, token).status_code == 200
    assert legacy_get(client, "/legacy/member_count", room, token2).status_code == 401


def test_token_verification_cache(client, room, user, monkeypatch):
    token = solve_challenge(client, room, user.ed_key)
    calls = []
    real_verify = crypto.server_verify

    def counting_verify(*args, **kwargs):
        calls.append(1)
        return real_verify(*args, **kwargs)

    monkeypatch.setattr(crypto, "server_verify", counting_verify)

    polls = {'requests': [{'room_id': room.token, 'auth_token': token}] * 5}
    r = client.post("/legacy/compact_poll", json=polls)
    assert [x['status_code'] for x in r.json['results']] == [200] * 5
    assert len(calls) == 1

    # Expired entries are re-verified:
    monkeypatch.setattr(legacy_token, "TOKEN_CACHE_TTL", 0)
    legacy_token.clear_cache()
    client.post("/legacy/compact_poll", json=polls)
    assert len(calls) == 6


def test_token_cache_is_room_specific(client, room, room2, user):
    token = solve_challenge(client, room, user.ed_key)
    legacy_get(client, "/legacy/member_count", room, token)  # cached for `room`
    client.delete("/legacy/auth_token", headers={"Room": room2.token, "Authorization": token})
    # Revoking room2 must not have been satisfied from room's cache entry, nor affect room:
    assert legacy_get(client, "/legacy/member_count", room2, token).status_code == 401
    assert legacy_get(client, "/legacy/member_count", room, token).status_code == 200


def test_token_epoch_migration(db):
    from bsgs import db as bdb
    from bsgs.migrations import token_epoch
    from bsgs.migrations.exc import DatabaseUpgradeRequired
    from bsgs.web import appdb

    query("DROP TABLE legacy_token_epochs")
    bdb.metadata.clear()
    bdb.metadata.reflect(bind=bdb.engine, views=True)

    with pytest.raises(DatabaseUpgradeRequired):
        token_epoch.migrate(appdb, check_only=True)
    assert token_epoch.migrate(appdb, check_only=False)

    bdb.metadata.clear()
    bdb.metadata.reflect(bind=bdb.engine, views=True)
    assert 'legacy_token_epochs' in bdb.metadata.tables
    assert not token_epoch.migrate(appdb, check_only=False)


# --- per-user upload quota -------------------------------------------------------------------

from request import bsgs_post_raw  # noqa: E402


def new_upload(client, room, user, data=b"x" * 100):
    return bsgs_post_raw(client, f"/room/{room.token}/file", data, user)


def legacy_upload(client, room, token, data=b"x" * 100):
    return client.post(
        "/legacy/files",
        json={'file': utils.encode_base64(data)},
        headers={"Room": room.token, "Authorization": token},
    )


def test_upload_quota_count(client, room, room2, user, user2):
    with config_override(UPLOAD_QUOTA_COUNT=3, UPLOAD_QUOTA_SIZE=0):
        for _ in range(3):
            assert new_upload(client, room, user).status_code == 201
        # The quota is per user, across all rooms:
        assert new_upload(client, room, user).status_code == 429
        assert new_upload(client, room2, user).status_code == 429
        # ...and other users are unaffected:
        assert new_upload(client, room, user2).status_code == 201
    # Back to the (much higher) default:
    assert new_upload(client, room, user).status_code == 201


def test_upload_quota_size(client, room, user):
    with config_override(UPLOAD_QUOTA_COUNT=0, UPLOAD_QUOTA_SIZE=1000):
        assert new_upload(client, room, user, b"x" * 600).status_code == 201
        assert new_upload(client, room, user, b"x" * 401).status_code == 429
        # A refused upload doesn't use up quota:
        assert new_upload(client, room, user, b"x" * 400).status_code == 201
        assert new_upload(client, room, user, b"x").status_code == 429


def test_upload_quota_window_and_disabled(client, room, user):
    with config_override(UPLOAD_QUOTA_COUNT=1, UPLOAD_QUOTA_SIZE=0):
        assert new_upload(client, room, user).status_code == 201
        assert new_upload(client, room, user).status_code == 429
        # Uploads older than the window no longer count:
        query("UPDATE files SET uploaded = uploaded - 90000")
        assert new_upload(client, room, user).status_code == 201
        assert new_upload(client, room, user).status_code == 429
    with config_override(UPLOAD_QUOTA_COUNT=0, UPLOAD_QUOTA_SIZE=0):
        for _ in range(5):
            assert new_upload(client, room, user).status_code == 201


def test_upload_quota_default_is_generous(client, room, user):
    assert config.UPLOAD_QUOTA_COUNT >= 100
    assert config.UPLOAD_QUOTA_SIZE >= 20 * config.UPLOAD_FILE_MAX_SIZE
    for _ in range(25):
        assert new_upload(client, room, user).status_code == 201


def test_upload_quota_exempts_moderators(client, room, room2, mod, admin, global_mod, user):
    with config_override(UPLOAD_QUOTA_COUNT=1, UPLOAD_QUOTA_SIZE=0):
        for u in (mod, admin, global_mod):
            for _ in range(3):
                assert new_upload(client, room, u).status_code == 201
        # A moderator of one room is not exempt in another room (the quota counts all rooms):
        assert new_upload(client, room2, mod).status_code == 429
        assert new_upload(client, room, user).status_code == 201
        assert new_upload(client, room, user).status_code == 429


def test_upload_quota_legacy(client, room, room2, user):
    token = solve_challenge(client, room, user.ed_key)
    with config_override(UPLOAD_QUOTA_COUNT=2, UPLOAD_QUOTA_SIZE=0):
        for _ in range(2):
            r = legacy_upload(client, room, token)
            assert r.status_code == 200
            assert r.json['status_code'] == 200
        r = legacy_upload(client, room, token)
        assert r.status_code == 429
        # Uploads through the other API count towards the same quota:
        assert new_upload(client, room, user).status_code == 429
    r = legacy_upload(client, room, token)
    assert r.status_code == 200


def test_upload_quota_migration(db):
    from bsgs import db as bdb
    from bsgs.migrations import upload_quota
    from bsgs.migrations.exc import DatabaseUpgradeRequired
    from bsgs.web import appdb

    query("DROP INDEX files_uploader")
    bdb.metadata.clear()
    bdb.metadata.reflect(bind=bdb.engine, views=True)

    with pytest.raises(DatabaseUpgradeRequired):
        upload_quota.migrate(appdb, check_only=True)
    assert upload_quota.migrate(appdb, check_only=False)

    bdb.metadata.clear()
    bdb.metadata.reflect(bind=bdb.engine, views=True)
    assert not upload_quota.migrate(appdb, check_only=False)
