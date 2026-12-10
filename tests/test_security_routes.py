"""Route authentication/permission audit tests (see docs/security.md)."""

import contextlib
import re

import pytest

from bsgs.model.room import Room
from bsgs.web import app

from request import bsgs_delete, bsgs_post

SID = 'bd' + '00' * 32


@contextlib.contextmanager
def production_error_handling():
    """
    Makes Flask handle uncaught exceptions the way it does in production (a logged 500 response)
    rather than propagating them into the test client, so a route that crashes on unexpected input
    shows up as a 500 here.
    """
    old = app.config['TESTING']
    app.config['TESTING'] = False
    try:
        yield
    finally:
        app.config['TESTING'] = old


def concrete_url(rule):
    values = {'Room': 'test-room', 'int': '1', 'SessionID': SID, 'BlindSessionID': SID}

    def sub(m):
        return values.get(m.group(1), 'x')

    return re.sub(r'<(?:(\w+)(?:\([^>]*\))?:)?\w+>', sub, rule.rule)


# Endpoints that are meant to be usable without authentication, even for state-changing methods.
PUBLIC_WRITE_ENDPOINTS = {
    '/batch',  # each subrequest is checked on its own
    '/sequence',
    '/beldex/v3/lsrpc',
    '/beldex/v4/lsrpc',
    '/legacy/claim_auth_token',  # does nothing
    '/legacy/compact_poll',  # read-only; each room request carries its own token
}


def audited_rules():
    for rule in app.url_map.iter_rules():
        # (Skip flask's static route and routes that other test modules register on the app.)
        if not app.view_functions[rule.endpoint].__module__.startswith('bsgs.routes.'):
            continue
        for method in sorted(rule.methods - {'HEAD', 'OPTIONS'}):
            yield rule, method


def test_anonymous_requests_never_crash_or_succeed_unexpectedly(client, room, user):
    seen = 0
    with production_error_handling():
        for rule, method in audited_rules():
            url = concrete_url(rule)
            r = client.open(url, method=method, json={}, headers={"Room": room.token})
            assert r.status_code < 500, f"{method} {url} -> {r.status_code}"
            if method != 'GET' and url not in PUBLIC_WRITE_ENDPOINTS:
                # Anonymous callers must be refused: 401 (need to authenticate), 403, or a 400/404
                # for legacy endpoints (which have no way to authenticate without a token).
                assert r.status_code in (400, 401, 403, 404), f"{method} {url} -> {r.status_code}"
                seen += 1
    assert seen > 20  # make sure we really enumerated the routes


def test_anonymous_gets_401_on_user_endpoints(client, room, user, admin):
    msg = room.add_post(user, b"hello", b'\0' * 64)['id']
    with production_error_handling():
        for method, url in (
            ('DELETE', f'/room/{room.token}/all/{user.session_id}'),
            ('POST', f'/room/{room.token}/pin/{msg}'),
            ('POST', f'/room/{room.token}/unpin/{msg}'),
            ('POST', f'/room/{room.token}/unpin/all'),
            ('POST', f'/room/{room.token}/message'),
            ('POST', f'/room/{room.token}/file'),
            ('POST', f'/user/{user.session_id}/ban'),
        ):
            r = client.open(url, method=method, json={})
            assert r.status_code == 401, f"{method} {url} -> {r.status_code}"

    # Nothing got removed or pinned by the anonymous requests:
    assert room.get_messages_for(user, recent=True)
    assert not Room(token=room.token).pinned_messages


def test_delete_all_posts_authenticated(client, room, user, user2, mod):
    for u in (user, user2):
        room.add_post(u, b"hello", b'\0' * 64)
    assert bsgs_delete(client, f'/room/{room.token}/all/{user.session_id}', mod).status_code == 200
    # No such user:
    assert bsgs_delete(client, f'/room/{room.token}/all/{SID}', mod).status_code == 404


def test_pin_authenticated_still_works(client, room, user, admin):
    msg = room.add_post(user, b"hello", b'\0' * 64)['id']
    url = f'/room/{room.token}/pin/{msg}'
    assert bsgs_post(client, url, {}, admin).status_code == 200
    assert [p['id'] for p in Room(token=room.token).pinned_messages] == [msg]
    assert bsgs_post(client, f'/room/{room.token}/unpin/all', {}, admin).status_code == 200
    assert not Room(token=room.token).pinned_messages


# --- X-BSGS-Timestamp window -----------------------------------------------------------------


def get_with_offset(client, user, off):
    from auth import x_bsgs_for

    headers = x_bsgs_for(user, 'GET', '/capabilities', timestamp_off=off)
    return client.get('/capabilities', headers=headers)


def test_auth_window_default_unchanged(client, user):
    from bsgs import config

    assert config.AUTH_WINDOW == 86400
    assert get_with_offset(client, user, 86399).status_code == 200
    assert get_with_offset(client, user, -86399).status_code == 200
    assert get_with_offset(client, user, 86402).status_code == 425
    assert get_with_offset(client, user, -86402).status_code == 425


def test_auth_window_configurable(client, user):
    from util import config_override

    with config_override(AUTH_WINDOW=300):
        assert get_with_offset(client, user, 0).status_code == 200
        assert get_with_offset(client, user, 290).status_code == 200
        assert get_with_offset(client, user, -290).status_code == 200
        r = get_with_offset(client, user, 310)
        assert r.status_code == 425
        assert r.data == b'Invalid authentication: X-BSGS-Timestamp is too far from current time'
        assert get_with_offset(client, user, -310).status_code == 425
        assert get_with_offset(client, user, 3600).status_code == 425


# --- unauthenticated requests must not write to the database ---------------------------------


def row_counts():
    from bsgs.db import query

    return tuple(
        query(f"SELECT COUNT(*) FROM {t}").first()[0] for t in ('users', 'user_request_nonces')
    )


def corrupt(sig_b64):
    """Changes the first character of a base64 signature so that it no longer verifies."""
    return ('B' if sig_b64[0] == 'A' else 'A') + sig_b64[1:]


def test_bad_signature_creates_nothing(client, room):
    from nacl.signing import SigningKey

    from auth import x_bsgs_raw
    from bsgs import crypto

    before = row_counts()
    for _ in range(3):
        key = SigningKey.generate()  # never seen by the server
        headers = x_bsgs_raw(key, crypto.server_pubkey, 'GET', '/capabilities')[0]
        headers['X-BSGS-Signature'] = corrupt(headers['X-BSGS-Signature'])
        r = client.get('/capabilities', headers=headers)
        assert r.status_code == 401
    assert row_counts() == before

    # A valid signature from a new key does create the user (and records the nonce) as before:
    key = SigningKey.generate()
    headers, nonce, ts, sig = x_bsgs_raw(key, crypto.server_pubkey, 'GET', '/capabilities')
    assert client.get('/capabilities', headers=headers).status_code == 200
    assert row_counts() == (before[0] + 1, before[1] + 1)

    # ...and replaying the same request is refused:
    assert client.get('/capabilities', headers=headers).status_code == 425


def test_banned_user_rejected_before_signature_check(client, room, banned_user):
    from auth import x_bsgs_for

    headers = x_bsgs_for(banned_user, 'GET', '/capabilities')
    assert client.get('/capabilities', headers=headers).status_code == 403
    headers['X-BSGS-Signature'] = corrupt(headers['X-BSGS-Signature'])
    assert client.get('/capabilities', headers=headers).status_code == 403
