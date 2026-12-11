"""
Tests of the group administration API (bsgs/routes/admin.py, docs/admin-api.md): the endpoints it
adds, the existing endpoints the administration app relies on, permission scoping, CORS and the
audit log entries produced by API actions.

Requests are made the way the app makes them: signed with an Ed25519 key derived from a seed, either
directly over HTTP or wrapped in a v4 onion request (the `transport` fixture runs a test both ways).
"""

import json
import time

import pytest
from nacl.signing import SigningKey

import auth
from bsgs import config, crypto, session_pb2, utils
from bsgs.db import query
from bsgs.hashing import blake2b
from bsgs.model import room as mroom
from bsgs.model import user as muser
from bsgs.model.user import SystemUser
from test_onion_requests import build_payload, decrypt_reply
from util import config_override, pad64

# --- Test helpers ---------------------------------------------------------------------------------


class SeedUser(muser.User):
    """
    A user whose keys are derived from a 32-byte seed exactly as a BChat client does it: the Ed25519
    key is `SigningKey(seed)`, it authenticates as `X-BSGS-Pubkey: 00` + the Ed25519 public key
    (hex), and the server knows it by the BChat ID `bd` + the X25519 form of that same public key.
    """

    def __init__(self, seed: bytes):
        assert len(seed) == 32
        self.ed_key = SigningKey(seed)
        self.x25519_pubkey = self.ed_key.verify_key.to_curve25519_public_key().encode()
        super().__init__(session_id='bd' + self.x25519_pubkey.hex(), touch=True)

    @property
    def pubkey_header(self):
        return '00' + self.ed_key.verify_key.encode().hex()


def seed_user(n: int):
    return SeedUser(bytes([n]) * 32)


class Reply:
    def __init__(self, status, headers, data):
        self.status, self.headers, self.data = status, headers, data

    @property
    def json(self):
        return json.loads(self.data)

    def __repr__(self):
        return f"<Reply {self.status} {self.data[:200]!r}>"


class Api:
    """
    Makes signed API calls as `user` (unauthenticated if None) either directly over HTTP or inside a
    v4 onion request, and returns a Reply either way.
    """

    def __init__(self, client, user, transport):
        self.client, self.user, self.transport = client, user, transport

    def call(self, method, path, json_body=None, body=None, headers=None):
        ctype = None
        if json_body is not None:
            body, ctype = json.dumps(json_body).encode(), 'application/json'
        elif body is not None:
            ctype = 'application/octet-stream'

        h = {}
        if self.user is not None:
            h.update(auth.x_bsgs(self.user.ed_key, crypto.server_pubkey, method, path, body))
        h.update(headers or {})
        if ctype:
            h['Content-Type'] = ctype

        if self.transport == 'direct':
            r = self.client.open(path, method=method, data=body, headers=h)
            return Reply(r.status_code, {k.lower(): v for k, v in r.headers}, r.data)

        req = {'method': method, 'endpoint': path, 'headers': h}
        payload = build_payload(req, body, v=4, enc_type='xchacha20')
        r = self.client.post('/beldex/v4/lsrpc', data=payload)
        assert r.status_code == 200
        info, data = decrypt_reply(r.data, v=4, enc_type='xchacha20')
        return Reply(info['code'], info['headers'], data or b'')

    def get(self, path, **kw):
        return self.call('GET', path, **kw)

    def post(self, path, json_body=None, **kw):
        return self.call('POST', path, json_body=json_body, **kw)

    def put(self, path, json_body=None, **kw):
        return self.call('PUT', path, json_body=json_body, **kw)

    def delete(self, path, **kw):
        return self.call('DELETE', path, **kw)


@pytest.fixture(params=['direct', 'onion'])
def transport(request):
    return request.param


@pytest.fixture
def api(client, transport):
    """Returns a function making an Api for a user (None: anonymous) over the current transport."""
    return lambda user=None: Api(client, user, transport)


@pytest.fixture
def gadmin(db):
    """A global admin with seed-derived keys"""
    u = seed_user(1)
    u.set_moderator(added_by=SystemUser(), admin=True)
    return u


@pytest.fixture
def gmod(db):
    """A global moderator (not admin) with seed-derived keys"""
    u = seed_user(2)
    u.set_moderator(added_by=SystemUser())
    return u


@pytest.fixture
def radmin(room):
    """An admin of `room` only (not of room2), with seed-derived keys"""
    u = seed_user(3)
    room.set_moderator(u, added_by=SystemUser(), admin=True)
    return u


@pytest.fixture
def rmod(room):
    """A moderator of `room` only, with seed-derived keys"""
    u = seed_user(4)
    room.set_moderator(u, added_by=SystemUser())
    return u


@pytest.fixture
def mod2(room2):
    """A moderator of room2 only"""
    import user

    u = user.User()
    room2.set_moderator(u, added_by=SystemUser())
    return u


def audit_entries(action=None):
    return [
        dict(r)
        for r in query(
            f"SELECT * FROM admin_audit_log {'WHERE action = :a' if action else ''} ORDER BY id",
            a=action,
        )
    ]


def last_audit(action):
    entries = audit_entries(action)
    assert entries, f"no {action} audit entry"
    return entries[-1]


def content(body: str):
    """A BChat message payload (protobuf) with the given text, as posted to rooms"""
    c = session_pb2.Content()
    c.dataMessage.body = body
    return c.SerializeToString()


# --- Capability and client keys -------------------------------------------------------------------


def test_capabilities_include_admin(client):
    r = client.get('/capabilities')
    assert r.status_code == 200
    assert 'admin' in r.json['capabilities']
    assert client.get('/capabilities?required=admin').status_code == 200


def test_seed_key_derivation(db):
    # The documented example key (docs/admin-api.md): seed 00 01 02 ... 1f
    u = SeedUser(bytes(range(32)))
    assert u.pubkey_header == '0003a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8'
    assert u.session_id == 'bd4701d08488451f545a409fb58ae3e58581ca40ac3f7f114698cd71deac73ca01'


def test_first_request_from_new_seed_key_creates_user(client, room, transport):
    u = SeedUser.__new__(SeedUser)  # (not in the database yet: don't construct the model user)
    u.ed_key = SigningKey(bytes([77]) * 32)
    sid = 'bd' + u.ed_key.verify_key.to_curve25519_public_key().encode().hex()
    assert query("SELECT COUNT(*) FROM users WHERE session_id = :s", s=sid).first()[0] == 0
    r = Api(client, u, transport).get('/room/test-room')
    assert r.status == 200
    assert 'moderator' not in r.json
    assert query("SELECT COUNT(*) FROM users WHERE session_id = :s", s=sid).first()[0] == 1


# --- POST /rooms ----------------------------------------------------------------------------------


def test_create_room(api, gadmin):
    r = api(gadmin).post(
        '/rooms', {'token': 'new-room_1', 'name': 'New room', 'description': 'About it'}
    )
    assert r.status == 201
    info = r.json
    assert info['token'] == 'new-room_1'
    assert info['name'] == 'New room'
    assert info['description'] == 'About it'
    assert info['admin'] and info['moderator'] and info['global_admin']
    assert info['read'] and info['write'] and info['upload']

    # The response is the same JSON that GET /room/<token> gives the same user:
    got = api(gadmin).get('/room/new-room_1')
    assert got.status == 200 and got.json == info

    # ... and it is listed:
    assert 'new-room_1' in [x['token'] for x in api(gadmin).get('/rooms').json]

    e = last_audit('room.create')
    assert (e['room_token'], e['actor_session_id'], e['source']) == (
        'new-room_1',
        gadmin.session_id,
        'app',
    )


def test_create_room_without_description(api, gadmin):
    r = api(gadmin).post('/rooms', {'token': 'plain', 'name': 'Plain'})
    assert r.status == 201
    assert 'description' not in r.json
    r = api(gadmin).post('/rooms', {'token': 'plain2', 'name': 'Plain', 'description': None})
    assert r.status == 201 and 'description' not in r.json
    r = api(gadmin).post('/rooms', {'token': 'plain3', 'name': 'Plain', 'description': ''})
    assert r.status == 201 and 'description' not in r.json


def test_create_room_cleans_name_and_description(api, gadmin):
    r = api(gadmin).post(
        '/rooms', {'token': 'ctl', 'name': 'Two\nlines\tof\x00 name', 'description': 'a\nb\x01c\td'}
    )
    assert r.status == 201
    assert r.json['name'] == 'Twolinesof name'
    assert r.json['description'] == 'a\nbc\td'


def test_create_room_duplicate(api, gadmin, room):
    r = api(gadmin).post('/rooms', {'token': 'test-room', 'name': 'Again'})
    assert r.status == 409
    # Tokens are case-insensitive
    assert api(gadmin).post('/rooms', {'token': 'TEST-ROOM', 'name': 'Again'}).status == 409
    assert api(gadmin).get('/room/test-room').json['name'] == 'Test room'
    # and the failed attempts did not break later creation:
    assert api(gadmin).post('/rooms', {'token': 'other', 'name': 'Other'}).status == 201


@pytest.mark.parametrize(
    'body',
    [
        {'token': '', 'name': 'x'},
        {'token': 'x' * 65, 'name': 'x'},
        {'token': 'has space', 'name': 'x'},
        {'token': 'slash/y', 'name': 'x'},
        {'token': 'dots..', 'name': 'x'},
        {'token': 'café', 'name': 'x'},
        {'token': 'new\n', 'name': 'x'},
        {'token': 123, 'name': 'x'},
        {'token': None, 'name': 'x'},
        {'name': 'x'},
        {'token': 'ok'},
        {'token': 'ok', 'name': ''},
        {'token': 'ok', 'name': '\n\t'},
        {'token': 'ok', 'name': 5},
        {'token': 'ok', 'name': None},
        {'token': 'ok', 'name': 'x', 'description': 5},
        {'token': 'ok', 'name': 'x', 'description': ['a']},
        ['not', 'an', 'object'],
    ],
)
def test_create_room_invalid(api, gadmin, body):
    assert api(gadmin).post('/rooms', body).status == 400
    assert query("SELECT COUNT(*) FROM rooms").first()[0] == 0


def test_create_room_requires_json_body(api, gadmin):
    assert api(gadmin).call('POST', '/rooms', body=b'{"token":"a","name":"a"}').status == 400
    assert api(gadmin).call('POST', '/rooms').status == 400
    r = api(gadmin).call(
        'POST', '/rooms', body=b'{bad json', headers={'Content-Type': 'application/json'}
    )
    assert r.status == 400


def test_create_room_longest_token(api, gadmin):
    tok = 'a-Z_9' * 12 + 'abcd'
    assert len(tok) == 64
    assert api(gadmin).post('/rooms', {'token': tok, 'name': 'Long'}).status == 201
    assert api(gadmin).get(f'/room/{tok}').json['token'] == tok


# --- DELETE /room/<r> -----------------------------------------------------------------------------


def test_delete_room(api, gadmin, room, room2, user):
    room.add_post(user, content('hi'), pad64('sig'))
    r = api(gadmin).delete('/room/test-room')
    assert r.status == 200 and r.json == {}

    assert api(gadmin).get('/room/test-room').status == 404
    assert [x['token'] for x in api(gadmin).get('/rooms').json] == ['room2']
    assert query("SELECT COUNT(*) FROM messages").first()[0] == 0
    assert api(gadmin).get('/room/room2').status == 200

    e = last_audit('room.delete')
    assert (e['room_token'], e['actor_session_id'], e['source']) == (
        'test-room',
        gadmin.session_id,
        'app',
    )
    # Deleting again, or a room that never existed:
    assert api(gadmin).delete('/room/test-room').status == 404
    assert api(gadmin).delete('/room/never-existed').status == 404
    # (but not for everyone: that would tell anyone whether a room exists)
    assert api().delete('/room/room2').status == 401
    assert api().delete('/room/never-existed').status == 401
    assert api(seed_user(9)).delete('/room/never-existed').status == 403


def test_delete_room_leaves_other_methods_routing_alone(api, gadmin, client):
    # DELETE /room/<token> has its own URL converter, which must not change what the other methods
    # of /room/<token> say for a room that does not exist: 404 for GET, and the pre-existing 405
    # for PUT.
    assert api(gadmin).get('/room/never-existed').status == 404
    assert api(gadmin).put('/room/never-existed', {'name': 'x'}).status == 405
    assert api(gadmin).get('/rooms').status == 200


def test_deleted_room_token_can_be_reused(api, gadmin, room):
    assert api(gadmin).delete('/room/test-room').status == 200
    assert api(gadmin).post('/rooms', {'token': 'test-room', 'name': 'Again'}).status == 201
