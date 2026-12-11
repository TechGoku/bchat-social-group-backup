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


# --- PUT /room/<r> --------------------------------------------------------------------------------


def test_update_room_all_fields(api, radmin, room):
    a = api(radmin)
    r = a.post('/room/test-room/file', body=b'\x89PNG image bytes')
    assert r.status == 201
    file_id = r.json['id']

    r = a.put(
        '/room/test-room',
        {
            'name': 'Renamed',
            'description': 'New\ndescription',
            'image': file_id,
            'default_read': False,
            'default_accessible': False,
            'default_write': False,
            'default_upload': False,
        },
    )
    assert r.status == 200 and r.json == {}

    info = a.get('/room/test-room').json
    assert info['name'] == 'Renamed'
    assert info['description'] == 'New\ndescription'
    assert info['image_id'] == file_id
    assert [info[k] for k in ('default_read', 'default_accessible', 'default_write')] == [False] * 3
    assert info['default_upload'] is False

    # ... and back again, one at a time:
    for k in ('read', 'accessible', 'write', 'upload'):
        assert a.put('/room/test-room', {'default_' + k: True}).status == 200
        assert a.get('/room/test-room').json['default_' + k] is True

    # The image is a file of the room, which can be fetched
    r = a.get(f'/room/test-room/file/{file_id}')
    assert r.status == 200 and r.data == b'\x89PNG image bytes'


def test_update_room_description_can_be_removed(api, radmin, room):
    assert api(radmin).put('/room/test-room', {'description': None}).status == 200
    assert 'description' not in api(radmin).get('/room/test-room').json
    assert api(radmin).put('/room/test-room', {'description': 'back'}).status == 200
    assert api(radmin).put('/room/test-room', {'description': ''}).status == 200
    assert 'description' not in api(radmin).get('/room/test-room').json


def test_update_room_audited(api, radmin, room):
    a = api(radmin)
    file_id = a.post('/room/test-room/file', body=b'img').json['id']
    r = a.put('/room/test-room', {'name': 'N', 'description': 'D', 'image': file_id})
    assert r.status == 200
    assert a.put('/room/test-room', {'default_write': False}).status == 200
    for action in ('room.name', 'room.description', 'room.image', 'room.default_write'):
        e = last_audit(action)
        assert (e['room_token'], e['actor_session_id'], e['source']) == (
            'test-room',
            radmin.session_id,
            'app',
        )


@pytest.mark.parametrize(
    'body',
    [
        {},
        {'unknown': 1},
        {'name': 5},
        {'name': None},
        {'description': 5},
        {'image': 'one'},
        {'image': None},
        {'default_read': 'yes'},
        {'default_write': None, 'default_upload': []},
    ],
)
def test_update_room_invalid(api, radmin, room, body):
    r = api(radmin).put('/room/test-room', body)
    assert r.status == 400
    assert api(radmin).get('/room/test-room').json['name'] == 'Test room'


def test_update_room_image_must_be_a_file_of_the_room(api, radmin, gadmin, room, room2):
    other = api(gadmin).post('/room/room2/file', body=b'other room image').json['id']
    assert api(radmin).put('/room/test-room', {'image': other}).status == 406
    assert api(radmin).put('/room/test-room', {'image': 987654}).status == 406
    # nothing in the failed update (not even the name, given with it) takes effect
    assert api(radmin).put('/room/test-room', {'name': 'Nope', 'image': other}).status == 406
    info = api(radmin).get('/room/test-room').json
    assert info['name'] == 'Test room' and 'image_id' not in info


# --- GET /room/<r>/bans ---------------------------------------------------------------------------


def test_room_bans(api, radmin, rmod, room, user, user2, banned_user):
    a = api(radmin)
    assert a.get('/room/test-room/bans').json == []

    assert a.post(f'/user/{user.session_id}/ban', {'rooms': ['test-room']}).status == 200
    assert (
        a.post(f'/user/{user2.session_id}/ban', {'rooms': ['test-room'], 'timeout': 3600}).status
        == 200
    )
    # (`banned_user` is globally banned, not from the room)

    bans = api(rmod).get('/room/test-room/bans')
    assert bans.status == 200
    got = {b['session_id']: b for b in bans.json}
    assert [b['session_id'] for b in bans.json] == sorted([user.session_id, user2.session_id])
    assert all(set(b) == {'session_id', 'expires'} for b in bans.json)
    assert got[user.session_id]['expires'] is None
    assert isinstance(got[user2.session_id]['expires'], float)
    assert abs(got[user2.session_id]['expires'] - (time.time() + 3600)) < 30

    # A new ban of the same user replaces the timeout
    assert a.post(f'/user/{user2.session_id}/ban', {'rooms': ['test-room']}).status == 200
    assert {b['session_id']: b['expires'] for b in a.get('/room/test-room/bans').json} == {
        user.session_id: None,
        user2.session_id: None,
    }

    assert a.post(f'/user/{user.session_id}/unban', {'rooms': ['test-room']}).status == 200
    assert [b['session_id'] for b in a.get('/room/test-room/bans').json] == [user2.session_id]


def test_room_bans_are_per_room(api, gadmin, room, room2, user, user2):
    assert api(gadmin).post(f'/user/{user.session_id}/ban', {'rooms': ['room2']}).status == 200
    assert api(gadmin).post(f'/user/{user2.session_id}/ban', {'rooms': ['test-room']}).status == 200
    assert [b['session_id'] for b in api(gadmin).get('/room/test-room/bans').json] == [
        user2.session_id
    ]
    assert [b['session_id'] for b in api(gadmin).get('/room/room2/bans').json] == [user.session_id]


# --- GET /moderators ------------------------------------------------------------------------------


def test_global_moderators(api, gadmin, gmod, user, user2):
    system = SystemUser()
    vis_admin, hid_admin, vis_mod, hid_mod = (seed_user(n) for n in (20, 21, 22, 23))
    vis_admin.set_moderator(added_by=system, admin=True, visible=True)
    hid_admin.set_moderator(added_by=system, admin=True, visible=False)
    vis_mod.set_moderator(added_by=system, visible=True)
    hid_mod.set_moderator(added_by=system, visible=False)

    r = api(gmod).get('/moderators')
    assert r.status == 200
    assert set(r.json) == {'moderators', 'admins', 'hidden_moderators', 'hidden_admins'}
    assert r.json['moderators'] == [vis_mod.session_id]
    assert r.json['admins'] == [vis_admin.session_id]
    assert r.json['hidden_moderators'] == sorted([hid_mod.session_id, gmod.session_id])
    assert r.json['hidden_admins'] == sorted([hid_admin.session_id, gadmin.session_id])
    # the server's system user is not a moderator or admin of anything
    assert not any(s.startswith('ff') for v in r.json.values() for s in v)
    assert r.json == api(gadmin).get('/moderators').json


def test_global_moderators_follow_changes(api, gadmin, user):
    assert api(gadmin).get('/moderators').json['moderators'] == []
    r = api(gadmin).post(f'/user/{user.session_id}/moderator', {'global': True, 'moderator': True})
    assert r.status == 200
    assert api(gadmin).get('/moderators').json['hidden_moderators'] == [user.session_id]
    r = api(gadmin).post(
        f'/user/{user.session_id}/moderator', {'global': True, 'admin': True, 'visible': True}
    )
    assert r.status == 200
    got = api(gadmin).get('/moderators').json
    assert got['admins'] == [user.session_id] and got['hidden_moderators'] == []
    r = api(gadmin).post(f'/user/{user.session_id}/moderator', {'global': True, 'moderator': False})
    assert r.status == 200
    assert user.session_id not in str(api(gadmin).get('/moderators').json)


# --- GET /room/<r>/stats --------------------------------------------------------------------------


def test_room_stats(api, rmod, room, room2, user, user2, mod2, no_rate_limit):
    def active(u, ago):
        query(
            'INSERT INTO room_users (room, "user", last_active) VALUES (:r, :u, :t)',
            r=room.id,
            u=u.id,
            t=time.time() - ago,
        )

    empty = {
        'active_users': {'1d': 0, '7d': 0, '30d': 0},
        'messages': {'count': 0, 'size': 0},
        'attachments': {'count': 0, 'size': 0},
    }
    assert api(rmod).get('/room/test-room/stats').json == empty

    active(user, 3600)
    active(user2, 3 * 86400)
    active(rmod, 20 * 86400)
    active(mod2, 40 * 86400)
    # activity in another room doesn't count
    query(
        'INSERT INTO room_users (room, "user", last_active) VALUES (:r, :u, :t)',
        r=room2.id,
        u=mod2.id,
        t=time.time(),
    )

    m1, m2 = content('first'), content('second message')
    room.add_post(user, m1, pad64('sig'))
    room.add_post(user, m2, pad64('sig'))
    room2.add_post(mod2, content('elsewhere'), pad64('sig'))
    room.upload_file(b'a' * 100, user)
    room.upload_file(b'b' * 23, user2)
    room2.upload_file(b'c' * 1000, mod2)

    r = api(rmod).get('/room/test-room/stats')
    assert r.status == 200
    assert r.json == {
        'active_users': {'1d': 1, '7d': 2, '30d': 3},
        'messages': {'count': 2, 'size': len(m1) + len(m2)},
        'attachments': {'count': 2, 'size': 123},
    }

    # deleted messages no longer count
    room.delete_posts([room.get_messages_for(user, recent=True)[0]['id']], deleter=user)
    assert api(rmod).get('/room/test-room/stats').json['messages'] == {
        'count': 1,
        'size': len(m1),
    }


# --- GET /room/<r>/filtered -----------------------------------------------------------------------


@pytest.fixture
def profanity_filter():
    import better_profanity

    better_profanity.profanity.load_censor_words()
    with config_override(PROFANITY_FILTER=True, PROFANITY_SILENT=True):
        yield


def test_filtered_messages(api, rmod, radmin, room, user, user2, profanity_filter, no_rate_limit):
    ok1 = room.add_post(user, content('a perfectly fine message'), pad64('s1'))
    bad = [
        room.add_post(user, content('this is shit'), pad64('bad1')),
        room.add_post(user2, content('what the fuck'), pad64('bad2')),
    ]
    ok2 = room.add_post(user2, content('another nice message'), pad64('s2'))
    bad.append(room.add_post(user, content('bullshit'), pad64('bad3')))
    # The filter doesn't apply to admins:
    admin_post = room.add_post(radmin, content('as a admin: shit'), pad64('adm'))

    # What users see doesn't include the quarantined messages ...
    recent = api(user).get('/room/test-room/messages/recent').json
    assert [m['id'] for m in recent] == [admin_post['id'], ok2['id'], ok1['id']]

    # ... but moderators can look at them:
    r = api(rmod).get('/room/test-room/filtered')
    assert r.status == 200
    got = r.json
    assert [m['id'] for m in got] == [m['id'] for m in reversed(bad)]
    for m, orig in zip(got, reversed(bad)):
        assert set(m) == {'id', 'session_id', 'posted', 'seqno', 'data', 'signature'}
        assert m['session_id'] == orig['session_id']
        assert m['posted'] == orig['posted'] and m['seqno'] == orig['seqno']
        assert m['data'] == utils.encode_base64(orig['data'])
        assert m['signature'] == utils.encode_base64(orig['signature'])
    # same message format as the recent messages:
    assert set(recent[0]) == set(got[0])

    # paging
    ids = [m['id'] for m in got]
    r = api(rmod).get('/room/test-room/filtered?limit=2')
    assert [m['id'] for m in r.json] == ids[:2]
    r = api(rmod).get(f'/room/test-room/filtered?before={ids[1]}&limit=2')
    assert [m['id'] for m in r.json] == ids[2:]
    assert api(rmod).get(f'/room/test-room/filtered?before={ids[-1]}').json == []
    assert api(rmod).get('/room/test-room/filtered?limit=0').status == 200
    assert api(rmod).get('/room/test-room/filtered?limit=1000').status == 200
    assert api(rmod).get('/room/test-room/filtered?limit=abc').status == 400
    assert api(rmod).get('/room/test-room/filtered?before=abc').status == 400
    assert api(rmod).get('/room/test-room/filtered?before=99999999999999999999999').status == 200

    # deleting a quarantined message (the existing endpoint) removes it from the list
    assert api(radmin).delete(f'/room/test-room/message/{ids[0]}').status == 200
    assert [m['id'] for m in api(rmod).get('/room/test-room/filtered').json] == ids[1:]


def test_filtered_messages_are_per_room(api, rmod, mod2, room, room2, user, profanity_filter):
    room2.add_post(user, content('shit'), pad64('x'))
    assert api(rmod).get('/room/test-room/filtered').json == []
    assert api(rmod).get('/room/room2/filtered').status == 403
    assert len(api(mod2).get('/room/room2/filtered').json) == 1


def test_no_filtered_messages_without_filter(api, rmod, room, user):
    room.add_post(user, content('shit'), pad64('x'))
    assert api(rmod).get('/room/test-room/filtered').json == []
