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

    def __init__(self, client, user, transport, enc_type='xchacha20'):
        self.client, self.user, self.transport, self.enc_type = client, user, transport, enc_type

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
        payload = build_payload(req, body, v=4, enc_type=self.enc_type)
        r = self.client.post('/beldex/v4/lsrpc', data=payload)
        assert r.status_code == 200
        info, data = decrypt_reply(r.data, v=4, enc_type=self.enc_type)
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


def test_room_token_routing_for_unknown_room(api, gadmin, user):
    # GET (and the rest of /room/<token>/...) is 404 for a room that does not exist; so are PUT
    # and DELETE, whatever the user, which have their own URL converter to get that.
    for u in (None, user, gadmin):
        assert api(u).get('/room/never-existed').status == 404
        assert api(u).put('/room/never-existed', {'name': 'x'}).status == 404
        assert api(u).put('/room/never-existed', body=b'not json').status == 404
    assert api(gadmin).delete('/room/never-existed').status == 404
    assert api(gadmin).get('/room/never-existed/bans').status == 404
    # Other methods of the URL are as they were:
    assert api(gadmin).post('/room/never-existed', {'name': 'x'}).status == 405
    assert api(gadmin).get('/rooms').status == 200


def test_put_room_existing_room_permissions(api, gadmin, radmin, rmod, room, room2):
    # A room that exists is still checked as before: 401, 403, and the room admin may update
    # only their room.
    assert api().put('/room/test-room', {'name': 'x'}).status == 401
    assert api(rmod).put('/room/test-room', {'name': 'x'}).status == 403
    assert api(radmin).put('/room/room2', {'name': 'x'}).status == 403
    assert api(radmin).put('/room/test-room', {'name': 'x'}).status == 200
    assert api(gadmin).put('/room/ROOM2', {'name': 'y'}).status == 200  # tokens ignore case
    assert api().get('/room/test-room').json['name'] == 'x'
    assert api().get('/room/room2').json['name'] == 'y'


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
    assert api(rmod).get('/room/test-room/stats').json['messages'] == {'count': 1, 'size': len(m1)}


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


# --- GET /audit -----------------------------------------------------------------------------------


def test_audit_log_of_api_actions(api, gadmin, radmin, rmod, room, room2, user):
    api(radmin).put('/room/test-room', {'name': 'Renamed'})
    api(rmod).post(f'/user/{user.session_id}/ban', {'rooms': ['test-room'], 'timeout': 60})
    api(gadmin).put('/room/room2', {'description': 'Other room'})
    api(gadmin).post(f'/user/{user.session_id}/ban', {'global': True})

    r = api(gadmin).get('/audit')
    assert r.status == 200
    log = r.json
    assert [e['id'] for e in log] == sorted([e['id'] for e in log], reverse=True)  # newest first
    assert all(
        set(e) == {'id', 'at', 'actor', 'source', 'action', 'room', 'target', 'details'}
        for e in log
    )

    by_action = {}
    for e in log:
        by_action.setdefault(e['action'], []).append(e)

    (rename,) = by_action['room.name']
    assert rename['actor'] == radmin.session_id and rename['source'] == 'app'
    assert rename['room'] == 'test-room' and rename['target'] is None
    assert rename['details'] == {'name': 'Renamed'}
    assert isinstance(rename['at'], float) and abs(rename['at'] - time.time()) < 60

    (ban,) = by_action['room.ban']
    assert ban['actor'] == rmod.session_id and ban['target'] == user.session_id
    assert ban['room'] == 'test-room' and ban['details'] == {'timeout': 60}
    assert ban['source'] == 'app'

    (gban,) = by_action['global.ban']
    assert gban['actor'] == gadmin.session_id and gban['target'] == user.session_id
    assert gban['room'] is None and gban['source'] == 'app'

    # Test setup, outside of any request, is in the log as the system's doing:
    create = [e for e in by_action['room.create'] if e['room'] == 'test-room'][0]
    assert create['actor'] is None and create['source'] == 'system' and create['target'] is None
    assert create['details'] == {'description': 'Test suite testing room', 'name': 'Test room'}

    # The log in the API is the log in the database
    assert [e['id'] for e in log] == [e['id'] for e in reversed(audit_entries())]

    # Filtering by room
    r = api(gadmin).get('/audit?room=test-room')
    assert r.status == 200
    assert {e['room'] for e in r.json} == {'test-room'}
    assert {'room.name', 'room.ban', 'room.create'} <= {e['action'] for e in r.json}
    assert api(gadmin).get('/audit?room=TEST-ROOM').json == r.json
    assert {e['room'] for e in api(gadmin).get('/audit?room=room2').json} == {'room2'}
    assert api(gadmin).get('/audit?room=no-such-room').json == []


def test_audit_log_room_admin(api, gadmin, radmin, rmod, room, room2, user):
    api(radmin).put('/room/test-room', {'name': 'Renamed'})
    api(gadmin).put('/room/room2', {'name': 'Secret doings'})
    api(gadmin).post(f'/user/{user.session_id}/ban', {'global': True})

    r = api(radmin).get('/audit?room=test-room')
    assert r.status == 200
    assert r.json == api(gadmin).get('/audit?room=test-room').json
    assert r.json[0]['action'] == 'room.name' and r.json[0]['actor'] == radmin.session_id
    assert {e['room'] for e in r.json} == {'test-room'}  # not room2, not the global ban

    assert api(radmin).get('/audit').status == 400  # which room?
    assert api(radmin).get('/audit?room=room2').status == 403
    assert api(radmin).get('/audit?room=no-such-room').status == 403
    assert api(radmin).get('/audit?room=bad%20token').status == 400
    assert api(radmin).get('/audit?room=').status == 400


def test_audit_log_denied(api, gadmin, gmod, rmod, mod2, radmin, user, room, room2):
    for who in (user, rmod, gmod, mod2):
        assert api(who).get('/audit').status == 403
        assert api(who).get('/audit?room=test-room').status == 403
        assert api(who).get('/audit?room=room2').status == 403
        assert api(who).get('/audit?room=no-such-room').status == 403
    assert api().get('/audit').status == 401
    assert api().get('/audit?room=test-room').status == 401


def test_audit_log_paging(api, gadmin, radmin, room):
    for i in range(7):
        api(radmin).put('/room/test-room', {'name': f'Name {i}'})
    everything = api(gadmin).get('/audit?room=test-room').json
    assert len(everything) == 9  # + the room's creation and the appointment of its admin
    assert [e['details'].get('name') for e in everything[:3]] == ['Name 6', 'Name 5', 'Name 4']

    page1 = api(radmin).get('/audit?room=test-room&limit=3').json
    assert page1 == everything[:3]
    page2 = api(radmin).get(f'/audit?room=test-room&limit=3&before={page1[-1]["id"]}').json
    assert page2 == everything[3:6]
    page3 = api(radmin).get(f'/audit?room=test-room&limit=3&before={page2[-1]["id"]}').json
    assert page3 == everything[6:]
    assert api(radmin).get(f'/audit?room=test-room&before={everything[-1]["id"]}').json == []

    assert len(api(gadmin).get('/audit?limit=2').json) == 2
    assert len(api(gadmin).get('/audit?limit=100000').json) >= 9  # capped, not refused
    assert len(api(gadmin).get('/audit?limit=0').json) == 1
    assert api(gadmin).get('/audit?limit=x').status == 400
    assert api(gadmin).get('/audit?before=x').status == 400
    assert api(gadmin).get('/audit?before=99999999999999999999999').status == 200
    assert api(gadmin).get('/audit?before=1').json == []


def test_audit_log_of_deleted_room(api, gadmin, radmin, room):
    api(radmin).put('/room/test-room', {'name': 'Renamed'})
    assert api(gadmin).delete('/room/test-room').status == 200
    # The history survives for a global admin; nobody else can ask about a room that is gone
    log = api(gadmin).get('/audit?room=test-room').json
    assert [e['action'] for e in log[:2]] == ['room.delete', 'room.name']
    assert log[0]['actor'] == gadmin.session_id and log[0]['room'] == 'test-room'
    assert api(radmin).get('/audit?room=test-room').status == 403


def test_audit_chain_stays_valid(api, gadmin, radmin, room, user):
    from bsgs import audit

    api(radmin).put('/room/test-room', {'name': 'Renamed'})
    api(gadmin).post('/rooms', {'token': 'another', 'name': 'Another'})
    api(gadmin).delete('/room/another')
    assert audit.verify()['ok']


# --- Permission scoping ---------------------------------------------------------------------------

ROLES = ['anon', 'user', 'mod_other_room', 'room_mod', 'room_admin', 'global_mod', 'global_admin']
MODS = {'room_mod', 'room_admin', 'global_mod', 'global_admin'}  # who may moderate test-room

NEW_ENDPOINTS = [
    # (method, path, json body (or function of a counter), roles that are let in)
    ('GET', '/moderators', None, {'global_mod', 'global_admin'}),
    ('GET', '/room/test-room/bans', None, MODS),
    ('GET', '/room/test-room/stats', None, MODS),
    ('GET', '/room/test-room/filtered', None, MODS),
    ('PUT', '/room/test-room', {'name': 'Scoped'}, {'room_admin', 'global_admin'}),
    ('GET', '/audit?room=test-room', None, {'room_admin', 'global_admin'}),
    ('POST', '/rooms', lambda i: {'token': f'new{i}', 'name': 'New'}, {'global_admin'}),
    ('DELETE', '/room/test-room', None, {'global_admin'}),
]


@pytest.mark.parametrize('method,path,body,allowed', NEW_ENDPOINTS)
def test_permission_scoping(
    api, room, room2, user, mod2, rmod, radmin, gmod, gadmin, method, path, body, allowed
):
    users = dict(
        anon=None,
        user=user,
        mod_other_room=mod2,
        room_mod=rmod,
        room_admin=radmin,
        global_mod=gmod,
        global_admin=gadmin,
    )
    for i, role in enumerate(ROLES):  # (global admin is last: DELETE leaves nothing to retry)
        b = body(i) if callable(body) else body
        r = api(users[role]).call(method, path, json_body=b)
        if role in allowed:
            assert r.status in (200, 201), (role, r)
        else:
            assert r.status == (401 if role == 'anon' else 403), (role, r)


def test_room_admin_cannot_touch_other_rooms(api, radmin, room, room2, user):
    a = api(radmin)
    assert a.put('/room/room2', {'name': 'Hijacked'}).status == 403
    assert a.get('/room/room2/bans').status == 403
    assert a.get('/room/room2/stats').status == 403
    assert a.get('/room/room2/filtered').status == 403
    assert a.get('/audit?room=room2').status == 403
    assert a.delete('/room/room2').status == 403
    assert a.post(f'/user/{user.session_id}/ban', {'rooms': ['room2']}).status == 403
    assert a.post('/rooms', {'token': 'mine', 'name': 'x'}).status == 403
    assert api(seed_user(50)).get('/room/room2').json['name'] == 'Room 2'


def test_moderator_cannot_do_admin_actions(api, rmod, room, user):
    a = api(rmod)
    assert a.put('/room/test-room', {'name': 'x'}).status == 403
    assert a.delete('/room/test-room').status == 403
    assert a.post('/rooms', {'token': 'mine', 'name': 'x'}).status == 403
    assert a.get('/audit?room=test-room').status == 403
    assert a.get('/moderators').status == 403
    r = a.post(f'/user/{user.session_id}/moderator', {'rooms': ['test-room'], 'moderator': True})
    assert r.status == 403
    assert a.post('/room/test-room/pin/1').status == 403
    # but they can do their job:
    assert a.post(f'/user/{user.session_id}/ban', {'rooms': ['test-room']}).status == 200
    assert a.get('/room/test-room/bans').status == 200


def test_global_moderator_is_not_a_global_admin(api, gmod, room, user):
    a = api(gmod)
    assert a.post('/rooms', {'token': 'mine', 'name': 'x'}).status == 403
    assert a.delete('/room/test-room').status == 403
    assert a.put('/room/test-room', {'name': 'x'}).status == 403
    assert a.get('/audit').status == 403
    assert a.get('/moderators').status == 200
    r = a.post(f'/user/{user.session_id}/moderator', {'global': True, 'moderator': True})
    assert r.status == 403


def test_new_endpoints_need_signed_requests(api, client, room):
    for method, path in [
        ('POST', '/rooms'),
        ('DELETE', '/room/test-room'),
        ('GET', '/room/test-room/bans'),
        ('GET', '/room/test-room/stats'),
        ('GET', '/room/test-room/filtered'),
        ('GET', '/moderators'),
        ('GET', '/audit'),
    ]:
        assert api().call(method, path).status == 401, (method, path)
    # An invalid signature is not anonymous access either
    bad = auth.x_bsgs(SigningKey(bytes([5]) * 32), crypto.server_pubkey, 'GET', '/moderators')
    sig = bytearray(utils.decode_base64(bad['X-BSGS-Signature']))
    sig[10] ^= 1
    bad['X-BSGS-Signature'] = utils.encode_base64(bytes(sig))
    assert client.get('/moderators', headers=bad).status_code == 401


# --- Existing endpoints, as used by the administration app ----------------------------------------
#
# All of these run over both transports: directly over HTTP, and inside v4 onion requests.


def test_list_rooms_and_room_details(api, radmin, gadmin, room, room2, user):
    r = api(radmin).get('/rooms')
    assert r.status == 200
    rooms = {x['token']: x for x in r.json}
    assert set(rooms) == {'test-room', 'room2'}
    assert rooms['test-room']['admin'] and rooms['test-room']['moderator']
    assert 'admin' not in rooms['room2'] and 'default_read' not in rooms['room2']
    assert rooms['test-room']['admins'] == [radmin.session_id]

    r = api(radmin).get('/room/test-room')
    assert r.status == 200 and r.json == rooms['test-room']
    assert {'default_read', 'default_accessible', 'default_write', 'default_upload'} <= set(r.json)
    assert api(gadmin).get('/room/room2').json['global_admin'] is True
    assert api(user).get('/room/test-room').json.get('admin') is None
    assert api(radmin).get('/room/no-such-room').status == 404


def test_upload_and_download_file(api, radmin, room, room2):
    a = api(radmin)
    data = bytes(range(256)) * 20
    r = a.post(
        '/room/test-room/file',
        body=data,
        headers={'Content-Disposition': "attachment; filename*=UTF-8''my%20file.png"},
    )
    assert r.status == 201
    fid = r.json['id']

    r = a.get(f'/room/test-room/file/{fid}')
    assert r.status == 200 and r.data == data
    assert r.headers['content-disposition'] == "attachment; filename*=UTF-8''my%20file.png"
    assert r.headers['content-type'] == 'application/octet-stream'

    assert a.get(f'/room/room2/file/{fid}').status == 404  # not a file of that room
    assert a.get(f'/room/test-room/file/{fid + 1}').status == 404
    assert api().get(f'/room/test-room/file/{fid}').status == 200  # (room is readable by all)


def test_appoint_and_remove_moderators(api, radmin, gadmin, rmod, room, room2, user, user2):
    def appoint(who, sid, **body):
        return api(who).post(f'/user/{sid}/moderator', body).status

    a = api(radmin)
    sid = user.session_id
    assert appoint(radmin, sid, rooms=['test-room'], moderator=True) == 200
    info = a.get('/room/test-room').json
    assert sid in info['moderators']
    assert api(user).get('/room/test-room').json['moderator'] is True
    assert api(user).get('/room/test-room/bans').status == 200

    assert appoint(radmin, sid, rooms=['test-room'], admin=True) == 200
    assert sid in a.get('/room/test-room').json['admins']
    assert appoint(radmin, sid, rooms=['test-room'], admin=False) == 200
    assert sid in a.get('/room/test-room').json['moderators']
    assert appoint(radmin, sid, rooms=['test-room'], moderator=False) == 200
    info = a.get('/room/test-room').json
    assert sid not in info['moderators'] + info['admins']

    # hidden moderators are listed to moderators only
    assert appoint(radmin, sid, rooms=['test-room'], moderator=True, visible=False) == 200
    assert a.get('/room/test-room').json['hidden_moderators'] == [sid]
    assert 'hidden_moderators' not in api(user2).get('/room/test-room').json

    # only admins of the room, not of other rooms or merely moderators
    assert appoint(radmin, user2.session_id, rooms=['room2'], moderator=True) == 403
    assert appoint(rmod, sid, rooms=['test-room'], moderator=True) == 403
    assert appoint(radmin, sid, **{'global': True, 'moderator': True}) == 403
    # a room that doesn't exist is a 404
    assert appoint(radmin, sid, rooms=['no-such-room'], moderator=True) == 404
    assert appoint(radmin, sid, rooms=['test-room', 'no-such-room'], moderator=True) == 404
    assert appoint(rmod, sid, rooms=['no-such-room'], moderator=True) == 404
    assert appoint(gadmin, sid, rooms=['no-such-room'], moderator=True) == 404
    assert appoint(radmin, sid, rooms=['test-room']) == 400

    # global admins can appoint anywhere, and global moderators
    assert appoint(gadmin, user2.session_id, rooms=['room2'], admin=True) == 200
    assert appoint(gadmin, user2.session_id, **{'global': True, 'moderator': True}) == 200
    assert api(user2).get('/moderators').status == 200

    app_entries = [e for e in audit_entries() if e['source'] == 'app']
    actions = [(e['action'], e['actor_session_id']) for e in app_entries]
    assert ('room.moderator_add', radmin.session_id) in actions
    assert ('room.moderator_remove', radmin.session_id) in actions
    assert ('global.moderator_add', gadmin.session_id) in actions


def test_ban_and_unban_in_rooms(api, radmin, rmod, room, room2, user):
    sid = user.session_id
    assert api(user).get('/room/test-room/messages/recent').status == 200

    r = api(rmod).post(f'/user/{sid}/ban', {'rooms': ['test-room']})
    assert r.status == 200 and r.json == {}
    assert api(user).get('/room/test-room/messages/recent').status == 403
    assert api(user).get('/room/room2/messages/recent').status == 200  # only in test-room
    assert api(rmod).get(f'/room/test-room/permissions/{sid}').json == {'banned': True}

    r = api(rmod).post(f'/user/{sid}/unban', {'rooms': ['test-room']})
    assert r.status == 200 and r.json == {}
    assert api(user).get('/room/test-room/messages/recent').status == 200

    # `*` is every room you moderate; a room you don't moderate can't be included
    assert api(rmod).post(f'/user/{sid}/ban', {'rooms': ['*']}).status == 200
    assert api(user).get('/room/test-room/messages/recent').status == 403
    assert api(user).get('/room/room2/messages/recent').status == 200
    assert api(rmod).post(f'/user/{sid}/unban', {'rooms': ['test-room', 'room2']}).status == 403
    assert api(radmin).post(f'/user/{sid}/unban', {'rooms': ['*']}).status == 200
    # a room that does not exist is a 404 (and then nothing is done in the other rooms)
    assert api(rmod).post(f'/user/{sid}/ban', {'rooms': ['no-such-room']}).status == 404
    r = api(rmod).post(f'/user/{sid}/ban', {'rooms': ['test-room', 'no-such-room']})
    assert r.status == 404
    assert api(rmod).post(f'/user/{sid}/unban', {'rooms': ['no-such-room']}).status == 404
    assert api(user).get('/room/test-room/messages/recent').status == 200

    # timed ban
    r = api(rmod).post(f'/user/{sid}/ban', {'rooms': ['test-room'], 'timeout': 600})
    assert r.status == 200
    assert api(user).get('/room/test-room/messages/recent').status == 403
    assert api(rmod).get(f'/room/test-room/futurePermissions/{sid}').json == [
        {'at': pytest.approx(time.time() + 600, abs=30), 'banned': False}
    ]

    assert api(rmod).post(f'/user/{sid}/ban', {}).status == 400
    r = api(rmod).post(f'/user/{sid}/ban', {'rooms': ['test-room'], 'timeout': 'x'})
    assert r.status == 400
    assert api(user).post(f'/user/{sid}/ban', {'rooms': ['test-room']}).status == 403

    bans = [e for e in audit_entries('room.ban') if e['source'] == 'app']
    assert [e['actor_session_id'] for e in bans] == [rmod.session_id] * 3
    assert [e['target_session_id'] for e in bans] == [sid] * 3
    assert {e['action'] for e in audit_entries() if e['source'] == 'app'} >= {'room.unban'}


def test_global_ban_and_unban(api, gadmin, gmod, rmod, room, user):
    sid = user.session_id
    assert api(rmod).post(f'/user/{sid}/ban', {'global': True}).status == 403
    assert api(gmod).post(f'/user/{sid}/ban', {'global': True}).status == 200
    assert api(user).get('/room/test-room').status == 403  # banned users are refused entirely
    assert api(gmod).get('/room/test-room/bans').json == []  # (room bans are separate)
    assert api(gadmin).post(f'/user/{sid}/unban', {'global': True}).status == 200
    assert api(user).get('/room/test-room').status == 200


def test_user_permissions_and_future_permissions(api, radmin, rmod, room, user):
    sid = user.session_id
    perms = f'/room/test-room/permissions/{sid}'
    future = f'/room/test-room/futurePermissions/{sid}'
    a = api(rmod)

    assert a.get(perms).json == {}
    r = a.post(perms, {'write': False, 'upload': False})
    assert r.json == {'write': False, 'upload': False}
    assert a.get(perms).json == {'write': False, 'upload': False}
    assert api(user).get('/room/test-room').json['write'] is False
    assert a.get('/room/test-room/permissions').json[sid] == {'write': False, 'upload': False}

    r = a.post(future, {'write': True, 'in': 3600})
    assert r.status == 200
    assert r.json == [{'at': pytest.approx(time.time() + 3600, abs=30), 'write': True}]
    assert a.get(future).json == r.json
    fut_all = a.get('/room/test-room/futurePermissions').json
    assert fut_all == [dict(r.json[0], session_id=sid)]

    # restoring a default (this also drops the scheduled change; what is left of it is an empty
    # row that has no effect)
    assert a.post(perms, {'default_write': True}).json == {'upload': False}
    assert all('write' not in f for f in a.get(future).json)
    assert api(user).get('/room/test-room').json['write'] is True

    assert a.post(perms, {'write': True, 'default_write': True}).status == 400
    assert a.post(future, {'write': True}).status == 400
    assert a.post(future, {'in': 5}).status == 400
    assert api(user).get(perms).status == 403
    assert api(user).post(perms, {'write': True}).status == 403
    assert api().get(perms).status == 401


def test_read_messages_and_moderate_them(api, radmin, rmod, room, user, user2, no_rate_limit):
    posts = [
        room.add_post(user if i % 2 else user2, content(f'm{i}'), pad64(f's{i}')) for i in range(6)
    ]
    ids = [p['id'] for p in posts]

    a = api(radmin)
    r = a.get('/room/test-room/messages/recent?limit=4')
    assert r.status == 200
    assert [m['id'] for m in r.json] == ids[::-1][:4]
    assert r.json[0]['data'] == utils.encode_base64(posts[-1]['data'])
    assert r.json[0]['session_id'] == user.session_id

    r = a.get(f'/room/test-room/messages/before/{ids[3]}')
    assert [m['id'] for m in r.json] == ids[2::-1]

    # moderators delete any message; the deleted message is gone from reading
    assert api(rmod).delete(f'/room/test-room/message/{ids[5]}').status == 200
    assert [m['id'] for m in a.get('/room/test-room/messages/recent').json] == ids[4::-1]
    assert a.delete(f'/room/test-room/message/{ids[5]}').status == 404
    assert api(user).delete(f'/room/test-room/message/{ids[0]}').status == 403  # (user2's)

    # delete everything a user ever posted (user posted odd messages: ids[1], ids[3], ...)
    assert a.delete(f'/room/test-room/all/{user.session_id}').status == 200
    left = a.get('/room/test-room/messages/recent').json
    assert [m['id'] for m in left] == [ids[4], ids[2], ids[0]]
    assert a.delete(f'/room/test-room/all/{user.session_id}').status == 404  # nothing left
    assert api(user).delete(f'/room/test-room/all/{user2.session_id}').status == 403

    actions = {e['action'] for e in audit_entries() if e['source'] == 'app'}
    assert {'message.delete', 'message.delete_all'} <= actions


def test_pin_and_unpin(api, radmin, rmod, room, user, no_rate_limit):
    ids = [room.add_post(user, content(f'p{i}'), pad64('s'))['id'] for i in range(3)]
    a = api(radmin)

    assert api(rmod).post(f'/room/test-room/pin/{ids[0]}').status == 403  # admins only
    assert a.post(f'/room/test-room/pin/{ids[0]}').json == {}
    assert a.post(f'/room/test-room/pin/{ids[1]}').status == 200
    assert a.post(f'/room/test-room/pin/{ids[2]}').status == 200
    pinned = a.get('/room/test-room').json['pinned_messages']
    assert [p['id'] for p in pinned] == ids
    assert all(p['pinned_by'] == radmin.session_id for p in pinned)
    assert [p['id'] for p in api(user).get('/room/test-room').json['pinned_messages']] == ids

    assert a.post(f'/room/test-room/unpin/{ids[1]}').status == 200
    assert [p['id'] for p in a.get('/room/test-room').json['pinned_messages']] == [ids[0], ids[2]]
    assert a.post('/room/test-room/unpin/all').status == 200
    assert 'pinned_messages' not in a.get('/room/test-room').json
    assert a.post('/room/test-room/pin/99999').status == 404


# --- CORS -----------------------------------------------------------------------------------------

ORIGIN = 'https://admin.example.net'
OTHER_ORIGIN = 'http://localhost:8080'
CORS_ALLOW_HEADERS = (
    'Content-Type, Content-Disposition, X-BSGS-Pubkey, X-BSGS-Nonce, X-BSGS-Timestamp, '
    'X-BSGS-Signature'
)


@pytest.fixture
def cors():
    """Enables CORS for ORIGIN and OTHER_ORIGIN (as [admin] cors_origins would)"""
    with config_override(ADMIN_CORS_ORIGINS=(ORIGIN, OTHER_ORIGIN)):
        yield


def cors_headers(r):
    return {k.lower(): v for k, v in r.headers if k.lower().startswith('access-control')}


def assert_cors_headers(r, origin):
    assert r.headers['Access-Control-Allow-Origin'] == origin
    assert 'Origin' in [v.strip() for v in r.headers['Vary'].split(',')]
    assert r.headers['Access-Control-Allow-Methods'] == 'GET, POST, PUT, DELETE, OPTIONS'
    assert r.headers['Access-Control-Allow-Headers'] == CORS_ALLOW_HEADERS
    assert r.headers['Access-Control-Expose-Headers'] == 'Content-Disposition, Content-Length'
    assert r.headers['Access-Control-Max-Age'] == '600'
    assert 'Access-Control-Allow-Credentials' not in r.headers
    assert set(cors_headers(r)) == {
        'access-control-allow-origin',
        'access-control-allow-methods',
        'access-control-allow-headers',
        'access-control-expose-headers',
        'access-control-max-age',
    }


def test_cors_is_off_by_default(client, room, gadmin):
    assert config.ADMIN_CORS_ORIGINS == ()

    def non_date(r):
        return sorted((k, v) for k, v in r.headers if k.lower() != 'date')

    for path in ('/capabilities', '/room/test-room', '/moderators', '/no/such/path'):
        plain = client.get(path)
        with_origin = client.get(path, headers={'Origin': ORIGIN})
        assert cors_headers(with_origin) == {}
        assert non_date(with_origin) == non_date(plain)
        assert with_origin.status_code == plain.status_code

    h = auth.x_bsgs(gadmin.ed_key, crypto.server_pubkey, 'GET', '/moderators')
    r = client.get('/moderators', headers={**h, 'Origin': ORIGIN})
    assert r.status_code == 200 and cors_headers(r) == {} and 'Vary' not in r.headers

    # A preflight is not answered: it gets whatever the server said before CORS existed
    pre = {
        'Origin': ORIGIN,
        'Access-Control-Request-Method': 'PUT',
        'Access-Control-Request-Headers': 'x-bsgs-pubkey',
    }
    r = client.options('/room/test-room', headers=pre)
    assert r.status_code != 204 and cors_headers(r) == {}
    assert non_date(r) == non_date(client.options('/room/test-room'))


def test_cors_simple_request(client, cors, room, radmin):
    r = client.get('/capabilities', headers={'Origin': ORIGIN})
    assert r.status_code == 200
    assert_cors_headers(r, ORIGIN)

    # signed requests, with the headers the app sends
    path = '/room/test-room/bans'
    h = auth.x_bsgs(radmin.ed_key, crypto.server_pubkey, 'GET', path)
    r = client.get(path, headers={**h, 'Origin': ORIGIN})
    assert r.status_code == 200 and r.json == []
    assert_cors_headers(r, ORIGIN)

    body = json.dumps({'name': 'From the web'}).encode()
    h = auth.x_bsgs(radmin.ed_key, crypto.server_pubkey, 'PUT', '/room/test-room', body)
    r = client.put(
        '/room/test-room',
        data=body,
        headers={**h, 'Origin': OTHER_ORIGIN, 'Content-Type': 'application/json'},
    )
    assert r.status_code == 200
    assert_cors_headers(r, OTHER_ORIGIN)  # each origin is echoed as it is, never `*`
    assert client.get('/room/test-room').json['name'] == 'From the web'


def test_cors_exposes_download_headers(client, cors, room, radmin):
    # The web app reads the name and size of a file from the headers of the download response
    path = '/room/test-room/file'
    data = b'file data' * 100
    h = auth.x_bsgs(radmin.ed_key, crypto.server_pubkey, 'POST', path, data)
    h['Content-Disposition'] = "attachment; filename*=UTF-8''my%20file.png"
    r = client.post(path, data=data, headers={**h, 'Origin': ORIGIN})
    assert r.status_code == 201
    assert_cors_headers(r, ORIGIN)

    path = f'/room/test-room/file/{r.json["id"]}'
    r = client.get(path, headers={'Origin': OTHER_ORIGIN})
    assert r.status_code == 200 and r.data == data
    assert_cors_headers(r, OTHER_ORIGIN)
    exposed = {x.strip().lower() for x in r.headers['Access-Control-Expose-Headers'].split(',')}
    assert exposed == {'content-disposition', 'content-length'}
    # (which the response does have, to be read)
    assert r.headers['Content-Disposition'] == "attachment; filename*=UTF-8''my%20file.png"
    assert r.headers['Content-Length'] == str(len(data))

    # Nothing is exposed to an origin that is not allowed, nor without one
    r = client.get(path, headers={'Origin': 'https://evil.example'})
    assert 'Access-Control-Expose-Headers' not in r.headers
    assert 'Access-Control-Expose-Headers' not in client.get(path).headers


@pytest.mark.parametrize(
    'method,path,status',
    [
        ('GET', '/moderators', 401),
        ('GET', '/no/such/path', 404),
        ('GET', '/room/no-such-room', 404),
        ('PUT', '/room/no-such-room', 404),
        ('POST', '/rooms', 401),
        ('GET', '/room/test-room/bans', 401),
    ],
)
def test_cors_headers_on_error_responses(client, cors, room, method, path, status):
    # so that the browser lets the app see the status code of a refusal
    r = client.open(path, method=method, headers={'Origin': ORIGIN})
    assert r.status_code == status
    assert_cors_headers(r, ORIGIN)


@pytest.mark.parametrize(
    'path',
    [
        '/capabilities',
        '/rooms',
        '/room/test-room',
        '/room/test-room/bans',
        '/room/test-room/file',
        '/room/no-such-room',
        '/audit',
        '/beldex/v4/lsrpc',
        '/no/such/path',
        '/',
    ],
)
def test_cors_preflight(client, cors, room, path):
    pre = {
        'Origin': ORIGIN,
        'Access-Control-Request-Method': 'POST',
        'Access-Control-Request-Headers': 'content-type,x-bsgs-pubkey,x-bsgs-signature',
    }
    r = client.options(path, headers=pre)
    assert r.status_code == 204
    assert r.data == b''
    assert_cors_headers(r, ORIGIN)


def test_cors_preflight_is_never_authenticated(client, cors, room, banned_user):
    pre = {'Origin': ORIGIN, 'Access-Control-Request-Method': 'GET'}
    good = auth.x_bsgs(banned_user.ed_key, crypto.server_pubkey, 'OPTIONS', '/rooms')

    # None of what the auth hook would refuse stops the preflight: broken headers (400), a bad
    # signature (401), a banned user (403)
    garbage = {'X-BSGS-Pubkey': 'not-a-key'}
    badsig = dict(good, **{'X-BSGS-Signature': utils.encode_base64(bytes(64))})
    for h in (garbage, badsig, good):
        # (without the Origin these are indeed refused)
        assert client.options('/rooms', headers=h).status_code in (400, 401, 403)
        r = client.options('/rooms', headers={**h, **pre})
        assert r.status_code == 204, h
        assert_cors_headers(r, ORIGIN)


@pytest.mark.parametrize(
    'origin',
    [
        'https://evil.example',
        'https://admin.example.net.evil.example',
        'https://evil.example/https://admin.example.net',
        'https://admin.example.net/',
        'https://admin.example.net:443',
        'http://admin.example.net',
        'https://ADMIN.EXAMPLE.NET',
        'https://sub.admin.example.net',
        'http://localhost',
        'null',
        '*',
        '',
    ],
)
def test_cors_other_origins_get_nothing(client, cors, room, radmin, origin):
    r = client.get('/capabilities', headers={'Origin': origin})
    assert r.status_code == 200
    assert cors_headers(r) == {}

    path = '/room/test-room/bans'
    h = auth.x_bsgs(radmin.ed_key, crypto.server_pubkey, 'GET', path)
    r = client.get(path, headers={**h, 'Origin': origin})
    assert r.status_code == 200 and cors_headers(r) == {}

    pre = {'Origin': origin, 'Access-Control-Request-Method': 'GET'}
    r = client.options('/room/test-room', headers=pre)
    assert r.status_code != 204 and cors_headers(r) == {}
    assert client.options('/no/such/path', headers=pre).status_code != 204


def test_cors_origin_header_absent(client, cors, room):
    r = client.get('/capabilities')
    assert cors_headers(r) == {} and 'Vary' not in r.headers
    assert client.options('/room/test-room').status_code != 204


def test_cors_caches_are_told_about_the_origin(client, cors, room):
    # An answer to a request from a non-matching origin differs from the one a matching origin gets
    for origin in ('https://evil.example', ORIGIN):
        r = client.get('/capabilities', headers={'Origin': origin})
        assert [v.strip() for v in r.headers['Vary'].split(',')] == ['Origin']


def test_cors_config_is_read_per_request(client, room):
    assert cors_headers(client.get('/capabilities', headers={'Origin': ORIGIN})) == {}
    with config_override(ADMIN_CORS_ORIGINS=(ORIGIN,)):
        assert_cors_headers(client.get('/capabilities', headers={'Origin': ORIGIN}), ORIGIN)
        assert cors_headers(client.get('/capabilities', headers={'Origin': OTHER_ORIGIN})) == {}
    assert cors_headers(client.get('/capabilities', headers={'Origin': ORIGIN})) == {}


def test_cors_with_onion_requests(client, cors, room, radmin):
    # A browser can call the onion endpoint directly (e.g. through a gateway); the CORS headers are
    # for that outer request only, not for the request carried inside it.
    path = '/room/test-room/bans'
    h = auth.x_bsgs(radmin.ed_key, crypto.server_pubkey, 'GET', path)
    req = {'method': 'GET', 'endpoint': path, 'headers': h}
    payload = build_payload(req, v=4, enc_type='xchacha20')

    r = client.post('/beldex/v4/lsrpc', data=payload, headers={'Origin': ORIGIN})
    assert r.status_code == 200
    assert_cors_headers(r, ORIGIN)
    info, body = decrypt_reply(r.data, v=4, enc_type='xchacha20')
    assert info['code'] == 200 and json.loads(body) == []
    assert not [k for k in info['headers'] if k.startswith('access-control')]
    assert 'vary' not in info['headers']

    # and the inner request's own headers can't ask for anything:
    h = auth.x_bsgs(radmin.ed_key, crypto.server_pubkey, 'GET', path)
    req['headers'] = {**h, 'Origin': OTHER_ORIGIN}
    payload = build_payload(req, v=4, enc_type='xchacha20')
    r = client.post('/beldex/v4/lsrpc', data=payload)
    assert cors_headers(r) == {}
    info, body = decrypt_reply(r.data, v=4, enc_type='xchacha20')
    assert info['code'] == 200
    assert not [k for k in info['headers'] if k.startswith('access-control')]


def test_cors_preflight_hook_comes_first(client):
    from bsgs.routes import admin

    assert client.application.before_request_funcs[None][0] is admin.cors_before_request


# --- [admin] cors_origins in the config file ------------------------------------------------------


def load_ini(tmp_path, monkeypatch, text):
    ini = tmp_path / 'test.ini'
    ini.write_text(text)
    monkeypatch.setenv('BSGS_CONFIG', str(ini))
    config.load_config()


def test_config_cors_origins(tmp_path, monkeypatch):
    with config_override(ADMIN_CORS_ORIGINS=()):
        load_ini(
            tmp_path,
            monkeypatch,
            """
[admin]
cors_origins =
    https://admin.example.net

    http://LocalHost:8080
  https://other.example
""",
        )
        assert config.ADMIN_CORS_ORIGINS == (
            'https://admin.example.net',
            'http://localhost:8080',
            'https://other.example',
        )
        load_ini(tmp_path, monkeypatch, "[admin]\ncors_origins = https://one.example\n")
        assert config.ADMIN_CORS_ORIGINS == ('https://one.example',)
        load_ini(tmp_path, monkeypatch, "[admin]\ncors_origins =\n")
        assert config.ADMIN_CORS_ORIGINS == ()


@pytest.mark.parametrize(
    'value',
    [
        '*',
        'https://*.example.net',
        'https://admin.example.net/',
        'https://admin.example.net/app',
        'admin.example.net',
        'ftp://admin.example.net',
        'null',
        'https://a.example, https://b.example',
        'https://a.example\n    https://b.example/',
    ],
)
def test_config_cors_origins_invalid(tmp_path, monkeypatch, value):
    value = value.replace('\n', '\n    ')
    with config_override(ADMIN_CORS_ORIGINS=()):
        with pytest.raises(RuntimeError, match='cors_origins'):
            load_ini(tmp_path, monkeypatch, f"[admin]\ncors_origins =\n    {value}\n")
        assert config.ADMIN_CORS_ORIGINS == ()


def test_sample_config_documents_cors_origins(tmp_path, monkeypatch):
    import os

    sample = open(os.path.join(os.path.dirname(__file__), '..', 'bsgs.ini.sample')).read()
    assert '[admin]' in sample

    # With the [admin] example uncommented, the sample is a valid configuration
    lines, in_admin = [], False
    for line in sample.splitlines():
        if line.startswith('['):
            in_admin = line == '[admin]'
        if line.startswith('[') and not in_admin:
            continue
        if in_admin and line.startswith(';') and ('cors_origins' in line or 'http' in line):
            line = line[1:]
        if in_admin:
            lines.append(line)
    with config_override(ADMIN_CORS_ORIGINS=()):
        load_ini(tmp_path, monkeypatch, '\n'.join(lines))
        assert config.ADMIN_CORS_ORIGINS == ('https://admin.example.net', 'http://localhost:8080')


# --- End to end -----------------------------------------------------------------------------------


def test_group_administration_workflow(api, gadmin, db):
    """What the administration app does, start to finish, with nothing but BChat keys."""
    owner = api(gadmin)
    helper_user = SeedUser(bytes(range(32)))  # the documented example key
    helper = api(helper_user)

    # The global admin creates a group and gives it a look
    r = owner.post('/rooms', {'token': 'dev-chat', 'name': 'Dev chat', 'description': 'Dev talk'})
    assert r.status == 201
    image = owner.post('/room/dev-chat/file', body=b'\x89PNG...').json['id']
    assert owner.put('/room/dev-chat', {'image': image, 'default_write': False}).status == 200

    # ... and appoints a group admin by their BChat ID.  They can't do anything yet:
    assert helper.get('/room/dev-chat').json.get('admin') is None
    assert helper.put('/room/dev-chat', {'name': 'Mine now'}).status == 403
    r = owner.post(f'/user/{helper_user.session_id}/moderator', {'rooms': ['dev-chat'], 'admin': 1})
    assert r.status == 200

    # The group admin runs the group
    info = helper.get('/room/dev-chat').json
    assert info['admin'] and info['image_id'] == image and info['default_write'] is False
    assert helper.put('/room/dev-chat', {'name': 'Dev chat!', 'default_write': True}).status == 200
    victim = seed_user(60)
    assert api(victim).get('/room/dev-chat').json['write'] is True
    r = helper.post(f'/user/{victim.session_id}/ban', {'rooms': ['dev-chat'], 'timeout': 3600})
    assert r.status == 200
    bans = helper.get('/room/dev-chat/bans').json
    assert [b['session_id'] for b in bans] == [victim.session_id]
    assert api(victim).get('/room/dev-chat/messages/recent').status == 403
    stats = helper.get('/room/dev-chat/stats').json
    assert stats['attachments'] == {'count': 1, 'size': 7}
    assert helper.get('/room/dev-chat/filtered').json == []
    assert helper.get('/moderators').status == 403
    assert helper.post('/rooms', {'token': 'mine', 'name': 'x'}).status == 403

    # Their audit log shows what they did, and none of the owner's server-wide business
    log = helper.get('/audit?room=dev-chat').json
    assert [(e['action'], e['actor']) for e in log[:2]] == [
        ('room.ban', helper_user.session_id),
        ('room.default_write', helper_user.session_id),
    ]
    assert {e['room'] for e in log} == {'dev-chat'}
    assert helper.get('/audit').status == 400

    # The owner sees everything, and finally removes the group
    assert owner.get('/audit').json[0]['action'] == 'room.ban'
    assert owner.delete('/room/dev-chat').status == 200
    assert helper.get('/room/dev-chat').status == 404
    assert owner.get('/audit').json[0]['action'] == 'room.delete'


@pytest.mark.parametrize('enc_type', ['xchacha20', 'aes-gcm'])
def test_onion_v4_update_room(client, radmin, rmod, room, user, enc_type):
    def onion(who):
        return Api(client, who, 'onion', enc_type)

    r = onion(radmin).put('/room/test-room', {'name': 'Via onion', 'default_upload': False})
    assert r.status == 200 and r.json == {}
    assert r.headers == {'content-type': 'application/json'}
    info = onion(radmin).get('/room/test-room').json
    assert info['name'] == 'Via onion' and info['default_upload'] is False
    # the same room, read over plain HTTP
    assert Api(client, radmin, 'direct').get('/room/test-room').json == info

    e = last_audit('room.name')
    assert (e['actor_session_id'], e['source']) == (radmin.session_id, 'app')

    # permissions are those of the key that signed inside the onion request
    assert onion(rmod).put('/room/test-room', {'name': 'x'}).status == 403
    assert onion(user).put('/room/test-room', {'name': 'x'}).status == 403
    assert onion(None).put('/room/test-room', {'name': 'x'}).status == 401
    assert onion(radmin).put('/room/test-room', {}).status == 400
    assert onion(radmin).get('/room/test-room').json['name'] == 'Via onion'


@pytest.mark.parametrize('enc_type', ['xchacha20', 'aes-gcm'])
def test_onion_v4_ban(client, radmin, rmod, room, user, user2, enc_type):
    def onion(who):
        return Api(client, who, 'onion', enc_type)

    r = onion(rmod).post(f'/user/{user.session_id}/ban', {'rooms': ['test-room'], 'timeout': 90})
    assert r.status == 200 and r.json == {}
    assert onion(user).get('/room/test-room/messages/recent').status == 403
    bans = onion(rmod).get('/room/test-room/bans').json
    assert [b['session_id'] for b in bans] == [user.session_id]
    assert bans[0]['expires'] == pytest.approx(time.time() + 90, abs=30)

    e = last_audit('room.ban')
    assert (e['actor_session_id'], e['target_session_id'], e['source']) == (
        rmod.session_id,
        user.session_id,
        'app',
    )

    r = onion(user).post(f'/user/{user2.session_id}/ban', {'rooms': ['test-room']})
    assert r.status == 403
    r = onion(rmod).post(f'/user/{user.session_id}/unban', {'rooms': ['test-room']})
    assert r.status == 200
    assert onion(user).get('/room/test-room/messages/recent').status == 200
    assert onion(rmod).get('/room/test-room/bans').json == []


def test_onion_v4_wrong_key_is_refused(client, radmin, room):
    # A request signed for a different path or body than the one in the onion request is refused
    h = auth.x_bsgs(radmin.ed_key, crypto.server_pubkey, 'PUT', '/room/test-room', b'{"name":"A"}')
    req = {'method': 'PUT', 'endpoint': '/room/test-room', 'headers': h}
    req['headers']['Content-Type'] = 'application/json'
    payload = build_payload(req, b'{"name":"B"}', v=4, enc_type='xchacha20')
    r = client.post('/beldex/v4/lsrpc', data=payload)
    info, _ = decrypt_reply(r.data, v=4, enc_type='xchacha20')
    assert info['code'] == 401
    assert room.name == 'Test room' and query("SELECT name FROM rooms").first()[0] == 'Test room'


# --- docs/admin-api.md ----------------------------------------------------------------------------


def doc_signing_code():
    """The `sign_headers` function of the worked example in docs/admin-api.md"""
    import os
    import re

    path = os.path.join(os.path.dirname(__file__), '..', 'docs', 'admin-api.md')
    text = open(path).read()
    code = re.search(r"```python\n# sign-example\n(.*?)```", text, re.S).group(1)
    ns = {}
    exec(code, ns)
    return text, ns['sign_headers']


def test_documented_signing_example(db):
    text, sign_headers = doc_signing_code()
    seed = bytes(range(32))
    server_pubkey = bytes.fromhex('fedcba9876543210' * 4)
    nonce = bytes(range(16))

    def sign(method, path, body=b''):
        return sign_headers(seed, server_pubkey, method, path, body, nonce, 1700000000)

    h = sign('GET', '/room/test-room/bans')
    assert h['X-BSGS-Pubkey'] == '00' + SigningKey(seed).verify_key.encode().hex()
    assert h['X-BSGS-Nonce'] == 'AAECAwQFBgcICQoLDA0ODw==' and nonce.hex() in text
    assert h['X-BSGS-Timestamp'] == '1700000000'
    assert f"X-BSGS-Pubkey: {h['X-BSGS-Pubkey']}" in text
    assert f"X-BSGS-Signature: {h['X-BSGS-Signature']}" in text

    body = b'{"name":"New name"}'
    assert len(body) == 19
    h = sign('PUT', '/room/test-room', body)
    assert blake2b(body, digest_size=64).hex() in text
    assert f"X-BSGS-Signature: {h['X-BSGS-Signature']}" in text

    h = sign('GET', '/audit?room=test-room&limit=50')
    assert h['X-BSGS-Signature'] in text

    u = SeedUser(seed)
    assert u.pubkey_header in text and u.session_id in text
    assert u.ed_key.verify_key.encode().hex() in text
    assert 'fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210' in text


def test_documented_signing_code_is_what_the_server_checks(client, room, radmin):
    """A request signed with the code of the documentation is accepted; the code signs like the
    helper of the test suite."""
    _, sign_headers = doc_signing_code()
    seed = bytes([3]) * 32  # radmin
    for method, path, body in [
        ('GET', '/room/test-room/bans', b''),
        ('GET', '/audit?room=test-room&limit=5', b''),
        ('PUT', '/room/test-room', b'{"name":"Documented"}'),
    ]:
        h = sign_headers(seed, crypto.server_pubkey_bytes, method, path, body)
        r = client.open(
            path,
            method=method,
            data=body or None,
            headers={**h, 'Content-Type': 'application/json'},
        )
        assert r.status_code == 200, (method, path)
    assert client.get('/room/test-room').json['name'] == 'Documented'

    h, nonce, ts, sig = auth.x_bsgs_raw(
        radmin.ed_key, crypto.server_pubkey, 'PUT', '/room/test-room', b'{"a":1}'
    )
    args = (seed, crypto.server_pubkey_bytes, 'PUT', '/room/test-room', b'{"a":1}', nonce, ts)
    ours = sign_headers(*args)
    assert ours['X-BSGS-Signature'] == h['X-BSGS-Signature']
    assert ours['X-BSGS-Pubkey'] == h['X-BSGS-Pubkey']
