import pytest

from bsgs import cache, config, utils
from bsgs.db import query
from bsgs.model.room import Room
from bsgs.model.user import SystemUser
from perf_util import statements
from util import pad64


def compact_poll(client, user, cursors):
    """cursors: [(room, from_message_server_id, from_deletion_server_id)]"""
    token = utils.make_legacy_token(user.session_id).hex()
    r = client.post(
        '/legacy/compact_poll',
        json={
            'requests': [
                {
                    'room_id': room.token,
                    'auth_token': token,
                    'from_message_server_id': msg_id,
                    'from_deletion_server_id': del_id,
                }
                for room, msg_id, del_id in cursors
            ]
        },
    )
    assert r.status_code == 200
    return r.json['results']


def post(room, user, n, **kwargs):
    return room.add_post(user, f"data {n}".encode(), pad64(f"sig {n}"), **kwargs)


@pytest.fixture
def rooms(room, room2, user2, mod, no_rate_limit):
    """Two rooms with messages (including a whisper and a deletion) and a hidden room admin"""
    room.set_moderator(user2, added_by=SystemUser(), admin=True, visible=False)
    ids = {}
    for r in (room, room2):
        ids[r.token] = [post(r, user2, i)['id'] for i in range(1, 6)]
    post(room, mod, 6, whisper_to=user2)
    room.delete_posts([ids['test-room'][1]], mod)
    return room, room2


def all_cursors(rooms):
    out = []
    for room in rooms:
        r = Room(token=room.token)
        top = query("SELECT MAX(id) FROM messages WHERE room = :r", r=room.id).first()[0]
        for after in (1, top - 1, top, top + 1):
            for deleted in (
                0,
                1,
                r.message_sequence - 1,
                r.message_sequence,
                r.message_sequence + 5,
            ):
                out.append((room, after, deleted))
    return out


def test_responses_unchanged_by_the_caches(client, rooms, user, user2, mod, monkeypatch):
    cursors = all_cursors(rooms)
    results = {}
    for name, on in (('off', False), ('on', True), ('warm', True)):
        monkeypatch.setattr(config, 'POLL_CACHE', on)
        monkeypatch.setattr(config, 'MODS_CACHE_TTL', 10.0 if on else 0)
        monkeypatch.setattr(config, 'ACTIVITY_WRITE_INTERVAL', 60.0 if on else 0)
        if name != 'warm':
            cache.clear_all()
        results[name] = {u.session_id: compact_poll(client, u, cursors) for u in (user, user2, mod)}

    assert results['on'] == results['off']
    assert results['warm'] == results['off']
    # Not vacuous: there are messages, whispers, deletions and mods in there
    res = results['off'][user2.session_id]
    assert any(r['messages'] for r in res)
    assert any(r['deletions'] for r in res)
    assert any(r['moderators'] for r in res)
    assert any(len(r['messages']) == 0 for r in res)


def test_new_post_and_deletion_show_up_on_the_next_poll(client, rooms, user, user2, mod):
    room, room2 = rooms
    top = query("SELECT MAX(id) FROM messages WHERE room = :r", r=room.id).first()[0]
    seq = Room(token=room.token).message_sequence
    cursors = [(room, top, seq), (room2, 10**6, 10**6)]

    assert compact_poll(client, user, cursors)[0]['messages'] == []
    assert compact_poll(client, user, cursors)[0]['deletions'] == []

    new = post(room, user2, 100)
    res = compact_poll(client, user, cursors)[0]
    assert [m['server_id'] for m in res['messages']] == [new['id']]

    room.delete_posts([new['id']], mod)
    res = compact_poll(client, user, [(room, new['id'], seq)])[0]
    assert res['messages'] == []
    assert [d['deleted_message_id'] for d in res['deletions']] == [new['id']]


def test_steady_state_poll_is_cheap(db, client, rooms, user):
    room, room2 = rooms
    cursors = []
    for r in (room, room2):
        top = query("SELECT MAX(id) FROM messages WHERE room = :r", r=r.id).first()[0]
        cursors.append((r, top, Room(token=r.token).message_sequence))

    compact_poll(client, user, cursors)  # first poll: fills the caches and does the first writes

    with statements(db) as sql:
        res = compact_poll(client, user, cursors)
    assert all(r['messages'] == [] and r['deletions'] == [] for r in res)

    writes = [s for s in sql if s.split()[0].upper() in ('INSERT', 'UPDATE', 'DELETE')]
    assert writes == []
    # One user lookup for the whole request, then per room just the room and the permissions:
    assert len([s for s in sql if 'FROM users WHERE session_id' in s]) == 1
    assert len([s for s in sql if 'FROM rooms WHERE token' in s]) == 2
    assert len([s for s in sql if 'FROM user_permissions' in s]) == 2
    assert len(sql) == 5, sql


def test_banned_user_is_refused_every_time(client, rooms, user):
    room, room2 = rooms
    cursors = [(room, 1, 0), (room2, 1, 0)]
    assert [r['status_code'] for r in compact_poll(client, user, cursors)] == [200, 200]

    room.ban_user(user, mod=SystemUser())
    res = compact_poll(client, user, cursors)
    assert [r['status_code'] for r in res] == [403, 200]
    assert res[0]['messages'] == [] and res[0]['deletions'] == [] and res[0]['moderators'] == []

    room.unban_user(user, mod=SystemUser())
    assert [r['status_code'] for r in compact_poll(client, user, cursors)] == [200, 200]


def test_unknown_room_and_bad_token(client, rooms, user):
    room, _ = rooms
    token = utils.make_legacy_token(user.session_id).hex()
    r = client.post(
        '/legacy/compact_poll',
        json={
            'requests': [
                {'room_id': 'nonexistent', 'auth_token': token},
                {'room_id': room.token, 'auth_token': '00' * 10},
            ]
        },
    )
    assert r.status_code == 200
    assert [x['status_code'] for x in r.json['results']] == [404, 401]
