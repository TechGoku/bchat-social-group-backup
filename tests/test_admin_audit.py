import json
import os
import sqlite3
import subprocess
import sys

import flask
import pytest
import sqlalchemy.exc

from bsgs import audit, web
from bsgs.db import query
from bsgs.model.user import SystemUser


def entries(action=None):
    rows = query(
        f"SELECT * FROM admin_audit_log {'WHERE action = :a' if action else ''} ORDER BY id",
        a=action,
    ).fetchall()
    return [dict(r) for r in rows]


def test_room_create_and_ban_are_audited(room, user, mod):
    room.ban_user(user, mod=mod, timeout=60)
    bans = entries('room.ban')
    assert len(bans) == 1
    e = bans[0]
    assert e['room'] == room.id and e['room_token'] == 'test-room'
    assert e['actor'] == mod.id and e['actor_session_id'] == mod.session_id
    assert e['target'] == user.id and e['target_session_id'] == user.session_id
    assert e['source'] == 'system'
    assert json.loads(e['details']) == {'timeout': 60}
    assert [x['action'] for x in entries()][:2] == ['room.create', 'room.moderator_add']
    assert audit.verify()['ok']


def test_public_app_actions_are_sourced_as_app(room, user, mod):
    with web.app.test_request_context():
        room.ban_user(user, mod=mod)
        room.unban_user(user, mod=mod)
    assert [e['source'] for e in entries() if e['action'] in ('room.ban', 'room.unban')] == [
        'app',
        'app',
    ]


def test_request_user_is_default_actor(room, user, admin):
    with web.app.test_request_context():
        flask.g.user = admin
        room.name = 'Renamed'
        room.ban_user(user, mod=admin)
    renamed, ban = entries('room.name')[0], entries('room.ban')[0]
    assert renamed['actor'] == admin.id and renamed['source'] == 'app'
    assert ban['actor'] == admin.id

    room.name = 'Renamed again'  # outside of any request:
    assert entries('room.name')[1]['actor'] is None


def test_cli_source_override(room, user):
    audit.SOURCE_OVERRIDE = 'cli'
    try:
        user.set_moderator(added_by=SystemUser(), admin=True)
    finally:
        audit.SOURCE_OVERRIDE = None
    e = entries('global.moderator_add')[0]
    assert e['source'] == 'cli'
    assert json.loads(e['details']) == {'admin': True, 'visible': False}


def test_own_post_deletion_not_audited_but_mod_deletion_is(room, user, mod, no_rate_limit):
    m1 = room.add_post(user, b'data1', b'x' * 64)
    m2 = room.add_post(user, b'data2', b'x' * 64)
    room.delete_posts([m1['id']], deleter=user)
    assert entries('message.delete') == []
    room.delete_posts([m2['id']], deleter=mod)
    e = entries('message.delete')
    assert len(e) == 1 and json.loads(e[0]['details']) == {'ids': [m2['id']]}
    # deleting nothing records nothing:
    room.delete_posts([m2['id']], deleter=mod)
    assert len(entries('message.delete')) == 1


def test_many_actions_chain(room, room2, user, user2, mod, admin):
    sysadmin = SystemUser()
    room.name = 'New name'
    room.description = 'New desc'
    room.default_write = False
    room.default_upload = False
    room.default_read = False
    room.default_accessible = False
    room.set_permissions(user, mod=mod, write=True)
    room.add_future_permission(user, at=1e10, mod=mod, write=False)
    room.clear_future_permissions(user, mod=mod, write=True)
    room.set_moderator(user2, added_by=admin)
    room.remove_moderator(user2, removed_by=admin)
    user.ban(banned_by=sysadmin, timeout=10)
    user.unban(unbanned_by=sysadmin)
    user2.set_moderator(added_by=sysadmin)
    user2.remove_moderator(removed_by=sysadmin)
    room2.delete()
    actions = [e['action'] for e in entries()]
    for a in (
        'room.name',
        'room.description',
        'room.default_write',
        'room.default_upload',
        'room.default_read',
        'room.default_accessible',
        'room.permissions',
        'room.future_add',
        'room.future_clear',
        'room.moderator_add',
        'room.moderator_remove',
        'global.ban',
        'global.unban',
        'global.moderator_add',
        'global.moderator_remove',
        'room.delete',
    ):
        assert a in actions
    ids = [e['id'] for e in entries()]
    assert ids == list(range(1, len(ids) + 1))
    v = audit.verify()
    assert v['ok'] and v['entries'] == len(ids)


def test_unchanged_setters_not_audited(room):
    n = len(entries())
    room.name = room.name
    room.default_read = room.default_read
    assert len(entries()) == n


def test_audit_log_is_append_only(room, db):
    with pytest.raises(sqlalchemy.exc.DatabaseError):
        with db.transaction():
            query("UPDATE admin_audit_log SET action = 'x'")
    with pytest.raises(sqlalchemy.exc.DatabaseError):
        with db.transaction():
            query("DELETE FROM admin_audit_log")
    assert audit.verify()['ok']


def disable_append_only(db):
    """What an attacker with full database access has to do before they can touch the log"""
    if db.engine.name == 'sqlite':
        query("DROP TRIGGER admin_audit_log_no_update")
        query("DROP TRIGGER admin_audit_log_no_delete")
    else:
        query("ALTER TABLE admin_audit_log DISABLE TRIGGER admin_audit_log_append_only")


def test_tampering_is_detected(room, user, mod, db):
    room.ban_user(user, mod=mod)
    room.unban_user(user, mod=mod)
    assert audit.verify()['ok']
    disable_append_only(db)
    query("UPDATE admin_audit_log SET details = '{}' WHERE action = 'room.ban'")
    bad_id = entries('room.ban')[0]['id']
    v = audit.verify()
    assert not v['ok'] and v['bad_id'] == bad_id and 'modified' in v['error']


def test_deleted_entries_are_detected(room, user, mod, db):
    room.ban_user(user, mod=mod)
    room.unban_user(user, mod=mod)
    room.name = 'last'
    n = len(entries())
    disable_append_only(db)

    # An entry in the middle:
    query("DELETE FROM admin_audit_log WHERE id = 3")
    v = audit.verify()
    assert not v['ok'] and v['bad_id'] == 4 and 'missing' in v['error']

    # ...or the last ones (truncating the log), which only the head record gives away:
    query("DELETE FROM admin_audit_log WHERE id > 3")
    v = audit.verify()
    assert not v['ok'] and 'chain head' in v['error']
    assert n > 3


def test_forged_and_reordered_entries_are_detected(room, user, mod, db):
    room.ban_user(user, mod=mod)
    room.unban_user(user, mod=mod)
    disable_append_only(db)

    # An entry appended with a perfectly valid hash, but that the chain head doesn't know about:
    last = entries()[-1]
    forged = dict(
        id=last['id'] + 1,
        at=1.0,
        actor=None,
        actor_session_id=None,
        source='app',
        action='room.unban',
        room=None,
        room_token=None,
        target=None,
        target_session_id=None,
        details='{}',
    )
    forged['prev_hash'] = last['hash']
    forged['hash'] = audit._entry_hash(last['hash'], audit._hash_fields(forged))
    query(
        """
        INSERT INTO admin_audit_log (id, at, actor, actor_session_id, source, action, room,
            room_token, target, target_session_id, details, prev_hash, hash)
        VALUES (:id, :at, :actor, :actor_session_id, :source, :action, :room, :room_token,
            :target, :target_session_id, :details, :prev_hash, :hash)
        """,
        **forged,
    )
    v = audit.verify()
    assert not v['ok'] and 'chain head' in v['error']

    # Swapping two entries' ids breaks the chain
    query("UPDATE admin_audit_log SET id = 99 WHERE id = 1")
    query("UPDATE admin_audit_log SET id = 1 WHERE id = 2")
    query("UPDATE admin_audit_log SET id = 2 WHERE id = 99")
    v = audit.verify()
    assert not v['ok'] and v['bad_id'] == 1


def test_rewriting_the_whole_chain_is_only_visible_in_the_head_hash(room, user, mod, db):
    room.ban_user(user, mod=mod, timeout=5)
    room.unban_user(user, mod=mod)
    recorded_head = audit.verify()['head']  # i.e. what `--audit-verify` printed and we noted down

    # Someone with full database access rewrites the ban's details and recomputes the whole chain
    # and the head record, so the database is self-consistent again...
    disable_append_only(db)
    prev = audit.GENESIS_HASH
    for row in entries():
        if row['action'] == 'room.ban':
            row['details'] = '{}'
        row['prev_hash'] = prev
        prev = row['hash'] = audit._entry_hash(prev, audit._hash_fields(row))
        query(
            "UPDATE admin_audit_log SET details = :details, prev_hash = :prev_hash, hash = :hash "
            "WHERE id = :id",
            **row,
        )
    query("UPDATE admin_audit_head SET hash = :h WHERE id = 0", h=prev)

    # ...so that is not detectable from the database alone, but the head hash no longer matches
    # the one that was recorded elsewhere.
    v = audit.verify()
    assert v['ok'] and v['head'] != recorded_head


def test_record_failure_does_not_break_action(room, user, mod, db, caplog):
    # Simulate a database that hasn't got the audit tables: the action must still succeed.
    query("DROP TABLE admin_audit_head")
    room.ban_user(user, mod=mod)
    assert room.get_bans() == [user.session_id]
    assert any('Failed to record audit log entry' in r.message for r in caplog.records)


def test_migration_adds_tables(room, db):
    from bsgs.migrations import audit_log
    from bsgs.migrations.exc import DatabaseUpgradeRequired

    for t in ('admin_audit_log', 'admin_audit_head'):
        query(f"DROP TABLE {t}")
    if db.engine.name != 'sqlite':
        query("DROP FUNCTION trigger_admin_audit_log_append_only()")
    db.metadata.clear()
    db.metadata.reflect(bind=db.engine, views=True)

    with pytest.raises(DatabaseUpgradeRequired):
        audit_log.migrate(web.appdb, check_only=True)
    with db.transaction():
        assert audit_log.migrate(web.appdb, check_only=False)
    db.metadata.clear()
    db.metadata.reflect(bind=db.engine, views=True)
    assert not audit_log.migrate(web.appdb, check_only=True)

    room.name = 'after migration'
    v = audit.verify()
    assert v['ok'] and v['entries'] == 1


def run_cli(tmp_path, *args):
    env = dict(os.environ, BSGS_CONFIG=str(tmp_path / 'bsgs.ini'))
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    env['PYTHONPATH'] = os.pathsep.join(filter(None, (root, env.get('PYTHONPATH'))))
    return subprocess.run(
        [sys.executable, '-mbsgs', *args], cwd=tmp_path, env=env, capture_output=True, text=True
    )


def test_cli_actions_are_audited_and_verifiable(tmp_path):
    db_path = tmp_path / 'bsgs.db'
    (tmp_path / 'bsgs.ini').write_text(
        f"[db]\nurl = sqlite:///{db_path}\n[crypto]\nkey_file = {tmp_path / 'key'}\n"
        f"[files]\nuploads_dir =\n"
    )
    assert run_cli(tmp_path, '--initialize').returncode == 0
    r = run_cli(tmp_path, '--audit-verify')
    assert r.returncode == 0 and 'Audit log intact: 0 entries' in r.stdout

    sid = 'bd' + '12' * 32
    assert run_cli(tmp_path, '--add-room', 'cli-room').returncode == 0
    mods = ('--admin', '--add-moderators', sid)
    assert run_cli(tmp_path, '--rooms', 'cli-room', *mods).returncode == 0
    assert run_cli(tmp_path, '--rooms', '+', '--add-moderators', sid).returncode == 0

    r = run_cli(tmp_path, '--audit-verify')
    assert r.returncode == 0 and 'Audit log intact: 3 entries' in r.stdout

    conn = sqlite3.connect(db_path)
    rows = conn.execute("SELECT source, action, room_token FROM admin_audit_log").fetchall()
    assert rows == [
        ('cli', 'room.create', 'cli-room'),
        ('cli', 'room.moderator_add', 'cli-room'),
        ('cli', 'global.moderator_add', None),
    ]

    # Tampering (which requires dropping the append-only trigger first) is detected:
    conn.execute("DROP TRIGGER admin_audit_log_no_update")
    conn.execute("UPDATE admin_audit_log SET action = 'room.nothing' WHERE id = 2")
    conn.commit()
    conn.close()
    r = run_cli(tmp_path, '--audit-verify')
    assert r.returncode == 6
    assert 'entry 2 has been modified' in r.stderr
