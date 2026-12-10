import pytest

from bsgs import cache, config
from bsgs.db import query
from bsgs.model.room import Room
from bsgs.model.user import SystemUser
from perf_util import clock, statements  # noqa: F401


def fresh(room):
    """A freshly loaded Room, like each request gets"""
    return Room(token=room.token)


def mods_as(room, viewer):
    return fresh(room).get_mods(viewer)


def sql_get_mods(room, viewer):
    """What get_mods() computed before it was cached: straight from the view"""
    r = fresh(room)
    clause = "" if r.check_moderator(viewer) else "AND visible_mod"
    rows = query(
        f"""
        SELECT session_id, visible_mod, admin FROM room_moderators
        WHERE room = :r {clause} ORDER BY session_id
        """,
        r=room.id,
    )
    m, hm, a, ha = [], [], [], []
    for sid, visible, admin in rows:
        if sid[0:2] == "ff":
            continue
        ((a if admin else m) if visible else (ha if admin else hm)).append(sid)
    return m, a, hm, ha


@pytest.fixture
def populated(room, room2, user, user2, mod, admin, global_mod, global_admin):
    """Visible and hidden, room and global, moderators and admins"""
    room.set_moderator(user2, added_by=SystemUser(), visible=False)  # hidden room mod
    return room


def test_matches_the_view_for_every_viewer(populated, user, user2, mod, admin, global_mod):
    for viewer in (None, user, user2, mod, admin, global_mod):
        # Twice: once uncached, once cached
        for _ in range(2):
            assert mods_as(populated, viewer) == sql_get_mods(populated, viewer)

    # make sure that this was a meaningful test
    m, a, hm, ha = mods_as(populated, mod)
    assert m and a and hm and ha


def test_cached_raw_rows_do_not_leak_hidden_mods(populated, user, user2, mod, admin, global_mod):
    """The cache holds hidden mods too; who gets to see them is decided on every call"""
    # A moderator populates the cache first:
    m, a, hm, ha = mods_as(populated, mod)
    assert user2.session_id in hm and global_mod.session_id in hm
    assert ha  # the global admin

    for viewer in (None, user):
        m2, a2, hm2, ha2 = mods_as(populated, viewer)
        assert hm2 == [] and ha2 == []
        assert user2.session_id not in m2 + a2
        assert global_mod.session_id not in m2 + a2
        assert (m2, a2) == (m, a)

    # And the other way round: a non-mod populates, a moderator still sees the hidden ones
    cache.clear_all()
    mods_as(populated, user)
    assert mods_as(populated, mod) == (m, a, hm, ha)


def test_second_call_uses_the_cache(db, populated, mod):
    mods_as(populated, mod)
    with statements(db) as sql:
        mods_as(populated, mod)
        mods_as(populated, None)
    assert not [s for s in sql if 'room_moderators' in s]


def test_disabled(db, populated, mod, monkeypatch):
    monkeypatch.setattr(config, 'MODS_CACHE_TTL', 0)
    with statements(db) as sql:
        mods_as(populated, mod)
        mods_as(populated, mod)
    assert len([s for s in sql if 'room_moderators' in s]) == 2


def test_adding_and_removing_mods_is_seen_at_once(populated, user, mod):
    before = mods_as(populated, None)
    assert user.session_id not in before[0]

    # as another process would: plain SQL, no cache invalidation from us
    query(
        """
        INSERT INTO user_permission_overrides (room, "user", moderator, visible_mod)
        VALUES (:r, :u, TRUE, TRUE)
        """,
        r=populated.id,
        u=user.id,
    )
    assert user.session_id in mods_as(populated, None)[0]
    assert mods_as(populated, None) == sql_get_mods(populated, None)

    query(
        'UPDATE user_permission_overrides SET moderator = FALSE WHERE room = :r AND "user" = :u',
        r=populated.id,
        u=user.id,
    )
    assert mods_as(populated, None) == before


def test_visible_global_mod_changes_are_seen_at_once(populated, user):
    before = mods_as(populated, None)
    query("UPDATE users SET moderator = TRUE, visible_mod = TRUE WHERE id = :u", u=user.id)
    assert user.session_id in mods_as(populated, None)[0]
    query("UPDATE users SET moderator = FALSE WHERE id = :u", u=user.id)
    assert mods_as(populated, None) == before


def test_model_changes_are_seen_at_once_in_this_process(populated, user, user2, mod, admin):
    """
    Changes that don't bump the room's info_updates (visibility only, hidden global mods) are
    only guaranteed to be seen after the TTL when made elsewhere, but changes made through this
    process are seen at once.
    """
    mods_as(populated, mod)  # cache it

    # Hide/unhide a room moderator:
    populated.set_moderator(mod, added_by=SystemUser(), visible=False)
    assert mod.session_id in mods_as(populated, admin)[2]
    assert mod.session_id not in mods_as(populated, None)[0]
    populated.set_moderator(mod, added_by=SystemUser(), visible=True)
    assert mod.session_id in mods_as(populated, None)[0]

    # Promote a room moderator to a (hidden) admin and back:
    populated.set_moderator(user2, added_by=SystemUser(), admin=True, visible=False)
    assert user2.session_id in mods_as(populated, admin)[3]
    populated.remove_moderator(user2, removed_by=SystemUser())
    assert user2.session_id not in sum(mods_as(populated, admin), [])

    # Global moderators, hidden then visible then gone:
    user.set_moderator(added_by=SystemUser(), visible=False)
    assert user.session_id in mods_as(populated, admin)[2]
    assert user.session_id not in sum(mods_as(populated, None), [])
    user.set_moderator(added_by=SystemUser(), visible=True)
    assert user.session_id in mods_as(populated, None)[0]
    user.remove_moderator(removed_by=SystemUser())
    assert user.session_id not in sum(mods_as(populated, admin), [])

    for viewer in (None, user, mod, admin):
        assert mods_as(populated, viewer) == sql_get_mods(populated, viewer)


def test_changes_elsewhere_are_seen_within_the_ttl(populated, user, mod, admin, clock):
    """What the TTL bounds: changes from other processes that info_updates doesn't announce"""
    cache.clear_all()
    mods_as(populated, mod)

    # A hidden global mod added, and a room mod's visibility flipped, behind our back
    query("UPDATE users SET moderator = TRUE, visible_mod = FALSE WHERE id = :u", u=user.id)
    query(
        "UPDATE user_permission_overrides SET visible_mod = FALSE "
        'WHERE room = :r AND "user" = :u',
        r=populated.id,
        u=mod.id,
    )
    stale = mods_as(populated, admin)
    assert user.session_id not in sum(stale, [])
    assert mod.session_id in stale[0]  # still shown as visible

    clock.advance(config.MODS_CACHE_TTL - 1)
    assert mods_as(populated, admin) == stale

    clock.advance(2)
    new = mods_as(populated, admin)
    assert user.session_id in new[2]
    assert mod.session_id in new[2]
    assert new == sql_get_mods(populated, admin)


def test_rooms_are_independent(populated, room2, mod, user):
    assert mod.session_id in mods_as(populated, None)[0]
    assert mod.session_id not in sum(mods_as(room2, None), [])  # only a mod of `room`
    room2.set_moderator(user, added_by=SystemUser())
    assert user.session_id in mods_as(room2, None)[0]
    assert user.session_id not in sum(mods_as(populated, None), [])


def test_room_delete_forgets_mods(populated):
    mods_as(populated, None)
    assert cache.room_mods.get(populated.id, None) is not None
    populated.delete()
    assert cache.room_mods.get(populated.id, None) is None
