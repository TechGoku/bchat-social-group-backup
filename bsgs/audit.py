"""
Tamper-evident audit log of moderation and administration actions.

Every entry is appended to `admin_audit_log` with a contiguous id and a hash chained to the previous
entry's hash, so that editing, removing or reordering an entry (or truncating the log) is detected
by `verify()`.  The table also carries database triggers refusing UPDATE/DELETE.  Someone with full
database access can still rewrite the whole chain, so for stronger guarantees record the head hash
printed by `python3 -mbsgs --audit-verify` somewhere off the server from time to time.

record() is called from the model's moderation methods, so actions are logged whether they come
from the command line (source 'cli') or from any client of the public API (source 'app'): the BChat
apps as well as the group administration app.
"""

import json
import logging
import time

import flask

from .hashing import blake2b

logger = logging.getLogger("bsgs.audit")

GENESIS_HASH = "00" * 32

# Set to e.g. 'cli' by entry points that are not web requests; see source().
SOURCE_OVERRIDE = None


def _context():
    """
    Returns (source, context_actor) for the current action:
    - SOURCE_OVERRIDE (e.g. 'cli') when set;
    - 'app' inside any web request (i.e. a client using the API, directly or via onion requests),
      in which case the context actor is the request's authenticated user (if any);
    - 'system' otherwise (e.g. internal tasks).
    """
    if SOURCE_OVERRIDE:
        return SOURCE_OVERRIDE, None
    if flask.has_request_context():
        return 'app', getattr(flask.g, 'user', None)
    return 'system', None


def _entry_hash(prev_hash, fields):
    payload = json.dumps(fields, separators=(',', ':'), ensure_ascii=True)
    return blake2b((bytes.fromhex(prev_hash), payload.encode()), digest_size=32).hex()


def _hash_fields(row):
    """The ordered list of values covered by an entry's hash."""
    return [
        row['id'],
        row['at'],
        row['actor'],
        row['actor_session_id'],
        row['source'],
        row['action'],
        row['room'],
        row['room_token'],
        row['target'],
        row['target_session_id'],
        row['details'],
    ]


def _json_safe(v):
    if isinstance(v, (str, int, float, bool)) or v is None:
        return v
    if isinstance(v, (list, tuple, set)):
        return [_json_safe(x) for x in v]
    if isinstance(v, dict):
        return {str(k): _json_safe(x) for k, x in v.items()}
    return str(v)


def record(action, *, room=None, actor=None, target=None, moderation_only=False, **details):
    """
    Appends an entry to the audit log.  Never raises: a failure is logged as an error rather than
    breaking the moderation action being recorded.

    action -- dotted action name, e.g. 'room.ban'
    room -- the model Room the action applies to, if any
    actor -- the model User performing the action; if omitted, the authenticated user of the current
        web request (if any) is used
    target -- the model User the action applies to, if any
    moderation_only -- if true, only record when the actor is a moderator of `room` and `details`
        has a non-empty `ids` (used for message deletions, which ordinary users also perform on
        their own posts)
    details -- any extra json-serializable details to store
    """
    from . import db
    from .db import query

    try:
        source, ctx_actor = _context()
        if actor is None:
            actor = ctx_actor

        if moderation_only and (
            not details.get('ids') or room is None or not room.check_moderator(actor)
        ):
            return

        # The server's internal system user stands in for the command line or internal tasks; it's
        # not recorded as an actor (the `source` says where the action came from).
        stored_actor = None if actor is None or actor.system_user else actor
        fields = {
            'at': time.time(),
            'actor': stored_actor.id if stored_actor is not None else None,
            'actor_session_id': stored_actor.session_id if stored_actor is not None else None,
            'source': source,
            'action': action,
            'room': room.id if room is not None else None,
            'room_token': room.token if room is not None else None,
            'target': target.id if target is not None else None,
            'target_session_id': target.session_id if target is not None else None,
            'details': json.dumps(_json_safe(details), sort_keys=True, separators=(',', ':')),
        }

        with db.transaction():
            # Bumping the head row first takes the write lock (a row lock under postgresql, the
            # database write lock under sqlite), serializing concurrent appends so the chain can't
            # fork.
            query("UPDATE admin_audit_head SET seq = seq + 1 WHERE id = 0")
            seq, prev_hash = query("SELECT seq, hash FROM admin_audit_head WHERE id = 0").first()
            fields['id'] = seq
            h = _entry_hash(prev_hash, _hash_fields(fields))
            query(
                """
                INSERT INTO admin_audit_log (id, at, actor, actor_session_id, source, action,
                    room, room_token, target, target_session_id, details, prev_hash, hash)
                VALUES (:id, :at, :actor, :actor_session_id, :source, :action,
                    :room, :room_token, :target, :target_session_id, :details, :prev_hash, :hash)
                """,
                prev_hash=prev_hash,
                hash=h,
                **fields,
            )
            query("UPDATE admin_audit_head SET hash = :h WHERE id = 0", h=h)
    except Exception as e:
        logger.error(f"Failed to record audit log entry for {action}: {e}")


def verify():
    """
    Verifies the hash chain of the entire audit log.  Returns a dict with keys:
    - ok -- True if the chain is intact
    - entries -- number of entries checked
    - head -- the current head hash (record this off-server to anchor the log)
    - error -- description of the first problem found (only when not ok)
    - bad_id -- id of the first bad entry, if applicable
    """
    from .db import query

    prev = GENESIS_HASH
    expect_id = 1
    for row in query("SELECT * FROM admin_audit_log ORDER BY id"):
        if row['id'] != expect_id:
            return dict(
                ok=False,
                entries=expect_id - 1,
                head=prev,
                bad_id=row['id'],
                error=f"entries missing before id {row['id']} (expected id {expect_id})",
            )
        if row['prev_hash'] != prev:
            return dict(
                ok=False,
                entries=expect_id - 1,
                head=prev,
                bad_id=row['id'],
                error=f"entry {row['id']} does not chain to the previous entry",
            )
        if _entry_hash(prev, _hash_fields(row)) != row['hash']:
            return dict(
                ok=False,
                entries=expect_id - 1,
                head=prev,
                bad_id=row['id'],
                error=f"entry {row['id']} has been modified",
            )
        prev = row['hash']
        expect_id += 1

    seq, head = query("SELECT seq, hash FROM admin_audit_head WHERE id = 0").first()
    if seq != expect_id - 1 or head != prev:
        return dict(
            ok=False,
            entries=expect_id - 1,
            head=head,
            bad_id=expect_id,
            error=f"log ends at entry {expect_id - 1} but the chain head is at entry {seq}",
        )
    return dict(ok=True, entries=expect_id - 1, head=head)

