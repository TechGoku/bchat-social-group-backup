from .. import config, db, http, utils
from ..db import query
from ..model import room as mroom, user as muser, exc
from ..web import app
from . import auth
from .converters import RoomTokenConverter
from .rooms import BAD_DESCRIPTION_CHARS, BAD_NAME_CHARS, get_room_info

from flask import abort, g, jsonify, request, Blueprint, Response
import json
import re

# Group administration API: the few endpoints that the BChat group administration app needs beyond
# the regular room/user/message API (see docs/admin-api.md for the whole picture), plus optional
# CORS support for that app's web build.  There are no accounts or sessions here: every endpoint is
# authorized through the model by the X-BSGS-* signed request headers, like the rest of the API.


admin = Blueprint('admin', __name__)

# What the database accepts as a room token (see the CHECK on rooms.token).  The command line's
# `[\w-]{1,64}` is this, except that `\w` would also admit non-ASCII letters the database refuses.
ROOM_TOKEN_RE = re.compile(r'[\w-]{1,64}', re.ASCII)

# Status codes that bsgs.http doesn't define
NO_CONTENT = 204
CONFLICT = 409

# Largest id accepted in a `before` parameter (databases bind 64-bit signed integers).
MAX_ID = 2**62


def require_global(*, admin=False):
    """Aborts with 401 if the request is not authenticated, 403 if the user is not a global
    moderator (or global admin, when `admin` is true)."""
    auth.require_user()
    if not (g.user.global_admin if admin else g.user.global_moderator):
        auth.abort_with_reason(
            http.FORBIDDEN,
            f"This endpoint requires global {'admin' if admin else 'moderator'} permissions",
        )


@admin.post("/rooms")
@auth.user_required
def create_room():
    """
    Creates a new room.  Requires global admin permissions.

    # Body

    A JSON object with keys:

    - `token` — the room token, used in URLs: 1 to 64 of `a`-`z`, `A`-`Z`, `0`-`9`, `_` and `-`.
      Tokens are case-insensitive: `Chat` and `chat` are the same room.
    - `name` — the room name shown to users.  Control characters are stripped, as for [room
      updates](#put-roomroom); it may not end up empty.
    - `description` — optional room description (same cleanup as for room updates); `null` or an
      empty string for none.

    Further fields (e.g. the default permissions and the image) are set afterwards with [`PUT
    /room/ROOM`](#put-roomroom).

    # Return value

    201 Created with the new room's details, exactly as [`GET /room/TOKEN`](#get-roomroom) returns
    them to the invoking user.

    # Error status codes

    - 400 Bad Request — if the body is not a JSON object, the token is not valid, or the name is
      missing, not a string, or empty.
    - 403 Forbidden — if the invoking user is not a global admin.
    - 409 Conflict — if a room with this token already exists.
    """
    require_global(admin=True)

    req = utils.request_json()
    if not isinstance(req, dict):
        app.logger.warning(f"Room creation: expected a JSON object body, not {type(req)}")
        abort(http.BAD_REQUEST)

    token, name, description = (req.get(k) for k in ('token', 'name', 'description'))
    if not isinstance(token, str) or not ROOM_TOKEN_RE.fullmatch(token):
        app.logger.warning("Room creation: invalid room token")
        abort(http.BAD_REQUEST)
    if not isinstance(name, str):
        app.logger.warning(f"Room creation: invalid name: {type(name)} is not str")
        abort(http.BAD_REQUEST)
    name = name.translate(BAD_NAME_CHARS)
    if not name:
        app.logger.warning("Room creation: name is empty")
        abort(http.BAD_REQUEST)
    if not (description is None or isinstance(description, str)):
        app.logger.warning(f"Room creation: invalid description: {type(description)} is not str")
        abort(http.BAD_REQUEST)
    if description is not None:
        description = description.translate(BAD_DESCRIPTION_CHARS) or None

    try:
        with db.transaction():
            room = mroom.Room.create(token=token, name=name, description=description)
    except exc.AlreadyExists:
        abort(CONFLICT)

    resp = jsonify(get_room_info(room))
    resp.status_code = http.CREATED
    return resp


class AnyRoomTokenConverter(RoomTokenConverter):
    """
    A room token, as for `<Room:room>`, but handed to the view as the plain token even if there is
    no such room.  (With `<Room:room>`, a PUT or DELETE for a room that does not exist is answered
    405 instead of 404, because werkzeug reports the methods of the other `/room/<Room:room>` rules.
    The regex, and so the routing state, is the same as that of `Room`, so GET and PUT are as
    before.)
    """

    def to_python(self, value):
        return value


app.url_map.converters['RoomToken'] = AnyRoomTokenConverter


@admin.delete("/room/<RoomToken:token>")
@auth.user_required
def delete_room(token):
    """
    Permanently deletes a room, with all its messages, permissions and files.  Requires global admin
    permissions.  This cannot be undone.

    # Return value

    An empty JSON object (`{}`).

    # Error status codes

    - 403 Forbidden — if the invoking user is not a global admin.
    - 404 Not Found — if the room does not exist.
    """
    require_global(admin=True)
    mroom.Room(token=token).delete()  # (raises NoSuchRoom, i.e. 404, for an unknown token)
    return jsonify({})


@admin.get("/room/<Room:room>/bans")
@auth.mod_required
def get_room_bans(room):
    """
    Lists the users banned from a room.  Requires moderator permissions in the room.

    Global (server-wide) bans are not included.

    # Return value

    A JSON array, sorted by bchat id, of objects with keys:

    - `session_id` — the banned user's bchat id.
    - `expires` — unix timestamp (float) at which the ban is scheduled to be lifted, or `null` for
      a permanent ban.

    # Error status codes

    - 403 Forbidden — if the invoking user is not a moderator of the room.
    """
    expires = {}
    for sid, at in query(
        """
        SELECT session_id, MIN(at) FROM user_ban_futures f JOIN users ON f."user" = users.id
        WHERE f.room = :r AND NOT f.banned
        GROUP BY session_id
        """,
        r=room.id,
    ):
        expires[sid] = at

    return jsonify([{'session_id': s, 'expires': expires.get(s)} for s in room.get_bans()])


@admin.get("/moderators")
@auth.user_required
def get_global_moderators():
    """
    Lists the server's global moderators and admins, including the hidden ones.  Requires global
    moderator permissions.

    # Return value

    A JSON object, each value a sorted array of bchat ids:

    - `moderators` — visible global moderators (not including admins).
    - `admins` — visible global admins.
    - `hidden_moderators` — hidden global moderators.
    - `hidden_admins` — hidden global admins.

    The server's internal system user is never listed.

    # Error status codes

    - 403 Forbidden — if the invoking user is not a global moderator.
    """
    require_global()
    mods, admins, hidden_mods, hidden_admins = (
        sorted(u.session_id for u in users) for users in muser.get_all_global_moderators()
    )
    return jsonify(
        {
            'moderators': mods,
            'admins': admins,
            'hidden_moderators': hidden_mods,
            'hidden_admins': hidden_admins,
        }
    )


@admin.get("/room/<Room:room>/stats")
@auth.mod_required
def get_room_stats(room):
    """
    Returns usage statistics for a room.  Requires moderator permissions in the room.

    # Return value

    A JSON object with keys:

    - `active_users` — an object with the number of distinct users who accessed the room in the last
      day (`1d`), 7 days (`7d`) and 30 days (`30d`).  (The server forgets activity older than
      `[rooms] active_prune_threshold`, 60 days by default, so lowering that below 30 days lowers
      `30d` too.)
    - `messages` — an object with the `count` and total `size` in bytes of the room's messages
      currently stored (not including deleted or filtered messages).
    - `attachments` — an object with the `count` and total `size` in bytes of the room's uploaded
      files currently stored.

    # Error status codes

    - 403 Forbidden — if the invoking user is not a moderator of the room.
    """
    count, size = room.messages_size()
    a_count, a_size = room.attachments_size()
    return jsonify(
        {
            'active_users': {
                f'{d}d': int(room.active_users_last(d * 86400.0)) for d in (1, 7, 30)
            },
            'messages': {'count': int(count), 'size': int(size)},
            'attachments': {'count': int(a_count), 'size': int(a_size)},
        }
    )


@admin.get("/room/<Room:room>/filtered")
@auth.mod_required
def get_filtered_messages(room):
    """
    Retrieves the messages that the profanity filter quarantined in a room, i.e. messages that were
    accepted from their author but never shown to other users (see `[messages] profanity_filter` and
    `profanity_silent`).  Requires moderator permissions in the room.

    To restore a wrongly filtered message there is nothing to do (the author can post again); to
    get rid of one use [`DELETE /room/ROOM/message/ID`](#delete-roomroommessagemsg_id).

    # Query Parameters

    - `before` — optional message id; only messages with a smaller id are returned.  To page
      through the quarantine pass the id of the last (oldest) message of the previous page.
    - `limit` — optional number of messages to return, up to 256.  If omitted, 100 are returned.

    # Return value

    A JSON array of messages from newest to oldest, each in the same format as the messages of [`GET
    /room/ROOM/messages/recent`](#get-roommessagesrecent).  Deleted messages are not included.

    # Error status codes

    - 403 Forbidden — if the invoking user is not a moderator of the room.
    """
    limit = utils.get_int_param('limit', 100, min=1, max=256, truncate=True)
    before = utils.get_int_param('before', None, min=0, max=MAX_ID, truncate=True)

    msgs = []
    for row in query(
        f"""
        SELECT * FROM message_details
        WHERE room = :r AND filtered AND data IS NOT NULL
            {'' if before is None else 'AND id < :before'}
        ORDER BY id DESC LIMIT :limit
        """,
        r=room.id,
        before=before,
        limit=limit,
    ):
        msg = {x: row[x] for x in ('id', 'session_id', 'posted', 'seqno')}
        msg['data'] = utils.add_session_message_padding(row['data'], row['data_size'])
        msg['signature'] = row['signature']
        if row['edited'] is not None:
            msg['edited'] = row['edited']
        if row['whisper_to'] is not None or row['whisper_mods']:
            msg['whisper'] = True
            msg['whisper_mods'] = row['whisper_mods']
            if row['whisper_to'] is not None:
                msg['whisper_to'] = row['whisper_to']
        msgs.append(msg)

    return utils.jsonify_with_base64(msgs)


@admin.get("/audit")
@auth.user_required
def get_audit_log():
    """
    Reads the moderation audit log (the tamper-evident record of moderation and administration
    actions; see `python3 -mbsgs --audit-verify`).

    Global admins may read the whole log, or only one room's entries by giving `room`.  Room admins
    must give the `room` they administer and then see that room's entries only.  Anyone else is
    refused.

    # Query Parameters

    - `room` — a room token.  Required for room admins.  For a global admin it also works for a room
      that has since been deleted.  (Entries are matched by room token, so a new room created with
      the token of a deleted room shows the old room's entries too.)
    - `before` — optional entry id; only entries with a smaller id are returned.  To page through
      the log pass the id of the last (oldest) entry of the previous page.
    - `limit` — optional number of entries to return, up to 256.  If omitted, 100 are returned.

    # Return value

    A JSON array of entries from newest to oldest, each an object with keys:

    - `id` — the entry's id (contiguous from 1 in the order the actions happened).
    - `at` — unix timestamp (float) of the action.
    - `actor` — bchat id of the user who did it, or `null` (e.g. the command line, or the server
      itself).
    - `source` — where it came from: `app` (an API client), `cli` (the command line) or `system`.
    - `action` — what happened, e.g. `room.ban`, `room.name`, `room.moderator_add`,
      `message.delete`, `global.ban`.
    - `room` — the room token, or `null` for server-wide actions.
    - `target` — bchat id of the user it was applied to, or `null`.
    - `details` — a JSON object with action-specific details (e.g. `{"timeout": 3600}` for a ban).

    # Error status codes

    - 400 Bad Request — if `room` is missing for a room admin, or a parameter is invalid.
    - 403 Forbidden — if the invoking user is not a global admin and does not administer the given
      room (including when the room does not exist).
    """
    limit = utils.get_int_param('limit', 100, min=1, max=256, truncate=True)
    before = utils.get_int_param('before', None, min=0, max=MAX_ID, truncate=True)
    token = request.args.get('room')
    if token is not None and not ROOM_TOKEN_RE.fullmatch(token):
        abort(http.BAD_REQUEST)

    room = None
    if token is not None:
        try:
            room = mroom.Room(token=token)
        except exc.NoSuchRoom:
            pass

    if not g.user.global_admin:
        if token is None:
            # Room admins have to say which room; anyone else has nothing to do here at all.
            if mroom.get_rooms_with_permission(g.user, admin=True):
                abort(http.BAD_REQUEST)
            abort(http.FORBIDDEN)
        if room is None or not room.check_admin(g.user):
            auth.abort_with_reason(http.FORBIDDEN, "This endpoint requires admin room permissions")

    if room is not None:
        # Use the room id (which is indexed) as well as the token
        where = "room = :room AND room_token = :token"
        params = {'room': room.id, 'token': room.token}
    elif token is not None:
        where, params = "LOWER(room_token) = LOWER(:token)", {'token': token}
    else:
        where, params = "TRUE", {}

    entries = []
    for row in query(
        f"""
        SELECT id, at, actor_session_id, source, action, room_token, target_session_id, details
        FROM admin_audit_log
        WHERE {where} {'' if before is None else 'AND id < :before'}
        ORDER BY id DESC LIMIT :limit
        """,
        before=before,
        limit=limit,
        **params,
    ):
        try:
            details = json.loads(row['details'])
        except ValueError:
            details = row['details']
        entries.append(
            {
                'id': row['id'],
                'at': row['at'],
                'actor': row['actor_session_id'],
                'source': row['source'],
                'action': row['action'],
                'room': row['room_token'],
                'target': row['target_session_id'],
                'details': details,
            }
        )

    return jsonify(entries)


# CORS, for the web build of the administration app.  Disabled unless [admin] cors_origins lists the
# app's origin(s): the browser then sends an `Origin` header with every cross-origin request, and
# only on an exact match do we answer (and allow) it.  Credentials are never allowed: requests are
# authorized by the signed X-BSGS-* headers, not by cookies.

CORS_HEADERS = {
    'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS',
    'Access-Control-Allow-Headers': ', '.join(
        (
            'Content-Type',
            'Content-Disposition',
            'X-BSGS-Pubkey',
            'X-BSGS-Nonce',
            'X-BSGS-Timestamp',
            'X-BSGS-Signature',
        )
    ),
    'Access-Control-Max-Age': '600',
}


def cors_before_request():
    if 'admin_cors_request' in g:  # A subrequest of a request we have already looked at.
        return None
    g.admin_cors_request = request._get_current_object()
    origin = request.headers.get('Origin')
    g.admin_cors_origin = origin if origin and origin in config.ADMIN_CORS_ORIGINS else None

    if g.admin_cors_origin and request.method == 'OPTIONS':
        # Answer the preflight for any path, without authentication (browsers never send credentials
        # or custom headers in a preflight); the headers are added by cors_after_request.
        return Response(status=NO_CONTENT)
    return None


def cors_after_request(response):
    # Only the outermost request counts: onion and batch subrequests (which inherit the outer
    # request's headers) never get CORS headers of their own.
    if g.get('admin_cors_request') is not request._get_current_object():
        return response

    if config.ADMIN_CORS_ORIGINS and request.headers.get('Origin'):
        # The answer depends on the origin (that of an origin that may not use the API has no
        # CORS headers), whatever a cache in between might think.
        response.vary.add('Origin')
    if g.admin_cors_origin:
        response.headers['Access-Control-Allow-Origin'] = g.admin_cors_origin
        response.headers.update(CORS_HEADERS)
    return response


# Our before_request must come before the X-BSGS authentication one (registered earlier, as the
# route modules are imported first) so that a preflight is never subject to authentication.
app.before_request_funcs.setdefault(None, []).insert(0, cors_before_request)
app.after_request(cors_after_request)
