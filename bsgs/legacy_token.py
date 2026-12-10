"""
Legacy (pre-X-BSGS) auth tokens, as used by clients of the /legacy/* API via the `Authorization`
header (and the `auth_token` fields of /legacy/compact_poll).

A token is always 97 bytes: a 64-byte server Ed25519 signature followed by the 33-byte Bchat id it
was issued to.  Clients treat it as opaque.  Originally the signature covered just the Bchat id, so
a token could never be revoked.  To allow revocation without changing the format, each (user, room)
pair has an epoch (legacy_token_epochs table, default 0) and the server has a global epoch
(config.LEGACY_TOKEN_EPOCH, default 0):

- while both are 0 the signed message is just the Bchat id, i.e. exactly the original token, so
  existing tokens keep working and deploying this changes nothing for clients;
- otherwise the signed message also binds the room and both epochs, so bumping either epoch
  invalidates the old token.  The client then gets a 401, drops its token and fetches a new one
  through /legacy/auth_token_challenge (one extra round trip).

Room-specific epochs mean that revoking a user's token for one room (DELETE /legacy/auth_token,
which clients may call when leaving a room) does not disturb the tokens they use in other rooms.

Verified tokens are cached in-process for TOKEN_CACHE_TTL seconds so that a compact_poll over many
rooms doesn't redo an Ed25519 verification and database lookup per room.  A revocation clears this
process's cache immediately; other worker processes pick it up within TOKEN_CACHE_TTL seconds.
"""

from collections import OrderedDict
import struct
import threading
import time

from . import config, crypto, utils
from .db import query

TOKEN_CACHE_TTL = 10.0
TOKEN_CACHE_MAX = 4096

_DOMAIN = b'BCHAT-LEGACY-AUTH-TOKEN-V1'

_cache = OrderedDict()  # (raw token, room key) -> (session_id, expiry)
_cache_lock = threading.Lock()


def _signed_message(sid: bytes, room_id: int, server_epoch: int, room_epoch: int):
    if server_epoch == 0 and room_epoch == 0:
        return sid  # The original token format; valid in every room.
    return _DOMAIN + sid + struct.pack('<qqq', room_id, server_epoch, room_epoch)


def _room_epoch(session_id: str, room):
    """
    Returns (room_id, epoch) for the given user and room.  `room` may be a Room, a room token
    string, or None.  Unknown rooms (and users without an epoch row) give epoch 0; an unknown room
    gives room_id 0 (which no epoch-bound token is ever issued for).
    """
    if room is None or room == '':
        return 0, 0
    room_id = getattr(room, 'id', None)
    if room_id is not None:
        row = query(
            """
            SELECT e.epoch FROM legacy_token_epochs e JOIN users u ON e."user" = u.id
            WHERE e.room = :r AND u.session_id = :sid
            """,
            r=room_id,
            sid=session_id,
        ).first()
        return room_id, (row[0] if row else 0)

    row = query(
        """
        SELECT rooms.id, COALESCE((
            SELECT e.epoch FROM legacy_token_epochs e JOIN users u ON e."user" = u.id
            WHERE e.room = rooms.id AND u.session_id = :sid), 0)
        FROM rooms WHERE token = :token
        """,
        token=str(room),
        sid=session_id,
    ).first()
    return (row[0], row[1]) if row else (0, 0)


def _room_cache_key(room):
    room_id = getattr(room, 'id', None)
    if room_id is not None:
        return ('id', room_id)
    return ('token', str(room or '').lower())


def make_token(session_id: str, room=None) -> bytes:
    """
    Issues a legacy auth token for `session_id` (a 66-hex-digit Bchat id) for use in `room` (a Room,
    room token string, or None).  Returns the raw 97-byte token.
    """
    sid = bytes.fromhex(session_id)
    room_id, room_epoch = _room_epoch(sid.hex(), room)
    msg = _signed_message(sid, room_id, config.LEGACY_TOKEN_EPOCH, room_epoch)
    return crypto.server_sign(msg).signature + sid


def verify_token(token: str, room=None) -> str:
    """
    Verifies a hex- or base64-encoded legacy token for use in `room` and returns the Bchat id it was
    issued to.  Raises ValueError (bad encoding) or nacl.exceptions.BadSignatureError (forged,
    revoked, or issued for another room) on failure.
    """
    raw = utils.decode_hex_or_b64(token, utils.LEGACY_TOKEN_SIZE)
    key = (raw, _room_cache_key(room))
    now = time.monotonic()

    with _cache_lock:
        hit = _cache.get(key)
        if hit is not None:
            if hit[1] > now:
                _cache.move_to_end(key)
                return hit[0]
            del _cache[key]

    sig, sid = raw[: utils.SIGNATURE_SIZE], raw[utils.SIGNATURE_SIZE :]
    session_id = sid.hex()
    room_id, room_epoch = _room_epoch(session_id, room)
    crypto.server_verify(sig + _signed_message(sid, room_id, config.LEGACY_TOKEN_EPOCH, room_epoch))

    with _cache_lock:
        _cache[key] = (session_id, now + TOKEN_CACHE_TTL)
        _cache.move_to_end(key)
        while len(_cache) > TOKEN_CACHE_MAX:
            _cache.popitem(last=False)

    return session_id


def revoke(user, room):
    """
    Revokes every legacy token `user` holds for `room` by bumping their epoch for that room.
    """
    query(
        """
        INSERT INTO legacy_token_epochs ("user", room, epoch) VALUES (:u, :r, 1)
        ON CONFLICT ("user", room) DO UPDATE SET epoch = legacy_token_epochs.epoch + 1
        """,
        u=user.id,
        r=room.id,
    )
    clear_cache()


def clear_cache():
    with _cache_lock:
        _cache.clear()
