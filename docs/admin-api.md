# Group administration API

Group admins manage their groups with the BChat group administration app, a separate cross-platform
app.  There is no admin panel and there are no admin accounts on the server: the app signs in with
the admin's BChat recovery phrase and calls this server's ordinary API, signing every request with
the key derived from it (the `X-BSGS-*` headers described below).  What a caller may do is decided
by the server from the BChat ID the signature belongs to: it is a **global admin** or **global
moderator** (set up on the server with the command line, see [Becoming an admin](#becoming-an-admin))
and/or an **admin** or **moderator** of particular rooms (appointed through the API, or the command
line).

The app reaches the server either through onion requests (`POST /beldex/v4/lsrpc`) or directly over
HTTPS.  The endpoints are the same either way; see [Transports](#transports).

This document gives the request and response of every endpoint the app uses: the endpoints added
for it ([new endpoints](#new-endpoints)) and the existing ones
([existing endpoints](#existing-endpoints)).  The server advertises the new endpoints with the
capability `admin` (`GET /capabilities`).

- [Authentication](#authentication)
- [Transports](#transports)
- [Conventions and errors](#conventions-and-errors)
- [New endpoints](#new-endpoints)
- [Existing endpoints](#existing-endpoints)
- [Audit log](#audit-log)
- [CORS (web app)](#cors-web-app)
- [HTTPS (web app)](#https-web-app)

## Becoming an admin

The first global admin is created on the server's command line (every later change can be made through
the API):

```bash
python3 -mbsgs --add-moderators bd<64 hex digits> --rooms + --admin --visible   # global admin
python3 -mbsgs --add-moderators bd<64 hex digits> --rooms my-room --admin       # room admin
```

The BChat ID of a user is `bd` plus the hex of the X25519 public key that belongs to their Ed25519
key (below).  An admin who has never contacted the server can be appointed by ID before their first
request.

## Authentication

The administration app signs every request.  The endpoints below that need a permission answer `401
Unauthorized` to a request without valid `X-BSGS-*` headers, and `403 Forbidden` to a signed request
that lacks the permission.  The four headers are:

| Header | Value |
|---|---|
| `X-BSGS-Pubkey` | `00` followed by the 64 hex digits of the user's **Ed25519 public key**. |
| `X-BSGS-Nonce` | 16 random bytes, new for every request, as base64 (24 characters) or hex (32). |
| `X-BSGS-Timestamp` | The current unix time in whole seconds, in decimal. |
| `X-BSGS-Signature` | Base64 of the 64-byte Ed25519 signature (below). |

The signature is made with the user's Ed25519 key over the concatenation, with nothing in between, of:

```
SERVER_PUBKEY || NONCE || TIMESTAMP || METHOD || PATH || HBODY
```

- `SERVER_PUBKEY` — the server's 32-byte X25519 public key (the `public_key` of the group invite
  URL, 64 hex digits).
- `NONCE` — the 16 raw bytes of the nonce header.
- `TIMESTAMP` — the timestamp header, as its ASCII digits.
- `METHOD` — `GET`, `POST`, `PUT` or `DELETE`, in capitals.
- `PATH` — the request path exactly as sent, including the query string if there is one (`/audit?room=x&limit=5`; no
  `?` when there is none).  It is the path of the endpoint, not including the host, and for an onion request the
  `endpoint` of the inner request.
- `HBODY` — only if the request has a non-empty body: the 64-byte BLAKE2b hash (digest size 64, no
  key) of the exact request body bytes.  Nothing is added for a request without body.

The server checks that the timestamp is within 24 hours of its clock (`[users] auth_window` may
make this stricter; otherwise `425 Too Early`), that the nonce was not used before in the last 24
hours (`425`), and the signature (`401`).  Missing or malformed headers are `400`.  A user banned from
the server is refused with `403`.  A request whose Ed25519 key is not known yet creates the user on
first use.

### Where the BChat ID and key come from

The app derives the 32-byte seed from the recovery phrase exactly as the BChat apps do (the server never
sees the phrase or the seed), and uses it as the Ed25519 seed (`SigningKey(seed)` in PyNaCl, `crypto_sign_seed_keypair` in libsodium).  The server
turns the public key of that key pair into the user's ID by the standard Ed25519 to X25519
conversion (`crypto_sign_ed25519_pk_to_curve25519`): the ID is `bd` + hex of the X25519 key.  It is
this ID that is a moderator or admin of rooms.

### Worked example

Take the seed `000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f`.

| | |
|---|---|
| Ed25519 public key | `03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8` |
| `X-BSGS-Pubkey` | `0003a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8` |
| BChat ID the server sees | `bd4701d08488451f545a409fb58ae3e58581ca40ac3f7f114698cd71deac73ca01` |

For a server whose public key is `fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210`,
with the nonce `000102030405060708090a0b0c0d0e0f` (base64 `AAECAwQFBgcICQoLDA0ODw==`) and the timestamp
`1700000000`:

`GET /room/test-room/bans` signs
`SERVER_PUBKEY || NONCE || "1700000000" || "GET" || "/room/test-room/bans"` and gives

```
X-BSGS-Pubkey: 0003a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8
X-BSGS-Nonce: AAECAwQFBgcICQoLDA0ODw==
X-BSGS-Timestamp: 1700000000
X-BSGS-Signature: qd9jQkzgql3NR9FxbKG2amDzqlyeClwWmuFiVypG0TuM+ZwrpiPEvuS+6JaoWg0Lez275zZDroARnED2608wCg==
```

`PUT /room/test-room` with the body `{"name":"New name"}` also signs the hash of the body.  The BLAKE2b-512
hash of those 19 bytes is
`8c66488d7ab04ce174135e7206e53d6109746c3e6b4969ef00341c977db9d28de1e66ca40be0f2b92ab2e8465800261146471b5c9d43b220136ab0df8b2e63d0`, and
the signature is

```
X-BSGS-Signature: OUOT7XLF+iAusQS0sSCVsThvpg2SFFZmFIcrkq8IWBDvdP69Ud6yLQIB01QLySdSgU9irzAFKluula3q+MpuCg==
```

A request with a query string signs it too: `GET /audit?room=test-room&limit=50` gives the signature
`Jl1MCzMtp8PVMpFFs8WG/ZHH2P7PlzEQ7PAsuyT5krm9n9mDX7Kffxp9UAj0yqR1eITv7mB2344aE+ITiMxXAg==`.

In Python (this is the code the example above was made with, and the test suite runs it):

```python
# sign-example
import base64, hashlib, os, time
from nacl.signing import SigningKey


def sign_headers(seed, server_pubkey, method, path, body=b'', nonce=None, timestamp=None):
    key = SigningKey(seed)
    nonce = nonce or os.urandom(16)
    timestamp = str(timestamp or int(time.time()))
    message = server_pubkey + nonce + timestamp.encode() + method.encode() + path.encode()
    if body:
        message += hashlib.blake2b(body, digest_size=64).digest()
    return {
        'X-BSGS-Pubkey': '00' + key.verify_key.encode().hex(),
        'X-BSGS-Nonce': base64.b64encode(nonce).decode(),
        'X-BSGS-Timestamp': timestamp,
        'X-BSGS-Signature': base64.b64encode(key.sign(message).signature).decode(),
    }
```

## Transports

**Directly over HTTPS**: an ordinary request to the server's URL with the four headers.  Bodies are
JSON (`Content-Type: application/json`), except file uploads (the raw bytes, `Content-Type:
application/octet-stream`).  The signed `PATH` is the request path.

**Onion request, v4**: the same request goes inside `POST /beldex/v4/lsrpc` as the end-to-end
encrypted payload the BChat apps already use: a bencoded list of one or two strings, the JSON
`{"method": "PUT", "endpoint": "/room/test-room", "headers": {...}}` and, for `POST`/`PUT`, the raw body.
The X-BSGS headers (and `Content-Type`) go in `headers`, signed for the `endpoint`.  The reply is a
bencoded list of the JSON `{"code": 200, "headers": {...}}` (header names in lower case) and the body.  Everything in this
document works the same in both; only the status code is `code` instead of the HTTP status.

## Conventions and errors

- Requests and responses are JSON, unless said otherwise.  Times are unix timestamps as floating
  point seconds.  `session_id` / BChat IDs are `bd` followed by 64 hex digits.
- Room tokens are 1-64 characters out of `a-z A-Z 0-9 _ -` and are case-insensitive.
- Message `data` and `signature` are base64.
- Errors are a status code with a text body that is only informative.  `400` malformed request,
  `401` not signed (or bad signature), `403` signed but not permitted, `404` not found, `405` see
  below, `406` unacceptable data, `409` already exists, `425` bad timestamp or reused nonce, `429`
  rate limited, `413` request too large.
- Permission checks come before existence checks, except in the URL: for the endpoints with
  `/room/<room>` in the path, a room that does not exist is `404` before anything else is checked
  (this applies to everyone, signed or not).  The exception is `PUT` and `DELETE
  /room/<room>/message/<id>` on a room that does not exist, which are `405 Method Not Allowed` (an
  artifact of URL routing that predates the administration API).  Also, a token in the `rooms` of
  the moderator, ban and unban requests that is not a room is `404`, whatever the caller's
  permissions in the other rooms listed.
- Moderator and admin permissions of a room also come from the global ones: a global moderator
  moderates every room, a global admin administers every room.

## New endpoints

### `POST /rooms`

Creates a room.  **Global admin only.**

Request body (JSON):

```json
{"token": "dev-chat", "name": "Dev chat", "description": "Developer talk"}
```

- `token` (required) — 1-64 of `a-z A-Z 0-9 _ -`.  Room tokens are case-insensitive: `Chat` and `chat` are the same room.
- `name` (required) — string; control characters are removed, and it must not end up empty.
- `description` (optional) — string or `null`; newlines and tabs are kept, other control characters
  removed; an empty string is the same as none.

Response: `201 Created` and the room as `GET /room/dev-chat` returns it to the same user:

```json
{
  "token": "dev-chat",
  "name": "Dev chat",
  "description": "Developer talk",
  "info_updates": 0,
  "message_sequence": 0,
  "created": 1796977840.8160195,
  "active_users": 0,
  "active_users_cutoff": 604800,
  "moderators": [],
  "admins": ["bd4701d08488451f545a409fb58ae3e58581ca40ac3f7f114698cd71deac73ca01"],
  "read": true, "write": true, "upload": true,
  "moderator": true, "admin": true, "global_moderator": true, "global_admin": true,
  "default_read": true, "default_accessible": true, "default_write": true, "default_upload": true
}
```

(`admins` lists the visible global admins, which are admins of every room.)  Errors: `400` for an invalid
body (not a JSON object, a token that is not valid, a missing or empty `name`, values of the wrong
type), `403` not a global admin, `409` the room already exists.  The other settings are set afterwards
with `PUT /room/dev-chat`.

### `DELETE /room/<room>`

Permanently deletes a room with its messages, permissions and uploaded files.  **Global admin only.**
Response `200` and `{}`.  Errors: `403`, `404` if there is no such room (only after the permission
check, so it does not tell others whether a room exists).  Audited as `room.delete`.

### `PUT /room/<room>`

Changes room settings.  **Room admin** (or global admin).  This is an existing endpoint, which already did everything the
administration app needs.  The body is a JSON object with at least one of:

| Field | Type | |
|---|---|---|
| `name` | string | The room name (control characters removed). |
| `description` | string or `null` | The description; `null` or `""` removes it. |
| `image` | integer | The id of a file uploaded to *this* room with `POST /room/<room>/file`; it becomes the room image and no longer expires. |
| `default_read` | boolean | Whether new users may read. |
| `default_accessible` | boolean | Whether users who may not read can still see the room's details. |
| `default_write` | boolean | Whether new users may post. |
| `default_upload` | boolean | Whether new users may upload files. |

```json
{"name": "Dev chat", "image": 7, "default_write": false}
```

Response `200` and `{}`.  Errors: `400` if the body is not a JSON object, there is nothing to update or a value has the wrong type, `403` not a
room admin, `404` there is no such room (checked first, for everyone), `406` the `image` is not a file of this room.  An update with an invalid field changes nothing.  Each changed setting is audited
(`room.name`, `room.description`, `room.image`, `room.default_read`, ...).  The change shows up in
`GET /room/<room>` (and `info_updates` goes up).

### `GET /room/<room>/bans`

The users banned from the room.  **Room moderator.**  Server-wide bans are not included.

```json
[
  {"session_id": "bd4bbe6e226acfc43639d01ed291b5c65746c660d046071ca76eacc518bdae0819", "expires": 1796981440.8350163},
  {"session_id": "bda4e593c5f24166637b4b5ceea550ea5de4134407a61f40e6012476d82cc3800e", "expires": null}
]
```

Sorted by `session_id`.  `expires` is when a timed ban (`timeout` in `POST /user/<id>/ban`) ends, or
`null` for a permanent one.  Errors: `403`.

### `GET /moderators`

The server's global moderators and admins.  **Global moderator** (or admin).

```json
{
  "moderators": [],
  "admins": ["bd4701d08488451f545a409fb58ae3e58581ca40ac3f7f114698cd71deac73ca01"],
  "hidden_moderators": ["bd..."],
  "hidden_admins": []
}
```

Each a sorted list of BChat IDs; hidden ones are those that are not shown to the public as moderators of
rooms.  The server's internal system user is left out.  Errors: `403`.

### `GET /room/<room>/stats`

Usage of a room.  **Room moderator.**

```json
{
  "active_users": {"1d": 3, "7d": 12, "30d": 40},
  "messages": {"count": 1520, "size": 98213},
  "attachments": {"count": 31, "size": 4120331}
}
```

`active_users` counts the users who accessed the room in the last 1, 7 and 30 days (the server keeps this
for `[rooms] active_prune_threshold` days, 60 by default).  `messages` are the messages currently stored (not
the deleted nor the [filtered](#get-roomroomfiltered) ones): their number and total `size` in bytes of message
data.  `attachments` are the files uploaded to the room and still stored: number and total bytes.  Errors: `403`.

### `GET /room/<room>/filtered`

The messages that the profanity filter quarantined (`[messages] profanity_filter = yes` with
`profanity_silent = yes`: they are accepted from their author but never shown to others).  **Room
moderator.**  Newest first.

Query parameters: `before` — only messages with an id lower than this; `limit` — at most this many
(default 100, at most 256).  To page: pass the id of the last message of the previous page as `before`.

```json
[
  {
    "id": 2,
    "session_id": "bda4e593c5f24166637b4b5ceea550ea5de4134407a61f40e6012476d82cc3800e",
    "posted": 1796977840.827003,
    "seqno": 2,
    "data": "Cg4KDHRoaXMgaXMgc2hpdA==",
    "signature": "c2lnMgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
  }
]
```

The format is that of `GET /room/<room>/messages/recent` (`edited` is added if the message was
edited; whispers have `whisper`, `whisper_mods`, `whisper_to`).  `data` is the BChat message
(protobuf) as the client sent it.  Deleted messages are not listed; delete a quarantined message
with `DELETE /room/<room>/message/<id>`.  Errors: `400` for a malformed parameter, `403`.

### `GET /audit`

The moderation audit log (see [Audit log](#audit-log)).  Who may read what:

- a **global admin** reads the whole log, or one room's entries with `room`;
- a **room admin** must give the `room` they administer and sees that room's entries;
- everybody else gets `403` (and `401` when not signed).

Query parameters: `room` — a room token (a global admin can also use the token of a room that has been
deleted); `before` — only entries with an id lower than this; `limit` — at most this many (default 100,
at most 256).  Newest first; page by passing the id of the last entry as `before`.

```json
[
  {
    "id": 4,
    "at": 1796977840.8353324,
    "actor": "bd4701d08488451f545a409fb58ae3e58581ca40ac3f7f114698cd71deac73ca01",
    "source": "app",
    "action": "room.ban",
    "room": "test-room",
    "target": "bd4bbe6e226acfc43639d01ed291b5c65746c660d046071ca76eacc518bdae0819",
    "details": {"timeout": 3600}
  }
]
```

`actor` and `target` are BChat IDs or `null`, `room` is the token or `null` for server-wide actions, `source`
is `app` (an API client), `cli` (the command line) or `system`, and `details` is an object that depends on
the action.  Errors: `400` — a room admin without `room`, or a malformed parameter; `403` — not a global admin,
or not an admin of the given room (also when the room does not exist, for anyone but a global admin).
Entries are matched by room token, so a room re-created under a deleted room's token shows the old room's entries too.

## Existing endpoints

These exist for all clients and are described in full in the generated API documentation; here is
how the administration app uses them.  An administrator signs them like any request.  All of them
work identically through onion requests.

### Rooms

**`GET /rooms`** — the rooms the user may see: a JSON list of room objects (the same object as
`GET /room/<room>`, see `POST /rooms` above).  Moderators and admins of a room additionally get
`default_read`, `default_accessible`, `default_write`, `default_upload` and `moderator`/`admin`, and
hidden moderators and admins (`hidden_moderators`, `hidden_admins`) for the rooms they moderate.

**`GET /room/<room>`** — one room, the same object.  `image_id` is the id of the room's image file (`GET /room/<room>/file/<id>`),
`pinned_messages` a list of `{"id", "pinned_at", "pinned_by"}` for the pinned messages.  `404` if the room does not exist or is not accessible.

**`POST /room/<room>/file`** — uploads a file (needs permission to upload).  The body is the raw file,
`Content-Type: application/octet-stream`; the file name goes in `Content-Disposition: attachment;
filename*=UTF-8''my%20file.png`.  Response `201`: `{"id": 7}`.  A file that is not attached to a
message or the room image within an hour is deleted; set it as the room image with `PUT /room/<room>`
`{"image": 7}`.  Moderators and admins are not subject to the upload quota.  `403` without permission to
upload, `413` if the request is larger than `[limits] max_request_size` (12 MB by default), `429` quota used up.

**`GET /room/<room>/file/<id>`** — the file as the response body (`application/octet-stream`), with `Content-Disposition`
(the file name), `Date` and `Expires` headers.  `404` if no such file of this room.

### Moderators

**`POST /user/<session_id>/moderator`** — appoints or removes moderators and admins.  Body:

```json
{"rooms": ["dev-chat"], "moderator": true}
```

- `rooms` — a list of room tokens, or `["*"]` for all rooms the caller administers; or, instead,
  `"global": true` for a server-wide moderator (**global admin only**).  Exactly one of the two.
- `moderator` and `admin` — `true` appoints, `false` removes (`moderator: false` removes both; `admin: false`
  demotes an admin to moderator), omitted/`null` leaves alone; at least one is required; `admin: true` with `moderator: false` is `400`.
- `visible` — whether the moderator is shown to everybody; default `true` for rooms, `false` for global.

Response `200` and `{}`.  The caller must be an **admin of every room listed** (otherwise `403`), and a global admin to use `global`.
`404` if a room does not exist.  `400` for an invalid combination.  Audited as
`room.moderator_add`, `room.moderator_remove`, `global.moderator_add`, `global.moderator_remove`.

### Bans

**`POST /user/<session_id>/ban`** — bans a user.  Body: `{"rooms": ["dev-chat"], "timeout": 3600}` or `{"global": true}`.
`rooms` can be `["*"]` (all rooms the caller moderates); `timeout` (seconds, optional) makes the ban end by itself (a repeated
call replaces the previous timeout).  The caller must be a **moderator of every room listed** — or a global moderator for `global`, which
bans the user from the whole server.  Moderators and admins can only be banned by admins of the room, and global moderators not at all.  Response `200` `{}`;
`400`, `403`, `404` if a room does not exist.  Audited as `room.ban`, `global.ban`.  List the bans with `GET /room/<room>/bans`.

**`POST /user/<session_id>/unban`** — body `{"rooms": ["dev-chat"]}` (or `["*"]`, or `{"global": true}`); same permissions and errors.  Response `200` `{}`.

### Permissions

**`GET /room/<room>/permissions/<session_id>`** (**moderator**) — what has been set for this user in this room: an object with only the
permissions that were set specifically, `banned`, `read`, `accessible`, `write`, `upload` as booleans, and for moderators `moderator` or `admin` (and
`hidden`).  `{}` for a user with nothing set.  `GET /room/<room>/permissions` returns this for every user who has something set, as an object by BChat ID.

```json
{"write": false}
```

**`POST /room/<room>/permissions/<session_id>`** (**moderator**) — body with any of `read`, `accessible`, `write`, `upload` as `true`/`false`, and
`default_read`, ... as `true` to go back to the room's default (not both for the same permission: `400`); `unschedule: false`
keeps scheduled changes.  Response: the user's new permissions, as above.

```json
{"write": false, "upload": false}
```

**`GET /room/<room>/futurePermissions/<session_id>`** (**moderator**) — changes scheduled for this user:

```json
[{"at": 1796981440.85, "write": true}, {"at": 1796985000.1, "banned": false}]
```

`GET /room/<room>/futurePermissions` lists everybody's, each with `session_id`.  The `banned: false` entry is the end of a timed ban.

**`POST /room/<room>/futurePermissions/<session_id>`** (**moderator**) — schedules a change: `{"write": true, "in": 3600}`
(`read`/`write`/`upload` to set, `in` seconds from now, between 0 and 10^9; at least one permission and `in` are required, else `400`).
Response: the user's scheduled changes, as above.  Typically used right after a
permission change, to end a temporary mute.

### Messages

**`GET /room/<room>/messages/recent`** and **`GET /room/<room>/messages/before/<id>`** — the newest messages of the room, or the ones before message `<id>`, newest
first; `limit` (default 100, at most 256).  Needs read permission.

```json
[{"id": 1, "session_id": "bd4bbe6e...", "posted": 1796977840.82, "seqno": 1, "data": "Cg0KC2hlbGxvIHdvcmxk", "signature": "c2ln..."}]
```

**`DELETE /room/<room>/message/<id>`** — deletes a message: a moderator any message, a user their own.  `{}`; `404` if there is no such message, `403`.
**`DELETE /room/<room>/all/<session_id>`** — deletes all of a user's messages and files in the room (**moderator**; an admin's only by an admin).  `{}`;
`404` if the user had none.  Audited as `message.delete` and `message.delete_all`.

**`POST /room/<room>/pin/<id>`**, **`POST /room/<room>/unpin/<id>`**, **`POST /room/<room>/unpin/all`** — pins a message (it is added to
`pinned_messages` of the room, last pinned last), unpins one, or all.  **Room admin.**  `{}`; `404` when pinning a message
that doesn't exist.  Audited as `message.pin`, `message.unpin`, `message.unpin_all`.

## Audit log

Every moderation and administration action is recorded in a hash-chained, append-only log, whoever did it and however: through
this API or the BChat apps (`source` `app`), or on the command line (`cli`).  Recorded actions are
`room.create`, `room.delete`, `room.name`, `room.description`, `room.image`, `room.default_read`, `room.default_accessible`,
`room.default_write`, `room.default_upload`, `room.moderator_add`, `room.moderator_remove`, `room.ban`,
`room.unban`, `room.permissions`, `room.future_add`, `room.future_clear`, `message.delete`, `message.delete_all`,
`message.pin`, `message.unpin`, `message.unpin_all`, `global.moderator_add`, `global.moderator_remove`,
`global.ban` and `global.unban`.  `GET /audit` reads it; `python3 -mbsgs --audit-verify` checks the
chain on the server, and its output should be kept somewhere else now and then.

## CORS (web app)

Browsers only let a web page call another origin's API if the server says so.  The native apps and
onion requests never need this, and by default the server adds no CORS headers at all.  To allow the
web build of the app, list the origin that the app is served from in `bsgs.ini` and restart:

```ini
[admin]
cors_origins =
    https://admin.example.net
    http://localhost:8080
```

An origin is written as the browser sends it: `scheme://host` or `scheme://host:port`, without
path or trailing slash, and no wildcards (the server refuses to start on an invalid value).  For a
request whose `Origin` header is **exactly** one of these:

- `OPTIONS` (the preflight the browser sends first) is answered for any path with `204 No Content`,
  without authentication, because a preflight carries no credentials;
- every response, errors included, gets

  ```
  Access-Control-Allow-Origin: <that origin>
  Vary: Origin
  Access-Control-Allow-Methods: GET, POST, PUT, DELETE, OPTIONS
  Access-Control-Allow-Headers: Content-Type, Content-Disposition, X-BSGS-Pubkey, X-BSGS-Nonce, X-BSGS-Timestamp, X-BSGS-Signature
  Access-Control-Expose-Headers: Content-Disposition, Content-Length
  Access-Control-Max-Age: 600
  ```

  (`Access-Control-Expose-Headers` is what lets the web app read the `Content-Disposition` (the file
  name) and `Content-Length` of a file download, `GET /room/<room>/file/<id>`: a browser hides all
  response headers but a few basic ones from a page of another origin unless the server exposes them.)

The origin is always echoed, never `*`, and `Access-Control-Allow-Credentials` is never sent: requests are
authorized by their signature, not by cookies.  A request from another origin (or with no
`Origin`) gets none of this (only `Vary: Origin` while CORS is on, so that caches keep the answers apart), and
a preflight from it is not answered.  The `Origin` of the outer request counts; requests inside an onion
request or a batch never get CORS headers.  When the server sits behind nginx, do not add CORS headers there as well, and do not remove
the `Origin` header.

## HTTPS (web app)

The web app is served over HTTPS and a page served over HTTPS may only call HTTPS APIs (browsers block
"mixed content"), so the server must be reachable over HTTPS when the web app is used.  The server speaks plain HTTP behind uwsgi: terminate TLS in
front of it with nginx, as `docs/security.md` recommends anyway (requests that reach the server directly, such as `X-BSGS-*` requests,
are not otherwise encrypted).  `http://localhost` is the one exception browsers make, which is what the
`http://localhost:8080` example above is for during development.

```nginx
server {
    listen 443 ssl http2;
    listen [::]:443 ssl http2;
    server_name groups.example.net;

    ssl_certificate     /etc/letsencrypt/live/groups.example.net/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/groups.example.net/privkey.pem;
    add_header Strict-Transport-Security "max-age=31536000" always;

    client_max_body_size 12M;     # at least [limits] max_request_size

    location / {
        proxy_set_header X-Real-IP $remote_addr;
        proxy_pass http://127.3.2.1:4242$request_uri;   # as in contrib/uwsgi-bsgs-proxied.ini
    }
}

server {
    listen 80;
    listen [::]:80;
    server_name groups.example.net;
    return 301 https://$host$request_uri;
}
```

Use a certificate that browsers trust (e.g. Let's Encrypt).  Set `[net] base_url` to the public `https://`
URL.  The page of the web app and this server may be on different hosts: that is what CORS is for.
