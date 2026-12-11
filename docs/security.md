# BSGS security

This document lists the security-related settings of the Social Group Server (BSGS), explains how
legacy auth tokens are revoked, and gives deployment hardening advice.

Every limit described here has a default chosen so that normal BChat clients never reach it; a
default install behaves exactly like one without the limits as far as clients are concerned.  All
settings go in `bsgs.ini` (see `bsgs.ini.sample`, which documents each one); the server reads the
file at startup, so restart it after changing a value.

## Settings

| Setting | Default | What it protects |
|---|---|---|
| `[limits] max_request_size` | derived from `[files] max_size`: `max(12000000, max_size * 4/3 + 4000000)`, i.e. 12000000 bytes with the default upload size | Memory and bandwidth.  Request bodies larger than this are refused with `413` before they are read (Flask `MAX_CONTENT_LENGTH`).  The default leaves room for a maximum-size legacy upload (base64 encoded, inside an onion request).  Keep uwsgi's `limit-post` at or above it. |
| `[limits] batch_max_requests` | `200` | CPU/DB amplification: one `/batch` or `/sequence` request may contain at most this many subrequests (`400` otherwise).  Batches and onion endpoints can not be nested inside a batch, and onion requests can not target another onion endpoint, so one request can not fan out further. |
| `[limits] compact_poll_max_rooms` | `256` | CPU/DB amplification of legacy `/legacy/compact_poll`: at most this many rooms per request (`400` otherwise). |
| `[users] auth_window` | `86400` (seconds) | Replay of captured `X-BSGS-*` authenticated requests.  The `X-BSGS-Timestamp` of a request may differ from the server clock by at most this much (`425` otherwise).  It can not be set above 86400, because request nonces are only remembered for 24 hours (a longer window would let a captured request be replayed once its nonce was forgotten).  Lower it (e.g. `300`) if your clients have accurate clocks. |
| `[users] legacy_token_epoch` | `0` | Legacy auth token revocation; see [Legacy auth tokens](#legacy-auth-tokens).  Increase it and restart to revoke every legacy token at once. |
| `[files] max_size` | `6000000` (bytes) | Largest single upload (`413`). |
| `[files] upload_quota_window` | `86400` (seconds) | Disk exhaustion: the rolling period over which each user's uploads are counted. |
| `[files] upload_quota_count` | `500` | Disk exhaustion: maximum uploads per user per window, across all rooms.  `0` disables the count limit. |
| `[files] upload_quota_size` | `2000000000` (bytes) | Disk exhaustion: maximum total upload size per user per window.  `0` disables the size limit. |
| `[log] level` | `WARNING` | Information disclosure through logs.  `DEBUG` logs request details; do not leave it enabled in production. |
| `[crypto] key_file` | `key_x25519` | Location of the server's private key.  Created automatically with mode `0600`; a `CRITICAL` log banner is written at startup if group/others can read or write it. |

### Upload quota

Uploads (through `POST /room/<room>/file` and legacy `POST /legacy/files`) are counted per user from
the `files` table: an upload is refused with `429 Too Many Requests` if the user already has
`upload_quota_count` uploads, or the new file would take their total past `upload_quota_size` bytes,
within the last `upload_quota_window` seconds.  Moderators and admins of the room the file is
uploaded to (and global moderators/admins) are exempt, for example so that they can set room images.
Files that have been deleted or expired and cleaned up no longer count.  A legacy client sees the
refusal as an ordinary failed upload (HTTP/`status_code` 429), not as an authentication failure, so
it never discards its token because of it.

### Request authentication

`X-BSGS-*` requests are verified before anything is written to the database: a request with a bad
signature creates no user row and no nonce record, and already-known banned users are rejected
before the signature is checked.  Nonces can not be reused within 24 hours.

### Logging

At `INFO` and above, any run of 64 or more hex digits in a log message or traceback (BChat ids,
public keys, legacy auth tokens) is abbreviated to its first 6 and last 4 characters.  `DEBUG` output
is not filtered and may contain full ids.  uwsgi's per-request logging is disabled in the shipped
configs because direct request URLs can contain ids.

### Web viewer

The HTML pages (`/`, `/r/<room>/`, the invite QR code) and Flask's `/static/` files are served with:

- `Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-eval'; img-src 'self'
  https://avatars.githubusercontent.com; object-src 'none'; base-uri 'none'; form-action 'none';
  frame-ancestors 'none'`
- `X-Content-Type-Options: nosniff`
- `Referrer-Policy: no-referrer`

The page contains no inline script or style (the room token and poll URL are `data-*` attributes
read by `view_room.js`), so `'unsafe-inline'` is not needed.  `'unsafe-eval'` is needed because the bundled
`protobuf.js` 6.x builds its decoders with `new Function`; the favicon is an external image.  If you
do not want either exception, remove the favicon link from `templates/base.html` and replace
`protobuf.min.js` with a statically generated module.  These headers are only added to the viewer
responses, never to API, legacy or onion responses.  If you proxy through nginx do not strip them.

## Legacy auth tokens

Legacy clients (the Android app) authenticate with an `Authorization: <token>` header, or with the
`auth_token` field of `/legacy/compact_poll`.  A token is obtained by asking for a challenge
(`GET /legacy/auth_token_challenge?public_key=<id>`, which is only decryptable by the owner of that
key) and is always 97 bytes: a 64-byte server signature followed by the 33-byte BChat id.  Clients
treat it as an opaque value and respond to a `401` by discarding it and requesting a new one.

Originally the signature covered just the BChat id, so a token was valid forever, in every room, and
could not be revoked.  The format is unchanged, but each *(user, room)* pair now has an epoch (table
`legacy_token_epochs`, default 0) and the server has a global epoch (`[users] legacy_token_epoch`,
default 0):

- While both epochs are 0, which is the case on every fresh or upgraded server until something is
  revoked, the signed message is just the BChat id.  Tokens are byte-for-byte what older servers
  issued, existing tokens keep working, and a token works in every room (the original behaviour).
- Otherwise the signature also binds the room and both epochs.  Changing either epoch makes every
  token signed under the old value fail verification (`401`); the client then fetches a new token
  through the challenge.  New tokens are bound to a single room.

How to revoke:

- **One user, one room:** the client calls `DELETE /legacy/auth_token` with the `Room` header (the
  app does this when leaving a room; before this change that endpoint answered `404`).  It bumps that
  user's epoch for that room only, so their tokens for other rooms keep working.
- **Everybody:** raise `[users] legacy_token_epoch` (for example from `0` to `1`) and restart.  Every
  client gets one `401` per room and transparently re-authenticates.  Never lower the value: going
  back to a previous epoch makes the tokens issued under that epoch valid again.
- **Banning** a user does not need revocation: banned users are refused by every permission check
  (`403`) and can not obtain new tokens, whatever token they hold.

Verified tokens are cached in each worker process for 10 seconds, so a revocation reaches every
worker within 10 seconds (the worker that handled the revocation applies it immediately).
`auth_token_challenge` does not create user rows; the row is created on the user's first
authenticated request.

## Deployment hardening

- **Do not run as root.**  Run the server as a dedicated unprivileged user and group (the `uid=` and
  `gid=` lines in the uwsgi configs).  Do not run it as a user that can log in interactively or owns
  other data, and do not give it write access to the code.  Port 80 or 443 should be bound by nginx,
  not by BSGS.
- **File permissions.**  The data directory (`chdir=` in uwsgi: the database, `key_x25519`, uploads,
  `bsgs.ini`) should be owned by that user and not accessible to others: `chmod 700` the directory,
  `chmod 600 key_x25519 bsgs.db bsgs.ini`.  `key_x25519` is the server identity and signs legacy
  tokens: anyone who reads it can impersonate the server and mint tokens.  If it was ever exposed,
  replace it (clients must be given the new public key) and raise `legacy_token_epoch`.  Back up the
  key and database with the same restricted permissions.  With PostgreSQL use a dedicated database
  user with a password and connect over a unix socket or localhost; the database user needs no
  superuser rights.
- **TLS at nginx.**  Onion requests are end-to-end encrypted, but anything that reaches the server
  directly over HTTP (the web viewer, `X-BSGS-*` requests, legacy `Authorization` tokens) is not.
  Put nginx in front of the `uwsgi-bsgs-proxied*.ini` configs, terminate TLS there (HTTPS only,
  redirect port 80, HSTS), and set `[net] base_url` to the public `https://` URL.  Match nginx limits
  to the server's: `client_max_body_size` at least `[limits] max_request_size` (12m by default), and
  consider `limit_req` / `limit_conn` zones per client address.  Keep uwsgi bound to a unix socket
  or `127.0.0.1` (the proxied configs do), never to a public address.
- **Firewall.**  Only the ports nginx serves (80/443) need to be reachable from the internet.  The
  oxenmq listener (`[net] omq_listen`, default `tcp://*:22028`) accepts curve-encrypted connections
  from anywhere with basic access; if you do not use it, block the port or disable the listener by
  setting `omq_listen =` to an empty value.  The internal socket (`omq_internal`, an `ipc://` path)
  is unauthenticated: keep it on a local path only the server's user can access.  Database ports
  must not be exposed.
- **uwsgi limits.**  The shipped configs set `master`, `limit-post`, `harakiri`, `max-requests`,
  `reload-on-rss` and disable per-request logging.  If you raise `[limits] max_request_size` or
  `[files] max_size`, raise `limit-post` to match.
- **Logging.**  Leave `[log] level` at `WARNING` (or `INFO` at most) in production, and restrict
  access to log files and journals.
- **Updates.**  Keep the Python packages and the OS patched; the server is built on Flask, uwsgi,
  SQLAlchemy, PyNaCl and `cryptography`.
