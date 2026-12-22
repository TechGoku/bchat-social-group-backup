# BSGS performance

This document explains what a BChat client costs the server, which settings change that, how to
size uwsgi, and shows measurements of the polling paths before and after the performance work on
this branch.

BChat apps poll every room they have open every few seconds, and nearly every poll finds nothing
new.  So the cost of a server is dominated not by posting or uploading but by *idle polls*:
`POST /legacy/compact_poll` (older apps, many rooms per request) and `GET
/room/<room>/messages/since/<seqno>` (usually inside a `/sequence` or `/batch` request).  The work
on this branch makes an idle poll cost a few cheap reads and no write.

## What changed

- **No write per poll.**  Every poll used to update `users.last_active` and upsert
  `room_users.last_active`, which serialised all uwsgi processes on the SQLite write lock.  Activity
  is only ever used in units of days, so each process now writes it at most once per
  `activity_write_interval` seconds per user and room (default 60).
- **Idle polls skip their queries.**  Every post, edit and deletion bumps `rooms.message_sequence`
  in the database (triggers).  A poll loads the room anyway, so each process remembers, per room, the
  highest message id and deletion seqno seen at a given `message_sequence`; while the freshly loaded
  room still has that `message_sequence`, and the client's cursor is at or past those values, the
  message and deletion queries are skipped.  This is exact: a change made by any process, or by SQL
  run by hand, bumps the counter and the next poll recomputes (`poll_cache`).
- **Moderator lists are cached** per process and room (`moderator_cache_ttl`), validated against the
  room's `info_updates` counter.
- **The polling user is looked up once per `compact_poll`**, not once per room.
- **Indexes** for three hot queries (`messages_deleted`, `users_moderator`, `inbox_sender`).  The
  deletions part of a poll used to walk every message of the room (17 ms for a room of 100,000
  messages with 20 deletions, 9 microseconds now), and the global moderator lookup scanned the
  whole `users` table for every room.  New databases get them from the schema, existing ones from a
  migration that runs on startup.
- **SQLite**: databases are put into WAL mode (readers no longer block the writer or each other),
  with `synchronous=NORMAL`, a pool of connections per process instead of a new connection (and
  schema parse) per request, a 5 s busy timeout, a 16 MB page cache, in-memory temp tables and
  memory-mapped reads.

## Measurements

PLACEHOLDER_MEASUREMENTS

## Settings

All of these are in `bsgs.ini` (see `bsgs.ini.sample`) and are read at startup, so restart the
service after changing them.  The defaults are right for nearly everyone.

| Setting | Default | What it does | Trade-off |
|---|---|---|---|
| `[rooms] activity_write_interval` | `60` (seconds) | Each uwsgi process writes a user's last-activity time (`users.last_active`) and their per-room activity (`room_users.last_active`) at most this often per user and room.  A polling client would otherwise cause two writes per room every few seconds.  `0` writes on every request. | The recorded time can be up to this much older than the user's real last request.  The "active users" counts (1, 7, 14, 30 days) and the pruning of old activity work in days, so a minute is invisible.  The first request of a user in a process always writes.  Setting `0` costs two writes per room polled, per request; only worth it for a tiny server where exact timestamps matter to you. |
| `[rooms] poll_cache` | `true` | Lets a poll skip its message/deletion queries when the room has had no post, edit or deletion since the client's cursor, as described above.  One small tuple per room per process is kept (the cache is cleared if it reaches 10,000 rooms). | Results are identical with it on or off (the test suite compares them); it only saves queries, at the price of reading one counter from the database per room, which the poll needs anyway.  Turn it off only to rule it out when debugging: `poll_cache = false`. |
| `[rooms] moderator_cache_ttl` | `10` (seconds) | How long a process may reuse a room's moderator list.  `0` disables the cache. | Adding or removing a *visible* moderator or admin is seen at once by every process (the room's `info_updates` counter changes).  Changing only whether a moderator is publicly visible, or adding/removing a *hidden global* moderator, is seen at once by the process that made the change and up to this many seconds later by the others.  Moderator *permissions* are never cached: they are checked against the database on each request, so a removed moderator loses their powers immediately; only the list shown in room info lags. |
| `[db] sqlite_synchronous` | `normal` | SQLite's `PRAGMA synchronous` while the database is in WAL mode (which bsgs enables itself): `off`, `normal`, `full` or `extra`. | `normal` does not `fsync` on each commit: after a power loss or operating system crash (not after a mere process crash or restart) the last few seconds of writes can be lost, but the database cannot be corrupted.  `full` makes every commit durable, at several times the cost per write for write-heavy traffic (posting, uploads).  Idle polls no longer write, so even `full` is affordable on a quiet server. |
| `[limits] compact_poll_max_rooms` | `256` | Most rooms one legacy `compact_poll` may poll. | A safety limit, not a tuning knob: it bounds the work one request can ask for (a poll of `n` rooms costs about `n` times a poll of one).  Lower it if your clients are in few rooms and you want less amplification. |
| `[limits] batch_max_requests` | `200` | Most subrequests in one `/batch` or `/sequence`. | Same: bounds the work per request. |

Built in and not configurable: the SQLite connection pool (8 connections plus 16 more under load,
per process), the PRAGMAs listed above, and the sizes of the caches (10,000 rooms for the poll
state and moderator lists, 200,000 user/room pairs for the activity throttle; when full a cache is
simply emptied).  All caches are per process and need no setup.

To measure the effect of a setting on your hardware use the load test below with a modified
`bsgs.ini` (set `BSGS_CONFIG`; the load test ignores it unless you do).

## uwsgi processes and threads

The shipped uwsgi configs start `processes = 2`, no `threads`, plus the mule (one more process that
runs the periodic cleanup every 10 seconds and is otherwise idle).  Each worker handles one request
at a time.

PLACEHOLDER_SIZING

## Running the load test

`contrib/loadtest/loadtest.py` seeds a throwaway database (default: SQLite in a temporary
directory; pass `--db postgresql://...` for an empty PostgreSQL database) with rooms, users,
messages, deletions and moderators, and drives the polling endpoints in-process through the Flask
test client: no uwsgi, no onion layer, no network, so it measures the server's own cost per
request.  Each simulated client polls its own fixed set of rooms, like an app, and every client polls
once before measurement starts so that first-poll writes and cache fills are excluded.

```bash
python contrib/loadtest/loadtest.py --scenario legacy-current --rooms-per-poll 10 --requests 2000
python contrib/loadtest/loadtest.py --scenario modern-since --rooms-per-poll 1 --procs 4 --requests 8000
python contrib/loadtest/loadtest.py --help
```

Scenarios: `legacy-current` and `legacy-behind` (`/legacy/compact_poll` with cursors at the latest
message, or five messages behind), `modern-current` (`/sequence` with `messages/since` and
`pollInfo` per room) and `modern-since` (only the `messages/since` subrequests).  `--procs` forks
worker processes like uwsgi's `processes`, `--threads` runs threads in each.  It prints requests per
second, latency percentiles, and SQL statements (reads, writes) and new database connections per
request.

Compare numbers only between runs on the same machine, with nothing else busy: the shared machine
used for the numbers above was not quiet, so expect variation of 10% or so.
