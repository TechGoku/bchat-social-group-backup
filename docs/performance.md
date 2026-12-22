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

These numbers compare the original code (commit `69bcb80`) with this branch, using
`contrib/loadtest/loadtest.py` (see [Running the load test](#running-the-load-test)): in-process
through the Flask test client, SQLite database, Python 3.12.3, Flask 3.1, a laptop with 12 logical
CPUs that was also running other jobs (so single runs vary by up to about 20%, and an occasional run
is much slower; each figure is the median of 3 runs, with the range of the 3 in brackets).  The
database holds 20 rooms with 500 messages each (50 of them deleted), 500 users, 2 visible
moderators and a hidden admin per room and a hidden global moderator; 100 clients each poll a fixed
set of 10 rooms (1 for the single-room `messages/since` line), after one unmeasured poll each.

The base commit cannot run on this machine as it is: it needs the native modules `pyonionreq`,
`oxenmq`, `oxenc` and `qrencode`, which are not installed (this branch has pure-Python
replacements).  For its runs only, they were replaced by empty stand-in modules in a temporary
directory on `PYTHONPATH` (the polling paths never call them), and its old generated
`session_pb2.py` needed `PROTOCOL_BUFFERS_PYTHON_IMPLEMENTATION=python` to load under the current
protobuf library.  Both trees ran the same `loadtest.py` with the same Python.

One process (`--procs 1`, 1000 requests):

| Request | Code | req/s | p50 ms | p95 ms | SELECTs/req | writes/req | new DB connections/req |
|---|---|---|---|---|---|---|---|
| `/legacy/compact_poll`, 10 rooms, nothing new | base | 42 (12-50) | 18.9 | 31.7 | 60 | 20 | 1 |
| | branch | **468** (384-472) | 2.05 | 2.22 | 21 | 0 | 0 |
| `/legacy/compact_poll`, 10 rooms, 5 new messages in each | base | 40 (13-40) | 23.1 | 34.4 | 60 | 20 | 1 |
| | branch | **225** (101-235) | 4.21 | 4.82 | 31 | 0 | 0 |
| `messages/since` of 1 room (in a signed `/sequence`) | base | 68 (66-154) | 10.6 | 29.2 | 4 | 3 | 1 |
| | branch | **266** (262-340) | 3.36 | 4.31 | 3 | 1 | 0 |
| `messages/since` of 10 rooms (in a signed `/sequence`) | base | 48 (42-60) | 15.5 | 35.7 | 31 | 12 | 1 |
| | branch | **189** (183-195) | 5.18 | 5.78 | 21 | 1 | 0 |

Four processes, as with uwsgi `processes = 4` (`--procs 4`, 4000 requests, 10 rooms):

| Request | Code | req/s | p50 ms | p95 ms | SELECTs/req | writes/req |
|---|---|---|---|---|---|---|
| `/legacy/compact_poll`, nothing new | base | 51 (19-76) | 38.9 | 240.9 | 60 | 20 |
| | branch | **1751** (1729-1786) | 2.12 | 2.43 | 21 | 0 |
| `messages/since` (signed `/sequence`) | base | 143 (34-159) | 17.3 | 64.0 | 31 | 12 |
| | branch | **884** (844-923) | 4.02 | 5.40 | 21 | 1 |

What these show:

- An idle 10-room poll went from 60 reads and 20 writes to 21 reads and no writes, and from about
  19 ms to about 2 ms: roughly 10 times the requests per second per process.
- Before, every poll wrote (user activity, and activity per room) and so took SQLite's single
  write lock.  Extra processes therefore did not help: four processes were *slower* than one
  (51 against 42 requests per second, with a p95 of 240 ms as they waited for each other).  Now
  four processes are about 3.7 times as fast as one.
- Each request used to open a new SQLite connection (and parse the schema), the "new DB connections"
  column; they are pooled now.
- The one write left in a signed (`X-BSGS-*`, the "modern" API) request is recording its nonce for
  replay protection.  Legacy `Authorization` token requests write nothing when idle.
- A poll still costs two reads per room (loading the room, which supplies the counters the caches
  are checked against, and the user's permissions in it) plus one for the user, and one more per
  room when there is something new to fetch.  Rooms are the multiplier, which is why clients in
  many rooms cost more; see `compact_poll_max_rooms`.

The pure per-request numbers will differ on your hardware; the statement counts do not.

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

Measured on this branch with the load test (in-process, SQLite, legacy idle poll of 10 rooms; median
of 3):

| uwsgi-like processes | 1 | 2 | 4 | 8 |
|---|---|---|---|---|
| req/s, nothing new | 395 | 770 | 1255 | 1467 |
| req/s, 5 new messages per room | 208 | 349 | 564 | 830 |

| threads in one process | 1 | 2 | 4 |
|---|---|---|---|
| req/s, nothing new | 395 | 350 | 169 |
| req/s, 5 new messages per room | 208 | 212 | 152 |

(The machine has 12 logical CPUs, 6 of them real cores, and was shared, so the step from 4 to 8
processes is partly hyperthreading and partly noise.)  And through a real uwsgi over HTTP
(`uwsgi-bsgs-proxied.ini` with `processes` set as shown, 32 concurrent client connections on the
same machine, 10-room idle polls, no errors): 450 requests per second with 1 process, 828 with 2 and
1273 with 4, so uwsgi and HTTP add little on top of the numbers above.

- **Use processes, not threads.**  The work is Python code under the GIL; more threads gave no gain
  and at 4 threads cost more than half the throughput.  Leave `threads` unset (as shipped).  (With
  PostgreSQL on another machine a few threads might hide database latency; measure with
  `--db postgresql://... --threads N` before relying on it.)
- **`processes` = the number of CPU cores**, but at least 2 so that one slow request (an upload, a
  big batch) does not stop every poll.  Throughput grows almost linearly up to the core count; the
  mule, nginx and the database also need some CPU, so on a small VPS leave a core's worth of slack.
  More processes than cores only adds memory use.
- **Memory:** a worker is about 50 MB resident (much of it shared with the uwsgi master, which is
  about 65 MB, and the mule); the caches add little (a few hundred bytes per room and per active
  user).  `reload-on-rss = 512` restarts a worker that grows past 512 MB, which should never
  happen.  Four processes are well under 400 MB.
- **How many clients?**  An idle client costs one request every poll interval.  The measured
  rate above is about 450 requests per second per process for a 10-room poll on a fast laptop core;
  assume half that on a VPS and keep another factor of two in hand for what the load test
  leaves out: the onion request layer (an X25519 key agreement and AES-GCM per request, in Python),
  posting, uploads and the mule.  That is about 100 requests per second per process, or, for apps
  that poll every 5 seconds, roughly **500 clients per process**.  So `processes = 2` is plenty for
  a community of a thousand, and `processes = 4` on a 4-core machine for a few thousand.  Check with
  your own numbers: requests per second = clients / poll interval.
- **SQLite or PostgreSQL?**  Polls no longer write, and four SQLite processes serve 1750 polls per
  second, so SQLite is enough for thousands of clients.  What still takes SQLite's single write
  lock is posting, editing, deleting, uploading and each signed request's nonce, one writer at a
  time, with the other processes waiting (up to the 5 s busy timeout).  Switch to PostgreSQL if
  posting is heavy, or you want the database on another machine.  Each worker uses one database connection at a time (plus
  one for the mule), so PostgreSQL's default `max_connections = 100` is plenty.
- **uwsgi settings that matter for load:** `harakiri = 120` kills a worker stuck for 2 minutes;
  `max-requests = 10000` restarts each worker gracefully after that many requests (a memory-leak
  guard, and why you will see workers "respawn" in the log); `buffer-size = 16384` is the largest
  request header; `limit-post` must stay at or above `[limits] max_request_size`.  uwsgi buffers
  request bodies (`post-buffering`), and a worker is occupied until an upload has arrived, so a slow
  client uploading a 6 MB file ties one up for the whole transfer.  nginx in front buffers the
  whole request first and hands uwsgi a complete one, which is the main reason to prefer it over
  listening directly on port 80 once you have many users.
- **When it is slow:** `journalctl -u bsgs` shows uwsgi's harakiri and respawn messages; check
  the CPU use of the uwsgi processes first (all busy: add processes or cores) and then whether the
  database file is on a slow or network disk (SQLite needs a local filesystem).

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

Compare numbers only between runs on the same machine, with nothing else busy.  Scale `--requests`
with `--procs` (about 1000 per process): with few requests per process the start-up cost distorts the
result.
