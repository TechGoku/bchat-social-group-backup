#!/usr/bin/env python3
"""
Load test for the social group server's polling paths.

Seeds a throwaway database with rooms, users, messages, deletions and moderators, then drives the
endpoints that BChat apps hit every few seconds, in-process through the Flask test client (no
uwsgi, no onion layer: this measures the server's own cost).

Scenarios:

  legacy-current  POST /legacy/compact_poll for --rooms-per-poll rooms, with cursors at the latest
                  message id and deletion seqno (the steady state of an idle app).
  legacy-behind   As above, but each room has 5 messages the client hasn't seen yet.
  modern-current  POST /sequence with messages/since + pollInfo for each room, X-BSGS signed,
                  cursors current.
  modern-since    As modern-current but only the messages/since requests, which is what
                  "SQL statements per messages/since" is measured with.

Requests come from --clients distinct clients, each polling its own fixed set of
--rooms-per-poll rooms, as an app does; every client polls once before the measurement starts, so
what is reported is the steady state (first-poll writes and cache fills are excluded).  Caches and
write throttles only help on repeat polls, so this matters.

Run from the repository root, e.g.:

    python3 contrib/loadtest/loadtest.py --scenario legacy-current --procs 4

Reports requests/s, latency percentiles, and SQL statements, writes and new database connections
per request.  Numbers are only comparable between runs on the same machine.
"""

import argparse
import json
import multiprocessing
import os
import random
import statistics
import sys
import tempfile
import threading
import time

# Never pick up a bsgs.ini from the current directory: we want default settings and quiet logging.
os.environ.setdefault('BSGS_CONFIG', '')
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..')))

import logging  # noqa: E402

import sqlalchemy  # noqa: E402
from nacl.signing import SigningKey  # noqa: E402
from nacl.utils import random as nacl_random  # noqa: E402

from bsgs import config  # noqa: E402

config.LOG_LEVEL = 'WARNING'

from bsgs import crypto, db, utils, web  # noqa: E402
from bsgs.hashing import blake2b  # noqa: E402
import bsgs.omq  # noqa: E402

bsgs.omq.test_suite = True
web.app.logger.setLevel(logging.WARNING)


class Counters:
    """SQL statement counters, hooked into the engine; shared by all threads of a process."""

    def __init__(self):
        self.lock = threading.Lock()
        self.reset()

    def reset(self):
        with getattr(self, 'lock', threading.Lock()):
            self.selects = self.writes = self.other = self.connects = 0

    def install(self, engine):
        @sqlalchemy.event.listens_for(engine, "before_cursor_execute")
        def count(conn, cursor, statement, parameters, context, executemany):
            word = statement.lstrip().split(None, 1)[0].upper() if statement.strip() else ''
            with self.lock:
                if word in ('SELECT', 'WITH'):
                    self.selects += 1
                elif word in ('INSERT', 'UPDATE', 'DELETE'):
                    self.writes += 1
                else:
                    self.other += 1

        @sqlalchemy.event.listens_for(engine.pool, "connect")
        def connected(dbapi_conn, record):
            with self.lock:
                self.connects += 1


counters = Counters()


def seed(args):
    """Creates the database and returns the per-client polling state."""
    rng = random.Random(args.seed)
    conn = db.get_conn()

    with conn.begin():
        room_ids = []
        for i in range(args.rooms):
            room_ids.append(
                db.insert_and_get_pk(
                    "INSERT INTO rooms (token, name) VALUES (:t, :n)",
                    "id",
                    t=f"room{i}",
                    n=f"Room {i}",
                    dbconn=conn,
                )
            )

        users = []
        for i in range(args.users):
            sk = SigningKey(rng.randbytes(32))
            sid = 'bd' + sk.verify_key.to_curve25519_public_key().encode().hex()
            uid = db.insert_and_get_pk(
                "INSERT INTO users (session_id) VALUES (:s)", "id", s=sid, dbconn=conn
            )
            users.append({'id': uid, 'session_id': sid, 'sk': sk})

        for r in room_ids:
            for _ in range(args.messages):
                data = rng.randbytes(rng.randint(80, 300))
                db.query(
                    """
                    INSERT INTO messages (room, "user", data, data_size, signature)
                    VALUES (:r, :u, :d, :s, :sig)
                    """,
                    r=r,
                    u=rng.choice(users)['id'],
                    d=data,
                    s=len(data) + rng.randint(0, 40),
                    sig=rng.randbytes(64),
                    dbconn=conn,
                )
            ids = [
                row[0]
                for row in db.query("SELECT id FROM messages WHERE room = :r", r=r, dbconn=conn)
            ]
            for mid in rng.sample(ids, min(args.deleted, len(ids))):
                db.query("DELETE FROM message_details WHERE id = :m", m=mid, dbconn=conn)

            # Two visible room mods and one hidden room admin per room:
            for u, vis, admin in (
                (users[0], True, False),
                (users[1], True, False),
                (users[2], False, True),
            ):
                db.query(
                    """
                    INSERT INTO user_permission_overrides (room, "user", moderator, admin, visible_mod)
                    VALUES (:r, :u, TRUE, :a, :v)
                    """,
                    r=r,
                    u=u['id'],
                    a=admin,
                    v=vis,
                    dbconn=conn,
                )

        # A hidden global moderator:
        db.query("UPDATE users SET moderator = TRUE WHERE id = :u", u=users[3]['id'], dbconn=conn)

    rooms = []
    for r in room_ids:
        token, seq, info = db.query(
            "SELECT token, message_sequence, info_updates FROM rooms WHERE id = :r",
            r=r,
            dbconn=conn,
        ).first()
        max_id = db.query("SELECT MAX(id) FROM messages WHERE room = :r", r=r, dbconn=conn).first()[
            0
        ]
        max_del = db.query(
            "SELECT MAX(seqno) FROM messages WHERE room = :r AND data IS NULL", r=r, dbconn=conn
        ).first()[0]
        # The id the client would have seen 5 non-deleted messages ago:
        behind = db.query(
            """
            SELECT id FROM messages WHERE room = :r AND data IS NOT NULL
            ORDER BY id DESC LIMIT 1 OFFSET 5
            """,
            r=r,
            dbconn=conn,
        ).first()
        rooms.append(
            {
                'token': token,
                'seqno': seq,
                'info_updates': info,
                'max_id': max_id,
                'max_del': max_del or 0,
                'behind_id': behind[0] if behind else 0,
            }
        )
    conn.close()

    for u in users:
        u['token'] = utils.make_legacy_token(u['session_id']).hex()
    return rooms, users


def x_bsgs_headers(sk, method, path, body=None):
    nonce = nacl_random(16)
    ts = str(int(time.time()))
    to_sign = [crypto.server_pubkey_bytes, nonce, ts.encode(), method.encode(), path.encode()]
    if body:
        to_sign.append(blake2b(body, digest_size=64))
    sig = sk.sign(b''.join(to_sign)).signature
    return {
        'X-BSGS-Pubkey': '00' + sk.verify_key.encode().hex(),
        'X-BSGS-Nonce': utils.encode_base64(nonce),
        'X-BSGS-Timestamp': ts,
        'X-BSGS-Signature': utils.encode_base64(sig),
    }


def make_clients(args, rooms, users):
    """
    The polling clients: each is one user (not one of the moderators) who polls the same fixed
    set of rooms every time, as an app does.  That matters: caches and write throttles only help
    on repeat polls.
    """
    rng = random.Random(args.seed + 1)
    return [
        {'user': u, 'rooms': rng.sample(rooms, min(args.rooms_per_poll, len(rooms)))}
        for u in users[4 : 4 + args.clients]
    ]


def build_request(args, clients, rng, client=None):
    """Returns (method, path, body bytes, headers) for one simulated poll."""
    client = client or rng.choice(clients)
    user, mine = client['user'], client['rooms']

    if args.scenario.startswith('legacy'):
        behind = args.scenario == 'legacy-behind'
        reqs = [
            {
                'room_id': r['token'],
                'auth_token': user['token'],
                'from_message_server_id': r['behind_id'] if behind else r['max_id'],
                'from_deletion_server_id': r['max_del'],
            }
            for r in mine
        ]
        body = json.dumps({'requests': reqs}).encode()
        return 'POST', '/legacy/compact_poll', body, {'Content-Type': 'application/json'}

    subreqs = []
    for r in mine:
        subreqs.append({'method': 'GET', 'path': f"/room/{r['token']}/messages/since/{r['seqno']}"})
        if args.scenario == 'modern-current':
            subreqs.append(
                {'method': 'GET', 'path': f"/room/{r['token']}/pollInfo/{r['info_updates']}"}
            )
    body = json.dumps(subreqs).encode()
    headers = x_bsgs_headers(user['sk'], 'POST', '/sequence', body)
    headers['Content-Type'] = 'application/json'
    return 'POST', '/sequence', body, headers


def run_worker(args, clients, n_requests, worker_seed, results, *, each_client_once=False):
    rng = random.Random(worker_seed)
    latencies = []
    errors = 0
    with web.app.test_client() as client:
        for i in range(len(clients) if each_client_once else n_requests):
            method, path, body, headers = build_request(
                args, clients, rng, clients[i] if each_client_once else None
            )
            start = time.perf_counter()
            r = client.open(path, method=method, data=body, headers=headers)
            latencies.append(time.perf_counter() - start)
            if r.status_code != 200:
                errors += 1
            elif args.scenario.startswith('legacy'):
                errors += sum(x.get('status_code') != 200 for x in r.json['results'])
            else:
                errors += sum(x.get('code') != 200 for x in r.json)
    results.append((latencies, errors))


def run_process(args, clients, proc_idx, n_requests, queue):
    if proc_idx is not None:
        # Forked child: never reuse the parent's pooled connections.
        db.init_engine(args.db_url, bsgs_skip_init=True)
        counters.reset()
        counters.install(db.engine)

    # Warm up outside the measurement: every client polls once, so what is measured is the steady
    # state (connection pool and caches filled, first-poll activity writes done).
    warm = []
    run_worker(args, clients, 0, 1, warm, each_client_once=True)
    counters.reset()

    results = []
    per_thread = n_requests // args.threads
    threads = [
        threading.Thread(
            target=run_worker,
            args=(args, clients, per_thread, (proc_idx or 0) * 1000 + t + 2, results),
        )
        for t in range(args.threads)
    ]
    start = time.perf_counter()
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    elapsed = time.perf_counter() - start

    lat = [x for r in results for x in r[0]]
    errors = sum(r[1] for r in results)
    out = (
        lat,
        errors,
        elapsed,
        counters.selects,
        counters.writes,
        counters.other,
        counters.connects,
    )
    if queue is not None:
        queue.put(out)
    return out


def main():
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument(
        '--scenario',
        choices=('legacy-current', 'legacy-behind', 'modern-current', 'modern-since'),
        default='legacy-current',
    )
    ap.add_argument('--rooms', type=int, default=20)
    ap.add_argument('--users', type=int, default=500)
    ap.add_argument('--messages', type=int, default=500, help="messages per room")
    ap.add_argument('--deleted', type=int, default=50, help="deleted messages per room")
    ap.add_argument('--rooms-per-poll', type=int, default=5)
    ap.add_argument(
        '--clients',
        type=int,
        default=100,
        help="distinct polling clients (users), each polling a fixed set of rooms",
    )
    ap.add_argument('--requests', type=int, default=2000, help="total measured requests")
    ap.add_argument(
        '--procs', type=int, default=1, help="forked worker processes (like uwsgi processes)"
    )
    ap.add_argument('--threads', type=int, default=1, help="threads per process")
    ap.add_argument(
        '--db', help="sqlite file path or postgresql:// url (default: a temp sqlite file)"
    )
    ap.add_argument('--seed', type=int, default=12345)
    ap.add_argument('--json', action='store_true', help="print a single JSON result line")
    args = ap.parse_args()

    tmpdir = tempfile.mkdtemp(prefix='bsgs-loadtest-')
    config.UPLOAD_PATH = tmpdir
    if args.db and args.db.startswith('postgresql'):
        args.db_url = args.db
    else:
        args.db_url = 'sqlite:///' + (args.db or os.path.join(tmpdir, 'bsgs.db'))

    db.init_engine(args.db_url)
    rooms, users = seed(args)
    clients = make_clients(args, rooms, users)
    counters.install(db.engine)

    if args.procs <= 1:
        outs = [run_process(args, clients, None, args.requests, None)]
    else:
        db.engine.dispose()
        ctx = multiprocessing.get_context('fork')
        queue = ctx.Queue()
        procs = [
            ctx.Process(
                target=run_process, args=(args, clients, i, args.requests // args.procs, queue)
            )
            for i in range(args.procs)
        ]
        for p in procs:
            p.start()
        outs = [queue.get() for _ in procs]
        for p in procs:
            p.join()

    lat = sorted(x for o in outs for x in o[0])
    n = len(lat)
    errors = sum(o[1] for o in outs)
    elapsed = max(o[2] for o in outs)
    selects, writes, other, connects = (sum(o[i] for o in outs) for i in (3, 4, 5, 6))

    def pct(p):
        return lat[min(n - 1, int(p / 100 * n))] * 1000

    result = {
        'scenario': args.scenario,
        'db': 'postgresql' if args.db_url.startswith('postgresql') else 'sqlite',
        'procs': args.procs,
        'threads': args.threads,
        'rooms_per_poll': args.rooms_per_poll,
        'requests': n,
        'errors': errors,
        'req_per_s': round(n / elapsed, 1),
        'p50_ms': round(pct(50), 2),
        'p95_ms': round(pct(95), 2),
        'p99_ms': round(pct(99), 2),
        'mean_ms': round(statistics.mean(lat) * 1000, 2),
        'selects_per_req': round(selects / n, 2),
        'writes_per_req': round(writes / n, 2),
        'other_stmts_per_req': round(other / n, 2),
        'connects_per_req': round(connects / n, 2),
    }
    if args.json:
        print(json.dumps(result))
    else:
        for k, v in result.items():
            print(f"{k:>20}: {v}")


if __name__ == '__main__':
    main()
