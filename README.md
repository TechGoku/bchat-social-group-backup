# BChat social group server (BSGS)

A self-hosted group chat server for BChat (Beldex), a fork of the Oxen Project's
[session-pysogs](https://github.com/oxen-io/session-pysogs).  It is a Python/Flask application run
by uwsgi, storing its data in SQLite (the default) or PostgreSQL.

This page covers installing and running a server on a current Linux system.  Related documents:

- [BSGS administration](administration.md): creating rooms, adding moderators and administrators.
- [Security notes](docs/security.md): the built-in limits and how to harden a deployment.
- [Performance notes](docs/performance.md): the tuning settings and uwsgi sizing.
- [`bsgs.ini.sample`](bsgs.ini.sample): every configuration setting, with its default.

## Requirements

- Linux with systemd and Python 3.12 or newer (Ubuntu 24.04 or later, Debian 13 or later, or any
  distribution with Python 3.12+).  Ubuntu 22.04 and Debian 12 have too old a Python.
- A C compiler and the Python headers, because `uwsgi` is compiled when it is installed.
- A public IP address or, better, a domain name for the server, with TCP port 80 (and 443 if you set
  up TLS) reachable from the internet.
- Optional: nginx (to terminate TLS), PostgreSQL (instead of SQLite).
- Outbound HTTPS to PyPI and `github.com` during installation: the onion request code comes from
  the [bchat-onionreq](https://github.com/TechGoku/bchat-onionreq) package (pure Python, shared
  with the file server), which `requirements.txt` pins to a release commit and fetches from GitHub.

On Ubuntu/Debian install the system packages with:

```bash
sudo apt update
sudo apt install git python3 python3-venv python3-dev build-essential
```

## Layout

| Path                               | What                                                                    |
| ---------------------------------- | ----------------------------------------------------------------------- |
| `/opt/bsgs`                        | the code and its virtualenv (`/opt/bsgs/venv`); owned by root, so read-only to the server |
| `/var/lib/bsgs`                    | the data: `bsgs.ini`, `bsgs.db`, `key_x25519`, `uploads/`; owned by user `bsgs` |
| `/etc/systemd/system/bsgs.service` | the service definition                                                  |

The server never runs as root and cannot modify its own code.

## Install

### 1. Create a system user

```bash
sudo useradd --system --user-group --home-dir /var/lib/bsgs --no-create-home \
    --shell /usr/sbin/nologin bsgs
```

### 2. Get the code and install it

```bash
sudo git clone https://github.com/Beldex-Coin/social-group-server /opt/bsgs
cd /opt/bsgs
sudo BSGS_BASE_URL=http://social.example.com ./install.sh
```

Use the address your users will connect to as `BSGS_BASE_URL`: a domain name (recommended, since it
can move to a new host later) or a public IP; `http://` or, if you set up TLS below, `https://`;
no trailing slash.

`install.sh` creates a virtualenv in `/opt/bsgs/venv`, installs the dependencies from
`requirements.txt` (including uwsgi, which takes a minute or two to compile) and the `bsgs` package
into it, and creates `/var/lib/bsgs` (owned by `bsgs`, mode 0750) containing a default `bsgs.ini`
copied from `bsgs.ini.sample`.  It prints every step, stops at the first error, and is safe to run
again: it never overwrites an existing `bsgs.ini`, database, uploads or key.

### 3. Configure

Edit `/var/lib/bsgs/bsgs.ini`.  Everything is optional except `[net] base_url`, which must be the
address users reach the server at (already set if you passed `BSGS_BASE_URL` above):

```ini
[net]
base_url = http://social.example.com
```

The file is only read when the server starts, so after changing it run
`sudo systemctl restart bsgs`.  `bsgs.ini.sample` documents every setting.  The ones most operators
look at are `[files] expiry` and `max_size`, `[limits]`, `[net] http_show_index` and
`http_show_recent`, and the `[rooms]` settings described in [performance](docs/performance.md).

The service runs in `/var/lib/bsgs` and reads the `bsgs.ini` there; the `bsgs.ini` in the source
tree (`/opt/bsgs/bsgs.ini`) is not used.  To keep the config elsewhere set the `BSGS_CONFIG`
environment variable (for the service, in a `systemctl edit bsgs` drop-in).

To use PostgreSQL instead of SQLite create an empty database and a user for it, and put the
connection string in the config; bsgs creates its tables on first start:

```ini
[db]
url = postgresql://bsgs:PASSWORD@localhost/bsgs
```

(Percent-encode special characters in the password, and since `bsgs.ini` treats `%` specially, write
each `%` of the result as `%%`: a password of `p@ss` becomes `p%%40ss`.)

### 4. Run it as a service

```bash
sudo cp /opt/bsgs/contrib/bsgs.service /etc/systemd/system/bsgs.service
sudo systemctl daemon-reload
sudo systemctl enable --now bsgs
systemctl status bsgs
```

The unit runs uwsgi from the virtualenv as the `bsgs` user in `/var/lib/bsgs`, restarts it if it
fails, and sandboxes it (`ProtectSystem=strict` with only `/var/lib/bsgs` writable, no home
directories, no capabilities, a system call filter, no writable-and-executable memory, ...).  uwsgi
runs the web workers plus one extra process, the "mule", which periodically deletes expired files
and messages.  See [`contrib/bsgs.service`](contrib/bsgs.service).  (For PostgreSQL on the same
machine, also uncomment the `After=postgresql.service` line there.)

As shipped uwsgi listens on `127.3.2.1:4242` only, for a reverse proxy.  Check that it is up:

```bash
curl http://127.3.2.1:4242/capabilities
# {"capabilities":["bsgs"]}
```

Logs go to the journal: `journalctl -u bsgs -f`.  Only errors are logged by default (requests
deliberately are not, since they can contain user IDs); `[log] level` in `bsgs.ini` changes that, but
do not leave `DEBUG` on.

Now make it reachable from outside with one of the next two sections.

### 5a. Behind nginx, with optional TLS (recommended)

```bash
sudo apt install nginx
```

Create `/etc/nginx/sites-available/bsgs` containing the following (with your own `server_name`):

```nginx
server {
    listen 80;
    listen [::]:80;
    server_name social.example.com;

    # At least the uwsgi limit-post and [limits] max_request_size (12MB by default)
    client_max_body_size 16M;

    location / {
        proxy_set_header X-Real-IP $remote_addr;
        proxy_pass http://127.3.2.1:4242$request_uri;
    }
}
```

and enable it:

```bash
sudo ln -s /etc/nginx/sites-available/bsgs /etc/nginx/sites-enabled/bsgs
sudo nginx -t && sudo systemctl reload nginx
```

(If this is the only site on the server, remove `/etc/nginx/sites-enabled/default` too.)  For HTTPS
get a certificate, here with [certbot](https://certbot.eff.org/), which also changes the nginx site
to redirect HTTP to HTTPS and renews the certificate automatically.  Then change `base_url` to the
`https://` address and restart bsgs:

```bash
sudo apt install certbot python3-certbot-nginx
sudo certbot --nginx -d social.example.com
sudoedit /var/lib/bsgs/bsgs.ini          # [net] base_url = https://social.example.com
sudo systemctl restart bsgs
```

BChat's onion requests are end-to-end encrypted either way, but anything that reaches the server
directly (the web viewer, for example) is not, so TLS is recommended.  See
[docs/security.md](docs/security.md) for rate limiting and other hardening at nginx.

### 5b. Serving directly on port 80 (no proxy)

The simplest setup is to let uwsgi serve plain HTTP on port 80 itself.  Add the drop-in that switches
the unit to [`contrib/uwsgi-bsgs-standalone.ini`](contrib/uwsgi-bsgs-standalone.ini) and gives the
service the one capability it needs to bind a low port:

```bash
sudo install -D -m 0644 /opt/bsgs/contrib/bsgs-port80.conf /etc/systemd/system/bsgs.service.d/port80.conf
sudo systemctl daemon-reload
sudo systemctl restart bsgs
```

This only works if nothing else (nginx, Apache) is listening on port 80, and it cannot do TLS: for
HTTPS use the nginx setup above instead.

### 6. Add rooms and administrators

A new server has no rooms.  Manage it with `python -m bsgs`, run as the `bsgs` user from the data
directory: it reads `bsgs.ini` from the current directory, and running it as `bsgs` keeps the files
it touches owned by `bsgs`.  The service must have been started once so that the database and key
exist.  A shell function saves typing:

```bash
bsgs() { (cd /var/lib/bsgs && sudo -u bsgs /opt/bsgs/venv/bin/python -m bsgs "$@"); }

bsgs --add-room dev --name "Developers"
bsgs --rooms dev --add-moderators BCHATID --admin
bsgs -L
```

`bsgs --help` lists every command and [BSGS administration](administration.md) explains them (it
writes `bsgs ...` for the function above).  The output of `--add-room` and `-L` includes each room's
URL with the server's public key, for example
`http://social.example.com/dev?public_key=0ea1f6ee...`: that is what BChat users enter to join.

These changes apply to the running service without a restart (a moderator's visibility may take a
few seconds to update, see `moderator_cache_ttl` in [performance](docs/performance.md)).

### 7. Check the web viewer

Open your server's address (`http://social.example.com/`) in a browser.  It lists the public rooms;
each room page shows the join URL, a QR code and (unless `http_show_recent = no`) the latest
messages.

## Admin API / admin app

Moderation and server administration are also available over HTTP, for building an admin app: see
[docs/admin-api.md](docs/admin-api.md).

## Backups

Back up regularly:

- The database: `/var/lib/bsgs/bsgs.db` for SQLite or `pg_dump` for PostgreSQL.  Do not just copy
  the `bsgs.db` file of a running server (it has `-wal` and `-shm` companion files); use SQLite's
  online backup as below, which is safe while the service runs.
- `/var/lib/bsgs/uploads/`: uploaded files and room images.
- `/var/lib/bsgs/key_x25519`: the server's private key, which is its identity.  Without it a restored
  database is a different server and every client has to rejoin with the new public key.  It never
  changes, so one copy is enough, but keep it as private as the server itself.
- `/var/lib/bsgs/bsgs.ini`.

For example, to back up into `/var/backups/bsgs` (run it daily from cron or a systemd timer, and copy
that directory off the machine):

```bash
sudo install -d -m 0700 -o bsgs -g bsgs /var/backups/bsgs
sudo -u bsgs /opt/bsgs/venv/bin/python - <<'EOF'
import sqlite3
src = sqlite3.connect('/var/lib/bsgs/bsgs.db')
dst = sqlite3.connect('/var/backups/bsgs/bsgs.db')
src.backup(dst)
dst.close()
src.close()
EOF
sudo rsync -a --delete /var/lib/bsgs/uploads/ /var/backups/bsgs/uploads/
sudo install -m 0600 /var/lib/bsgs/key_x25519 /var/lib/bsgs/bsgs.ini /var/backups/bsgs/
```

To restore, stop the service (`sudo systemctl stop bsgs`), put the files back into `/var/lib/bsgs`,
run `sudo chown -R bsgs:bsgs /var/lib/bsgs`, and start it again.  `bsgs --audit-verify` checks that
the moderation audit log (which is stored in the database) is intact.

## Upgrading

Back up first, then:

```bash
cd /opt/bsgs
sudo git pull
sudo ./install.sh
sudo systemctl restart bsgs
```

`install.sh` is the same script as for the first install: it updates the dependencies (to the
newest releases that the version ranges in `requirements.txt` allow) and leaves your data and
`bsgs.ini` alone.  Database upgrades run automatically when the service starts;
`bsgs --check-upgrades` reports whether any are pending (exit status 5) without starting the server.
New settings in `bsgs.ini.sample` all have working defaults, but compare it with your `bsgs.ini` from
time to time.  If `contrib/bsgs.service` changed, copy it over again and run
`sudo systemctl daemon-reload` before the restart.

If you customised the web viewer through `[web] template_path` or `static_path`, redo your copies
from the new `bsgs/templates` and `bsgs/static` when upgrading from a version that still had
`bsgs/static/protobuf.min.js`: the viewer no longer uses protobuf.js (its Content-Security-Policy now
forbids `eval` and any external host), so an old copy of the page would show no messages.

Keep the operating system patched too, and run `sudo ./install.sh` followed by a restart from time
to time even when there is no new release of bsgs, to pick up security fixes in the Python
dependencies.

## Docker

As an alternative to the systemd setup, [`Dockerfile`](Dockerfile) and
[`docker-compose.yml`](docker-compose.yml) run the server in a container (uwsgi as an unprivileged
user, read-only root filesystem, no capabilities).  You need Docker with the Compose plugin:

```bash
git clone https://github.com/Beldex-Coin/social-group-server
cd social-group-server
BSGS_BASE_URL=http://social.example.com docker compose up -d --build
docker compose exec bsgs python -m bsgs --add-room dev --name "Developers"
docker compose exec bsgs python -m bsgs -L
```

- The server is published on host port 80 (set `BSGS_PORT` to change it).  To put nginx in front as
  in 5a, publish `127.0.0.1:4242:4242` instead (edit `ports:` in the compose file) and use
  `proxy_pass http://127.0.0.1:4242$request_uri;`.
- Everything that changes (`bsgs.ini`, `bsgs.db`, `key_x25519`, `uploads/`) is in the named volume
  `bsgs-data`, mounted at `/data`.  `BSGS_BASE_URL` is only used to write `/data/bsgs.ini` on the
  first start; to change settings later, or to start from the documented sample, copy
  `bsgs.ini.sample` to `bsgs.ini` next to the compose file, edit it, and enable the commented
  `./bsgs.ini:/data/bsgs.ini:ro` volume line.  The health check uses `/capabilities`.
- PostgreSQL: put `POSTGRES_PASSWORD=...` and `BSGS_DB_URL=postgresql://bsgs:...@postgres/bsgs` in
  a `.env` file next to the compose file and start with `docker compose --profile postgres up -d`.
- Upgrade: `git pull && docker compose up -d --build`.
- Backups: see [Backups](#backups) for what matters.  With SQLite, for example:

  ```bash
  docker compose exec bsgs python -c "import sqlite3; s = sqlite3.connect('/data/bsgs.db'); d = sqlite3.connect('/data/backup.db'); s.backup(d)"
  docker compose cp bsgs:/data/backup.db .
  docker compose cp bsgs:/data/key_x25519 .
  docker compose cp bsgs:/data/uploads .
  ```

## Development

```bash
python3 -m venv venv
venv/bin/pip install -r requirements-dev.txt
venv/bin/python -m pytest -q
```

Add `--pgsql postgresql://USER:PASSWORD@HOST/DB` to run the tests against PostgreSQL.
`contrib/loadtest/` holds the load test used for [docs/performance.md](docs/performance.md).

## Credits

Copyright (c) 2021 The Oxen Project.
