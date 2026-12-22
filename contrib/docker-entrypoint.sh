#!/bin/sh
#
# Entrypoint of the bsgs container image.  The first time the container starts with an empty /data
# volume it writes a minimal /data/bsgs.ini from the environment (BSGS_BASE_URL, and optionally
# BSGS_DB_URL for PostgreSQL), then runs the command (uwsgi).  An existing bsgs.ini is never
# touched, so after that first start edit /data/bsgs.ini instead of changing the environment.

set -eu

cd /data

[ -w /data ] || {
    echo "docker-entrypoint: /data is not writable by uid $(id -u).  Use a named volume, or" >&2
    echo "chown the directory you mounted there to that uid." >&2
    exit 1
}

if [ ! -e bsgs.ini ]; then
    if [ -n "${BSGS_BASE_URL:-}" ]; then
        # The config parser treats % specially, so a literal % has to be written as %%.
        {
            printf '[net]\nbase_url = %s\n' "$(printf '%s' "$BSGS_BASE_URL" | sed 's/%/%%/g')"
            if [ -n "${BSGS_DB_URL:-}" ]; then
                printf '\n[db]\nurl = %s\n' "$(printf '%s' "$BSGS_DB_URL" | sed 's/%/%%/g')"
            fi
        } >bsgs.ini
        echo "docker-entrypoint: created /data/bsgs.ini" >&2
    else
        echo "docker-entrypoint: WARNING: no /data/bsgs.ini and BSGS_BASE_URL is not set, so" >&2
        echo "links will use the placeholder http://example.net.  Set BSGS_BASE_URL (or create" >&2
        echo "/data/bsgs.ini) and restart." >&2
    fi
fi

exec "$@"
