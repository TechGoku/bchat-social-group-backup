#!/usr/bin/env bash
#
# Installs (or upgrades) the BChat social group server (bsgs) from this source tree:
#
#   1. creates a Python virtualenv (default: ./venv next to this script),
#   2. installs the pinned dependencies from requirements.txt (including uwsgi) into it, and the
#      bsgs package itself in editable mode, so the code stays in this directory,
#   3. creates the data directory (default: /var/lib/bsgs) and, if there is none yet, a default
#      bsgs.ini in it (copied from bsgs.ini.sample).
#
# It is safe to run again, which is also how you upgrade: after `git pull` run it again and
# restart the service.  An existing bsgs.ini, database, uploads/ and key are never touched.
#
# Settings (environment variables, all optional):
#   PYTHON            python interpreter used to create the virtualenv (default: python3, >= 3.12)
#   BSGS_VENV         virtualenv location (default: <this directory>/venv)
#   BSGS_DATA_DIR     data directory holding bsgs.ini, bsgs.db, key_x25519 and uploads/
#                     (default: /var/lib/bsgs)
#   BSGS_USER         system user the service runs as (default: bsgs).  Only used when this
#                     script runs as root and the user exists: it then owns the data directory.
#   BSGS_BASE_URL     written to a new bsgs.ini as [net] base_url, e.g. http://social.example.com
#
# Typical use, as root from /opt/bsgs (see README.md):
#
#   BSGS_BASE_URL=http://social.example.com ./install.sh

set -euo pipefail

SRC_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
PYTHON=${PYTHON:-python3}
VENV=${BSGS_VENV:-$SRC_DIR/venv}
DATA_DIR=${BSGS_DATA_DIR:-/var/lib/bsgs}
SERVICE_USER=${BSGS_USER:-bsgs}
BASE_URL=${BSGS_BASE_URL:-}

# pip's "a new release is available" notice is noise here, and in a script it is never acted on.
export PIP_DISABLE_PIP_VERSION_CHECK=1

die() {
    echo "install.sh: error: $*" >&2
    exit 1
}

step() {
    echo
    echo "==> $*"
}

[ -f "$SRC_DIR/requirements.txt" ] && [ -f "$SRC_DIR/bsgs.ini.sample" ] ||
    die "run this script from a bsgs source tree (requirements.txt and bsgs.ini.sample not found in $SRC_DIR)"

if [ -n "$BASE_URL" ]; then
    # It is substituted into a sed expression below, so accept only plain http(s) URLs.
    url_re='^https?://[][A-Za-z0-9._:-]+(/[A-Za-z0-9._~/%+-]*)?$'
    [[ "$BASE_URL" =~ $url_re ]] ||
        die "BSGS_BASE_URL must look like http://social.example.com or https://example.com:8443/bsgs (got: $BASE_URL)"
fi

# The service user may or may not exist, and we may or may not be root.
OWNER=
if [ "$(id -u)" -eq 0 ] && [ -n "$(getent passwd "$SERVICE_USER")" ]; then
    OWNER=$SERVICE_USER
fi

step "Checking Python"
"$PYTHON" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 12) else 1)' ||
    die "$PYTHON is too old: bsgs needs Python 3.12 or newer (Ubuntu 24.04 has it); set PYTHON=/path/to/python3.12"
"$PYTHON" --version

step "Creating the virtualenv in $VENV"
if [ -x "$VENV/bin/python" ]; then
    echo "already exists, reusing it"
else
    "$PYTHON" -m venv "$VENV" || die "could not create a virtualenv.  On Debian/Ubuntu: apt install python3-venv"
fi

step "Installing dependencies (uwsgi is compiled from source, which can take a minute or two)"
# uwsgi has no binary wheels: this needs a C compiler and the Python headers.  --upgrade brings
# the packages to the newest versions requirements.txt allows, which is how security fixes in
# them reach an existing installation.
"$VENV/bin/python" -m pip install --upgrade --requirement "$SRC_DIR/requirements.txt" ||
    die "pip failed.  If it was compiling uwsgi, install the build tools first.  On Debian/Ubuntu: apt install build-essential python3-dev"

step "Installing bsgs from $SRC_DIR (editable: the code is used from this directory)"
"$VENV/bin/python" -m pip install --no-deps --editable "$SRC_DIR"

# The service cannot write into the (read-only) code directory, so it could not cache compiled
# bytecode itself; do that now so that it does not recompile everything on every start.
step "Compiling the bsgs code"
"$VENV/bin/python" -m compileall -q "$SRC_DIR/bsgs"

step "Preparing the data directory $DATA_DIR"
mkdir -p "$DATA_DIR"
if [ -n "$OWNER" ]; then
    chown "$OWNER:$OWNER" "$DATA_DIR"
fi
chmod 0750 "$DATA_DIR"

CONF="$DATA_DIR/bsgs.ini"
if [ -e "$CONF" ]; then
    echo "$CONF already exists, leaving it alone${BASE_URL:+ (BSGS_BASE_URL is ignored)}"
else
    cp "$SRC_DIR/bsgs.ini.sample" "$CONF"
    if [ -n "$BASE_URL" ]; then
        sed -i "s|^;base_url = .*|base_url = $BASE_URL|" "$CONF"
        grep -q "^base_url = $BASE_URL\$" "$CONF" || die "could not set base_url in $CONF"
    fi
    chmod 0640 "$CONF"
    if [ -n "$OWNER" ]; then
        # Writable only by root: the service only needs to read it.
        chown "root:$OWNER" "$CONF"
    fi
    echo "created $CONF"
fi

if ! grep -q '^base_url *=' "$CONF"; then
    echo
    echo "NOTE: $CONF has no base_url set.  Edit it and set [net] base_url to the address"
    echo "      your users will reach this server at (e.g. base_url = http://social.example.com)."
fi

step "Done"
echo "bsgs $("$VENV/bin/python" -c 'import bsgs; print(bsgs.__version__)') is installed in $VENV"
echo
echo "Next: install and start the service (see README.md), then add a room with"
echo "    cd $DATA_DIR && $VENV/bin/python -m bsgs --add-room TOKEN --name NAME"
