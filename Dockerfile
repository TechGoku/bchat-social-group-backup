# syntax=docker/dockerfile:1
#
# Container image for the BChat social group server (bsgs): uwsgi serving HTTP on port 4242 as an
# unprivileged user, with everything that changes (bsgs.ini, database, key_x25519, uploads/) in the
# volume /data.  See docker-compose.yml and the Docker section of README.md.

# ---- build stage: compile uwsgi, install the dependencies and bsgs into a virtualenv -------------
FROM python:3.12-slim AS build

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# uwsgi has no binary wheels, so it is compiled here; the compiler stays behind in this stage.
RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential \
    && rm -rf /var/lib/apt/lists/*

RUN python -m venv /opt/venv
ENV PATH=/opt/venv/bin:$PATH

# The dependencies first, so that this slow layer is reused until requirements.txt changes.
COPY requirements.txt /src/requirements.txt
RUN pip install -r /src/requirements.txt

COPY setup.cfg pyproject.toml MANIFEST.in /src/
COPY bsgs /src/bsgs
RUN pip install --no-deps /src

# ---- runtime stage: the virtualenv and nothing else ----------------------------------------------
FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PATH=/opt/venv/bin:$PATH

RUN useradd --system --uid 10001 --user-group --home-dir /data --no-create-home \
        --shell /usr/sbin/nologin bsgs \
    && mkdir /data \
    && chown bsgs:bsgs /data \
    && chmod 0750 /data

COPY --from=build /opt/venv /opt/venv
COPY contrib/uwsgi-bsgs-docker.ini /etc/bsgs/uwsgi.ini
COPY contrib/docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN chmod 0755 /usr/local/bin/docker-entrypoint.sh

# Declared after the chown above so that a new named volume starts out owned by bsgs.
VOLUME /data
WORKDIR /data
USER bsgs
EXPOSE 4242

# /capabilities needs no authentication and touches nothing but the app itself.
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:4242/capabilities', timeout=4)"]

ENTRYPOINT ["docker-entrypoint.sh"]
CMD ["uwsgi", "--ini", "/etc/bsgs/uwsgi.ini"]
