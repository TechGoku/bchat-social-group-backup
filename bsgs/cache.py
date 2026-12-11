"""
Small in-process caches used to take load off the database on the hottest request paths (clients
polling rooms every few seconds).

Everything here is per process: each uwsgi worker has its own copy, nothing is shared, and nothing
needs to be configured or run separately.  Every cache is bounded in size, and every cached value is
either validated against a counter that the database bumps whenever the underlying data changes, or
expires after a short, configurable time (see the `[rooms]` settings in bsgs.ini.sample and
docs/performance.md).
"""

import threading
import time

_registry = []


class TTLCache:
    """
    A dict-like cache whose entries are only returned while younger than a caller-supplied TTL.

    The TTL is passed to get() rather than fixed at construction so that changing the config value
    (e.g. from the test suite) takes effect immediately.  A TTL <= 0 disables the cache; a TTL of
    None never expires entries (the caller must then validate whatever it gets back).
    """

    def __init__(self, max_size=10000):
        self._data = {}
        self._lock = threading.Lock()
        self._max_size = max_size
        _registry.append(self)

    def get(self, key, ttl):
        """Returns the cached value for `key`, or None if missing, expired, or the cache is off."""
        if ttl is not None and (not ttl or ttl <= 0):
            return None
        with self._lock:
            entry = self._data.get(key)
        if entry is None or (ttl is not None and time.monotonic() - entry[0] >= ttl):
            return None
        return entry[1]

    def put(self, key, value):
        with self._lock:
            if len(self._data) >= self._max_size and key not in self._data:
                # Crude, but keeps memory bounded; entries are cheap to recompute.
                self._data.clear()
            self._data[key] = (time.monotonic(), value)

    def invalidate(self, key):
        with self._lock:
            self._data.pop(key, None)

    def clear(self):
        with self._lock:
            self._data.clear()


class WriteThrottle:
    """
    Remembers when this process last wrote something (e.g. a user's last-activity timestamp) so
    that repeated writes within `interval` seconds can be skipped.
    """

    def __init__(self, max_size=200000):
        self._last = {}
        self._lock = threading.Lock()
        self._max_size = max_size
        _registry.append(self)

    def due(self, key, interval):
        """
        Returns True (and records the write as happening now) if a write for `key` should be
        performed; False if this process already wrote it less than `interval` seconds ago.  An
        interval <= 0 disables throttling.
        """
        if not interval or interval <= 0:
            return True
        now = time.monotonic()
        with self._lock:
            last = self._last.get(key)
            if last is not None and now - last < interval:
                return False
            if len(self._last) >= self._max_size and key not in self._last:
                self._last = {k: t for k, t in self._last.items() if now - t < interval}
                if len(self._last) >= self._max_size:
                    self._last.clear()
            self._last[key] = now
            return True

    def record(self, key):
        """Records that a write for `key` just happened by some other means."""
        with self._lock:
            if len(self._last) < self._max_size or key in self._last:
                self._last[key] = time.monotonic()

    def clear(self):
        with self._lock:
            self._last.clear()


def forget_room(room_id):
    """Drops everything cached about a room (e.g. when it is deleted)."""
    room_poll_state.invalidate(room_id)
    room_mods.invalidate(room_id)


def clear_all():
    """Empties every cache; called whenever the database engine is (re)initialized."""
    for c in _registry:
        c.clear()


# room id => (room created, message_sequence it was validated against, max message id, max
# deleted-message seqno, message_sequence when computed); see Room._poll_state().  Never expires:
# validity is decided by comparing against the message_sequence of the freshly loaded room.
room_poll_state = TTLCache()

# room id => (info_updates, [(session_id, visible, admin), ...]) of all room mods/admins
room_mods = TTLCache()

# user id => last users.last_active write by this process
user_touches = WriteThrottle()

# (user id, room id) => last room_users.last_active write by this process
room_activity = WriteThrottle()
