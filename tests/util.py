from typing import Union
import time
from contextlib import contextmanager
import bsgs.config
import pytest

# The Session->BChat rename gave blinded and unblinded ids the same 'bd' prefix (Session uses 15 and
# 05), so blinded users are stored as 'bd...' while crypto.compute_blinded_abs_id() still returns
# '15...' and User.is_blinded checks for '15'.  Blinding and the DM inbox/outbox therefore cannot
# work.  The fix needs a decision on the blinded-id prefix shared with the BChat apps; strict=True so
# these tests fail (XPASS) as soon as that lands and the marker must be removed.
blinded_id_prefix_xfail = pytest.mark.xfail(
    strict=True, reason="blinded and unblinded BChat ids share the 'bd' prefix (pending decision)"
)


def pad64(data: Union[bytes, str]):
    """Returns the bytes (or str.encode()) padded to length 64 by appending null bytes"""
    if isinstance(data, str):
        data = data.encode()
    assert len(data) <= 64
    if len(data) < 64:
        return data + b'\0' * (64 - len(data))
    return data


class FuzzyTime:
    epsilon = 0.25

    def delta(self, other):
        return abs(float(other) - (self._t + time.time()))

    def __init__(self, t):
        self._t = float(t)

    def __eq__(self, other):
        return self.delta(other) <= self.epsilon

    def __mul__(self, other):
        return FuzzyTime(self._t * float(other))

    def __repr__(self):
        return f"<fuzzy-time: {self.delta(0)}>"


class from_now:
    @staticmethod
    def seconds(n, epsilon=None):
        f = FuzzyTime(n)
        if epsilon is not None:
            f.epsilon = epsilon
        return f

    @staticmethod
    def now(epsilon=None):
        return from_now.seconds(0, epsilon)

    @staticmethod
    def minutes(n, epsilon=None):
        return from_now.seconds(60, epsilon) * n

    @staticmethod
    def hours(n, epsilon=None):
        return from_now.minutes(60, epsilon) * n

    @staticmethod
    def days(n, epsilon=None):
        return from_now.hours(24, epsilon) * n


@contextmanager
def config_override(**kwargs):
    """
    Context manager that locally overrides one or more bsgs.config.XXX values for all given XXX keys
    in kwargs.  The original config values are restored when leaving the context.

    e.g.

        with config_override(UPLOAD_FILE_MAX_SIZE=1024):
            ...
    """

    restore = {}
    for k, v in kwargs.items():
        restore[k] = getattr(bsgs.config, k)
        setattr(bsgs.config, k, v)

    try:
        yield None
    finally:
        for k, v in restore.items():
            setattr(bsgs.config, k, v)
