import types

import pytest

from bsgs import cleanup, mule, omq


class StopMule(BaseException):
    """Raised by our fake sleep to end the mule's infinite loop"""


def test_mule_runs_cleanup_periodically_and_survives_errors(monkeypatch):
    calls = []
    sleeps = []
    now = [1000.0]

    def fake_cleanup():
        calls.append(1)
        now[0] += 0.25  # Cleanup takes a bit of time
        if len(calls) == 2:
            raise RuntimeError("cleanup went wrong")

    def fake_sleep(secs):
        sleeps.append(secs)
        now[0] += secs
        if len(sleeps) == 5:
            raise StopMule()

    monkeypatch.setattr(cleanup, "cleanup", fake_cleanup)
    monkeypatch.setattr(
        mule, "time", types.SimpleNamespace(sleep=fake_sleep, monotonic=lambda: now[0])
    )

    with pytest.raises(StopMule):
        mule.run()

    # The failure of the second run did not stop it from carrying on, and the runs are spaced by
    # the interval (including the time they take themselves):
    assert len(calls) == 4
    assert sleeps == [cleanup.INTERVAL] + [cleanup.INTERVAL - 0.25] * 4


def test_send_mule_is_a_noop():
    assert omq.send_mule("message_posted", 123) is None
    assert omq.send_mule("worker.something", [1, 2], prefix="") is None


def test_omq_config_settings_are_accepted_but_ignored(monkeypatch, tmp_path):
    import logging

    from bsgs import config

    ini = tmp_path / "bsgs.ini"
    ini.write_text("[net]\nomq_listen = tcp://*:1234\nomq_internal = ipc://./elsewhere.sock\n")
    monkeypatch.setenv("BSGS_CONFIG", str(ini))
    monkeypatch.setattr(config, "OMQ_LISTEN", config.OMQ_LISTEN)
    monkeypatch.setattr(config, "OMQ_INTERNAL", config.OMQ_INTERNAL)

    warnings = []

    class Collect(logging.Handler):
        def emit(self, record):
            if record.levelno >= logging.WARNING:
                warnings.append(record.getMessage())

    handler = Collect()
    config.logger.addHandler(handler)
    try:
        config.load_config()
    finally:
        config.logger.removeHandler(handler)

    assert len(warnings) == 2
    assert "omq_listen" in warnings[0] and "deprecated" in warnings[0]
    assert "omq_internal" in warnings[1] and "deprecated" in warnings[1]
