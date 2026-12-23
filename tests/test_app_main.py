import signal
from types import SimpleNamespace

import pytest

import app.main as main_module


class FakeEvent:
    def __init__(self):
        self.is_set = False

    def set(self):
        self.is_set = True

    def wait(self):
        pass


def test_main_starts_and_stops_runtime_on_shutdown(monkeypatch):
    calls = []
    handlers = {}
    event = FakeEvent()

    class FakeRuntime:
        def start(self):
            calls.append("start")

        def stop(self):
            calls.append("stop")

    fake_signal = SimpleNamespace(
        SIGINT=signal.SIGINT,
        SIGTERM=signal.SIGTERM,
        signal=lambda sig, handler: handlers.update({sig: handler}),
    )

    monkeypatch.setattr(main_module, "RansomGuardRuntime", FakeRuntime)
    monkeypatch.setattr(main_module, "signal", fake_signal)
    monkeypatch.setattr(main_module.threading, "Event", lambda: event)

    main_module.main()

    assert calls == ["start", "stop"]
    assert signal.SIGINT in handlers
    assert signal.SIGTERM in handlers

    handlers[signal.SIGTERM](signal.SIGTERM, None)
    assert event.is_set is True


def test_main_stops_runtime_when_startup_fails(monkeypatch):
    calls = []

    class FakeRuntime:
        def start(self):
            calls.append("start")
            raise RuntimeError("Startup failed")

        def stop(self):
            calls.append("stop")

    fake_signal = SimpleNamespace(
        SIGINT=signal.SIGINT,
        SIGTERM=signal.SIGTERM,
        signal=lambda sig, handler: None,
    )

    monkeypatch.setattr(main_module, "RansomGuardRuntime", FakeRuntime)
    monkeypatch.setattr(main_module, "signal", fake_signal)
    monkeypatch.setattr(
        main_module.threading,
        "Event",
        lambda: FakeEvent(),
    )

    with pytest.raises(RuntimeError, match="Startup failed"):
        main_module.main()

    assert calls == ["start", "stop"]
