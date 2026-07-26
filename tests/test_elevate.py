"""Tests for elevation helpers (no UAC prompt)."""

from __future__ import annotations

from network_monitor.elevate import ensure_privileged, is_privileged


def test_ensure_privileged_skips_with_no_elevate(monkeypatch) -> None:
    monkeypatch.setattr("network_monitor.elevate.is_privileged", lambda: False)
    assert ensure_privileged(["watch", "--no-elevate"]) is None


def test_ensure_privileged_skips_when_already_flagged(monkeypatch) -> None:
    monkeypatch.setattr("network_monitor.elevate.is_privileged", lambda: False)
    assert ensure_privileged(["--elevated", "watch"]) is None


def test_ensure_privileged_skips_when_already_admin(monkeypatch) -> None:
    monkeypatch.setattr("network_monitor.elevate.is_privileged", lambda: True)
    assert ensure_privileged(["watch"]) is None


def test_is_privileged_bool() -> None:
    assert isinstance(is_privileged(), bool)
