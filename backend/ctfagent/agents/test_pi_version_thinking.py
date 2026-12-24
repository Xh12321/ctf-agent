"""Pi 版本相关的 max 档位兼容回归。"""
from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from backend.ctfagent.agents import pi_runtime as pr  # noqa: E402


def test_pi_thinking_max_kept_on_1_6():
    assert pr.pi_thinking_level("max", supports_max=True) == "max"
    assert pr.pi_thinking_level("ultra", supports_max=True) == "max"


def test_pi_thinking_max_falls_back_on_0_74():
    assert pr.pi_thinking_level("max", supports_max=False) == "xhigh"
    assert pr.pi_thinking_level("ultra", supports_max=False) == "xhigh"


def test_pi_thinking_default_uses_runtime_version(monkeypatch):
    monkeypatch.setattr(pr, "pi_cli_supports_max", lambda: True)
    assert pr.pi_thinking_level("max") == "max"
    monkeypatch.setattr(pr, "pi_cli_supports_max", lambda: False)
    assert pr.pi_thinking_level("max") == "xhigh"


def test_pi_cli_version_parse_and_cache(monkeypatch):
    calls = []

    def fake_run(*_args, **_kwargs):
        calls.append(1)
        return SimpleNamespace(stdout="1.6.0\n", stderr="")

    monkeypatch.setattr(pr.subprocess, "run", fake_run)
    monkeypatch.setattr(pr, "_PI_VERSION_CACHE", {})
    monkeypatch.setattr(pr, "pi_bin", lambda: "/tmp/fake-pi")
    assert pr.pi_cli_version() == (1, 6, 0)
    assert pr.pi_cli_version() == (1, 6, 0)
    assert len(calls) == 1


def test_pi_cli_version_failure_is_conservative(monkeypatch):
    def fail(*_args, **_kwargs):
        raise OSError("no pi")

    monkeypatch.setattr(pr.subprocess, "run", fail)
    monkeypatch.setattr(pr, "_PI_VERSION_CACHE", {})
    monkeypatch.setattr(pr, "pi_bin", lambda: "/tmp/missing-pi")
    assert pr.pi_cli_version() == (0, 0, 0)
    assert pr.pi_cli_supports_max() is False
