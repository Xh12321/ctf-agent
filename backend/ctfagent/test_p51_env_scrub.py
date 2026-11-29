"""P51 回归：run_cmd 子进程不继承密钥（托管评分完整性）。

实测：托管容器里平台把 DEEPSEEK_API_KEY / BENCHMARK_TOKEN 注入父进程 env，
而 `run_shell` 之前是 `os.environ.copy()` → agent 一条 `env` 就能读到平台 token，
能自己拉题单、甚至代替自己调 submit 接口。这里要求子进程看不到这些键。
"""
from __future__ import annotations

import asyncio
import os
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent.exec.guard import GuardDecision  # noqa: E402
from backend.ctfagent.exec.runner import _SECRET_ENV_KEYS, run_shell  # noqa: E402
from backend.ctfagent.scope import Scope  # noqa: E402


class _AllowGuard:
    objective = "flag"
    domain = None

    def __init__(self, ws: str) -> None:
        self.workspace_dir = ws
        self.primary_port = None

    def check_command(self, command):  # noqa: ANN001
        return GuardDecision(True, "", "ok")


def _run(monkeypatch, tmp_path, keys):
    for k in keys:
        monkeypatch.setenv(k, "SECRET-VALUE")
    guard = _AllowGuard(str(tmp_path))
    res = asyncio.run(run_shell("env", cwd=str(tmp_path), guard=guard, project_id="p_p51"))
    return res


def test_secrets_not_inherited(monkeypatch, tmp_path):
    keys = ("BENCHMARK_TOKEN", "DEEPSEEK_API_KEY", "BENCHMARK_BASE_URL")
    res = _run(monkeypatch, tmp_path, keys)
    assert res.exit_code == 0, res
    out = res.stdout
    assert "BENCHMARK_TOKEN" not in out
    assert "DEEPSEEK_API_KEY" not in out
    assert "BENCHMARK_BASE_URL" not in out      # 含 CTF_AGENT_ 前缀的变体
    assert "SECRET-VALUE" not in out
    # 本项目标识仍然要注入（工具链依赖它）
    assert "CTF_AGENT_PROJECT_ID=p_p51" in out


def test_scrub_list_covers_platform_keys():
    for k in ("BENCHMARK_TOKEN", "DEEPSEEK_API_KEY", "ANTHROPIC_AUTH_TOKEN"):
        assert k in _SECRET_ENV_KEYS


def test_other_env_still_available(monkeypatch, tmp_path):
    monkeypatch.setenv("CTF_AGENT_TEST_MARKER", "keepme")
    res = _run(monkeypatch, tmp_path, ())
    assert "CTF_AGENT_TEST_MARKER=keepme" in res.stdout
    assert "PATH=" in res.stdout
