"""T5 回归：交互式会话子进程 env 统一走 mark_env(project_id, 白名单 env)。

钉死的契约：

1. `_subprocess_env(project_id)` = 原安全白名单 + 且仅 + `CTF_AGENT_CHALLENGE`；
2. 平台密钥 / 其他 `CTF_AGENT_*` / 代理变量一律不下发（白名单不被 T5 打破）；
3. `project_id` 缺省时沿用父进程已有标记（`CTF_AGENT_CHALLENGE` 保留），没有则为空串；
4. 真实起一个 `env` 会话，回显里能看到 marker、看不到密钥。
"""
from __future__ import annotations

import asyncio
import shutil
import sys
import time
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO))

from backend.ctfagent.agents import interactive as I  # noqa: E402
from backend.ctfagent.process_reaper import (  # noqa: E402
    MARK, find_marked, kill_challenge_procs,
)

_SECRET_NAMES = (
    "DEEPSEEK_API_KEY", "API_KEY", "BENCHMARK_TOKEN", "BENCHMARK_BASE_URL",
    "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_API_KEY", "UNRELATED_PRIVATE_TOKEN",
)


def _poison(monkeypatch) -> None:
    for key in _SECRET_NAMES:
        monkeypatch.setenv(key, "SECRET-VALUE-" + key)
    monkeypatch.setenv("CTF_AGENT_PROJECT_ID", "SECRET-PROJECT-ID")
    monkeypatch.setenv("HTTP_PROXY", "http://secret-proxy:8080")


def test_subprocess_env_adds_only_the_marker(monkeypatch):
    _poison(monkeypatch)
    monkeypatch.setenv(MARK, "parent-proj")

    env = I._subprocess_env("proj-42")

    # 显式 project_id 覆盖父进程标记，且值是精确的题 id。
    assert env[MARK] == "proj-42"
    # 白名单之外只允许出现 MARK 一个键：密钥、代理、其他 CTF_AGENT_* 都不行。
    assert set(env) <= set(I._SUBPROCESS_ENV_WHITELIST) | {MARK}
    for key in _SECRET_NAMES:
        assert key not in env
    assert "CTF_AGENT_PROJECT_ID" not in env
    assert "HTTP_PROXY" not in env and "HTTPS_PROXY" not in env
    assert env["PATH"]


def test_subprocess_env_preserves_inherited_marker(monkeypatch):
    """未指定 project_id 时，父进程已有的 CTF_AGENT_CHALLENGE 必须保留。"""
    monkeypatch.setenv(MARK, "inherited-proj")
    assert I._subprocess_env()[MARK] == "inherited-proj"
    assert I._subprocess_env(None)[MARK] == "inherited-proj"

    monkeypatch.delenv(MARK)
    assert I._subprocess_env()[MARK] == ""


def test_session_env_contains_marker_and_no_secrets(monkeypatch, tmp_path):
    _poison(monkeypatch)

    async def scenario():
        sess = I.InteractiveSession(
            "env-mark", "env", cwd=str(tmp_path), project_id="proj-7",
        )
        await sess.start()
        try:
            for _ in range(200):
                if sess.exited:
                    break
                await asyncio.sleep(0.02)
            out, _offset = sess.read(since=0, limit=20000)
        finally:
            await sess.close()
        return sess, out

    sess, out = asyncio.run(scenario())
    assert sess.exited, "env 子进程应已退出"
    assert sess.status()["project_id"] == "proj-7"
    assert f"{MARK}=proj-7" in out, f"交互式子进程 env 缺 marker: {out[:500]!r}"
    assert out.count(f"{MARK}=") == 1
    assert "CTF_AGENT_PROJECT_ID" not in out
    for key in _SECRET_NAMES:
        assert key not in out
        assert "SECRET-VALUE-" + key not in out
    assert "HTTP_PROXY" not in out
    assert "PATH=" in out


def test_session_default_marker_is_inherited(monkeypatch, tmp_path):
    """不传 project_id 的会话也要带标记（父进程标记原样保留）。"""
    monkeypatch.setenv(MARK, "inherited-proj")

    async def scenario():
        sess = I.InteractiveSession("env-inherit", "env", cwd=str(tmp_path))
        await sess.start()
        try:
            for _ in range(200):
                if sess.exited:
                    break
                await asyncio.sleep(0.02)
            out, _ = sess.read(since=0, limit=20000)
        finally:
            await sess.close()
        return out

    out = asyncio.run(scenario())
    assert f"{MARK}=inherited-proj" in out


def _sleep_pids(code: str) -> list[int]:
    """标记进程里 comm == sleep 的那批（排除 script/setsid 这类瞬态父进程）。"""
    out: list[int] = []
    for pid in find_marked(code):
        try:
            comm = Path(f"/proc/{pid}/comm").read_text().strip()
        except OSError:
            continue
        if comm == "sleep":
            out.append(pid)
    return out


@pytest.mark.skipif(shutil.which("setsid") is None, reason="需要 setsid 才能脱离 pty 会话")
def test_interactive_background_orphan_is_reapable(tmp_path):
    """交互式会话里 setsid 脱离 pty 的 sleep 仍带标记，close_challenge 能按题收走。"""
    code = "t5-interactive-orphan"

    async def scenario():
        # setsid -w：sleep 在独立会话里（pty 关闭不受 SIGHUP），setsid 自己等它，
        # 这样测试不依赖 fork 竞态，且 script/setsid/sleep 三层的标记都能被扫到。
        sess = I.InteractiveSession(
            "orphan", "setsid -w sleep 60", cwd=str(tmp_path), project_id=code,
        )
        await sess.start()
        try:
            deadline = time.time() + 5
            while time.time() < deadline and not _sleep_pids(code):
                time.sleep(0.02)
            assert _sleep_pids(code), "交互式会话脱出的后台进程没有带本题标记"
            assert kill_challenge_procs(code) >= 1
            assert find_marked(code) == []
            assert _sleep_pids(code) == []
        finally:
            await sess.close()

    try:
        asyncio.run(scenario())
    finally:
        kill_challenge_procs(code)
