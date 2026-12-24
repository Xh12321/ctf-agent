"""run_cmd 无活动软超时与分身份 Cookie/HTTP 缓存回归。"""
from __future__ import annotations

import asyncio
import os
from pathlib import Path
import shlex
import signal
import subprocess
import sys
import time

from backend.ctfagent.agents.context import AgentContext
from backend.ctfagent.config import settings
from backend.ctfagent.exec.guard import GuardDecision
from backend.ctfagent.exec.runner import resolve_timeout, run_shell
from backend.ctfagent.http_cache import ResponseCache, cache_key


class _AllowGuard:
    objective = "flag"

    def check_command(self, _command):
        return GuardDecision(True, "", "ok")


def _python(code: str) -> str:
    return f"{shlex.quote(sys.executable)} -u -c {shlex.quote(code)}"


def _group_gone(pgid: int) -> bool:
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        try:
            os.killpg(pgid, 0)
        except ProcessLookupError:
            return True
        time.sleep(0.05)
    return False


def test_timeout_defaults_long_recognition_and_model_override(monkeypatch):
    monkeypatch.setattr(settings, "cmd_timeout", 90, raising=False)
    monkeypatch.setattr(settings, "cmd_long_timeout", 1800, raising=False)
    assert resolve_timeout("python3 solve.py") == 90
    for command in (
        "python3 -c 'import z3; print(z3)'",
        "python3 -c 'import angr'",
        "python3 solve_z3.py",
        "g++ -O2 main.cpp -o main",
        "fscan -h 10.0.0.1",
        "nmap -sV 10.0.0.1",
        "ROPgadget --binary ./pwn",
        "make -j4",
    ):
        assert resolve_timeout(command) == 1800, command
    assert resolve_timeout("nmap -sV target", 7) == 7
    assert resolve_timeout("python3 solve.py", 0) == 0


def test_hung_command_kills_only_its_process_group(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "cmd_kill_grace_sec", 0.05, raising=False)
    other = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(30)"],
        start_new_session=True,
    )
    code = (
        "import os,subprocess,sys,time; "
        "c=subprocess.Popen([sys.executable,'-c','import time;time.sleep(30)']); "
        "print('PGID',os.getpgrp(),'CHILD',c.pid,flush=True); time.sleep(30)"
    )
    try:
        result = asyncio.run(run_shell(
            _python(code), cwd=str(tmp_path), guard=_AllowGuard(),
            timeout=0.25, project_id="project-hung",
        ))
        assert result.exit_code == -1
        assert result.failure_class == "infra"
        assert "timeout after 0.25s" in result.stderr
        pgid = int(result.stdout.split()[1])
        assert _group_gone(pgid), "超时只杀 shell，遗留了子进程/孙进程"
        assert other.poll() is None, "不能杀到其它项目的进程组"
    finally:
        if other.poll() is None:
            os.killpg(other.pid, signal.SIGKILL)
        other.wait(timeout=3)


def test_background_descendant_cannot_bypass_timeout_after_leader_exit(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "cmd_kill_grace_sec", 0.05, raising=False)
    code = (
        "import os,subprocess,sys; "
        "subprocess.Popen([sys.executable,'-c','import time;time.sleep(30)']); "
        "print(os.getpgrp(),flush=True); os._exit(0)"
    )
    result = asyncio.run(asyncio.wait_for(run_shell(
        _python(code), cwd=str(tmp_path), guard=_AllowGuard(), timeout=0.25,
    ), timeout=4))
    assert result.exit_code == -1 and "timeout after 0.25s" in result.stderr
    assert _group_gone(int(result.stdout.strip()))


def test_stdout_activity_renews_soft_timeout(tmp_path, monkeypatch):
    """stdout 活动续期的是无活动软超时；总墙钟仍由 class wall 兜底。

    2026-12-07 拆分后显式 timeout 是总上限（心跳不能延长），所以这里用
    class 软超时 0.3s + class 墙钟 5s 验证续期，而不是显式 timeout。
    """
    monkeypatch.setattr(settings, "cmd_timeout", 0.3, raising=False)
    monkeypatch.setattr(settings, "cmd_wall_timeout", 5.0, raising=False)
    monkeypatch.setattr(settings, "cmd_kill_grace_sec", 0.05, raising=False)
    beats: list[float] = []
    code = (
        "import time; "
        "exec('for i in range(4):\\n print(i,flush=True)\\n time.sleep(0.18)')"
    )
    started = time.monotonic()
    result = asyncio.run(run_shell(
        _python(code), cwd=str(tmp_path), guard=_AllowGuard(),
        activity_callback=lambda: beats.append(time.monotonic()),
    ))
    elapsed = time.monotonic() - started
    assert result.exit_code == 0, result.stderr
    assert result.stdout.splitlines() == ["0", "1", "2", "3"]
    assert elapsed > 0.55, "测试必须覆盖超过原 0.3s 墙钟，才能证明发生续期"
    assert len(beats) >= 4


class _Resp:
    def __init__(self, url: str, body: str, *, sid: str = "") -> None:
        self.url = url
        self.status_code = 200
        self.text = body
        self.cookies = {"sid": sid} if sid else {}
        self.headers = {"content-type": "text/plain"}
        if sid:
            self.headers["set-cookie"] = f"sid={sid}; Path=/; HttpOnly"
        self.history = []


def _http_context(monkeypatch):
    import backend.ctfagent.exec.guard as guard_mod
    import backend.ctfagent.scope as scope_mod

    monkeypatch.setattr(guard_mod, "target_destructive_reason", lambda *a, **k: None)
    monkeypatch.setattr(scope_mod, "public_hosts_in_text", lambda *a, **k: set())
    calls = []

    async def fake_request(method, url, headers=None, content=None, session="default"):
        hdrs = dict(headers or {})
        calls.append((method, url, hdrs, session))
        if url.endswith("/login/A"):
            return _Resp(url, "login-a", sid="A")
        if url.endswith("/login/B"):
            return _Resp(url, "login-b", sid="B")
        return _Resp(url, "identity=" + hdrs.get("Cookie", "anonymous"))

    async def noop(*_a, **_kw):
        return None

    async def not_gateway(*_a, **_kw):
        return False

    obj = object.__new__(AgentContext)
    obj.objective = None
    obj._cookies = {}
    obj._http_cache = ResponseCache(ttl=900)
    obj._request_http = fake_request
    obj.refresh_intranet_gate = noop
    obj._http_blocked = lambda _url: ""
    obj.host_of = lambda _url: "example.test"
    obj._host_is_ssrf_gateway = not_gateway
    return obj, calls


def test_cookie_sessions_and_http_caches_are_isolated(monkeypatch):
    obj, calls = _http_context(monkeypatch)

    async def run():
        await obj.http("http://example.test/login/A", method="POST", session="A")
        await obj.http("http://example.test/login/B", method="POST", session="B")
        a = await obj.http("http://example.test/me", session="A")
        b = await obj.http("http://example.test/me", session="B")
        a_cached = await obj.http("http://example.test/me", session="A")
        b_cached = await obj.http("http://example.test/me", session="B")
        return a, b, a_cached, b_cached

    a, b, a_cached, b_cached = asyncio.run(run())
    assert a["body"] == "identity=sid=A"
    assert b["body"] == "identity=sid=B"
    assert a_cached["cached"] and a_cached["body"] == "identity=sid=A"
    assert b_cached["cached"] and b_cached["body"] == "identity=sid=B"
    assert obj._session_cookies["A"] == {"sid": "A"}
    assert obj._session_cookies["B"] == {"sid": "B"}
    assert obj._cookies == {}, "显式身份不得污染历史 default Cookie Jar"
    assert obj._cache_for_session("A") is not obj._cache_for_session("B")
    assert obj._cache_for_session("default") is obj._http_cache
    me_calls = [r for r in calls if r[1].endswith("/me")]
    assert len(me_calls) == 2, "A/B 各自第二次 /me 都应命中自己的缓存"


def test_default_cookie_and_key_shape_remain_compatible(monkeypatch):
    obj, calls = _http_context(monkeypatch)

    async def run():
        await obj.http("http://example.test/login/A", method="POST")
        first = await obj.http("http://example.test/me")
        second = await obj.http("http://example.test/me")
        return first, second

    first, second = asyncio.run(run())
    assert obj._cookies == {"sid": "A"}
    assert first["body"] == second["body"] == "identity=sid=A"
    assert second["cached"] is True
    assert cache_key("GET", "http://example.test/me", {}, None) == (
        "GET", "http://example.test/me", (), "",
    )
    assert cache_key("GET", "http://example.test/me", {}, None, session="A") != cache_key(
        "GET", "http://example.test/me", {}, None, session="B",
    )


def test_interactive_wait_output_wiring_has_no_double_read(monkeypatch, tmp_path):
    from backend.ctfagent.agents import interactive as interactive_mod
    from backend.ctfagent.agents import tools as tools_mod
    from backend.ctfagent.engine import intent_gate
    from backend.ctfagent.exec.guard import Guard
    from backend.ctfagent.scope import Scope

    class FakeSession:
        def __init__(self):
            self.consumed = 5
            self.waits = []
            self.reads = []

        async def send(self, data, newline=True):
            return None

        async def wait_output(self, **kwargs):
            self.waits.append(kwargs)
            self.consumed += 3
            return "waited", self.consumed

        def read(self, *, since=None, limit=6000):
            self.reads.append((since, limit))
            return "final-read", self.consumed

        def status(self):
            return {"exited": False, "exit_code": None, "buffered": 20}

    sess = FakeSession()
    monkeypatch.setattr(interactive_mod, "registry_for", lambda _ctx: type(
        "Registry", (), {"get": lambda self, _name: sess, "sessions": {"s1": sess}},
    )())

    async def noop(*_a, **_kw):
        return None

    monkeypatch.setattr(intent_gate, "gate_intent", noop)
    monkeypatch.setattr(tools_mod, "emit", noop)
    scope = Scope(targets=[], mode="strict")
    ctx = AgentContext(
        project_id="interactive-wait", workspace_dir=str(tmp_path),
        loot_dir=str(tmp_path / "loot"), scope=scope,
        guard=Guard(scope, objective="flag"), objective="flag", project={"config": {}},
    )
    tools = {t._ctfagent_name: t for t in tools_mod.build_ctfagent_tools(ctx)}
    schema = tools["interactive_session"]._ctfagent_schema["properties"]
    assert "expect_regex" in schema and "idle_settle_ms" in schema

    sent = asyncio.run(tools["interactive_session"]({
        "action": "send", "data": "id", "wait_ms": 700,
        "expect_regex": "uid=", "idle_settle_ms": 25,
    }))
    assert not sent.get("is_error")
    assert sess.waits[-1] == {
        "expect_regex": "uid=", "idle_settle_ms": 25, "max_wait_ms": 700,
    }
    assert sess.reads == [], "send 不能在 wait_output 后再次 read"

    before = sess.consumed
    got = asyncio.run(tools["interactive_session"]({
        "action": "read", "wait_ms": 50, "limit": 1234,
    }))
    assert not got.get("is_error")
    assert sess.reads[-1] == (before, 1234), "等待前 consumed 必须作为最终 read 起点"


def _run_cmd_harness(tmp_path, monkeypatch):
    from backend.ctfagent import http_trace as trace_mod
    from backend.ctfagent.agents import tools as tools_mod
    from backend.ctfagent.engine import intent_gate
    from backend.ctfagent.exec.guard import Guard
    from backend.ctfagent.exec.runner import CmdResult
    from backend.ctfagent.scope import Scope

    scope = Scope(targets=[], mode="strict")
    ctx = AgentContext(
        project_id="runtime-cache-g0", workspace_dir=str(tmp_path),
        loot_dir=str(tmp_path / "loot"), scope=scope,
        guard=Guard(scope, objective="flag"), objective="flag",
        project={"config": {}}, run_id="run-runtime",
    )
    ctx._http_cache = ResponseCache(ttl=900)
    calls = []
    events = []

    async def fake_run(command, timeout=None):
        calls.append((command, timeout))
        return CmdResult(exit_code=0, stdout="original-command-ran", stderr="", duration=0.01)

    async def noop(*_a, **_kw):
        return None

    async def collect(pid, kind, payload=None, **kwargs):
        events.append((kind, dict(payload or {})))

    ctx.run_command = fake_run
    monkeypatch.setattr(tools_mod, "emit", collect)
    monkeypatch.setattr(intent_gate, "maybe_confirm_command", noop)
    monkeypatch.setattr(tools_mod, "maybe_autoland_shell", noop)
    monkeypatch.setattr(tools_mod, "maybe_absorb_intranet", noop)
    monkeypatch.setattr(tools_mod, "_out_summary", lambda out, err, *_args: (out, err))
    monkeypatch.setattr(trace_mod, "trace_path", lambda _pid: str(tmp_path / "trace.jsonl"))
    monkeypatch.setattr(trace_mod, "mark", lambda _path: 0)
    monkeypatch.setattr(trace_mod, "read_new", lambda *_args: [])
    tools = {t._ctfagent_name: t for t in tools_mod.build_ctfagent_tools(ctx)}
    return ctx, tools["run_cmd"], calls, events


def test_local_python_preserves_http_cache_but_refresh_and_write_invalidate(tmp_path, monkeypatch):
    ctx, run_cmd, calls, _events = _run_cmd_harness(tmp_path, monkeypatch)
    cache = ctx._http_cache
    key = cache_key("GET", "http://target/private", {}, None)
    cache.put(key, {"status": 200, "body": "keep"})
    generation = cache.generation

    for command in ("python3 solve.py", "python3 -c 'print(1)'"):
        result = asyncio.run(run_cmd({"command": command}))
        assert not result.get("is_error")
        assert cache.get(key)["body"] == "keep"
        assert cache.generation == generation

    result = asyncio.run(run_cmd({"command": "python3 solve.py --refresh"}))
    assert not result.get("is_error")
    assert cache.get(key) is None
    assert cache.generation > generation

    cache.put(key, {"status": 200, "body": "before-write"})
    result = asyncio.run(run_cmd({
        "command": "curl -X POST -d a=1 http://target/save",
    }))
    assert not result.get("is_error")
    assert cache.get(key) is None
    assert len(calls) == 4


def test_g0_auto_records_and_still_executes_first_original_command(tmp_path, monkeypatch):
    import json
    from backend.ctfagent.engine import route_gate as gate_mod

    (tmp_path / "FINDINGS.md").write_text("# findings\n", encoding="utf-8")
    monkeypatch.setattr(gate_mod, "_gated", set())
    monkeypatch.setattr(gate_mod, "_gate_enabled", lambda: True)
    ctx, run_cmd, calls, events = _run_cmd_harness(tmp_path, monkeypatch)
    original = "curl -s http://target/"
    result = asyncio.run(run_cmd({"command": original, "timeout": 12}))

    assert not result.get("is_error"), result
    assert calls == [(original, 12)], "G0 不得要求模型再花一轮 record，也不得改写首条命令"
    text = result["content"][0]["text"]
    assert "original-command-ran" in text and "G0 自动路由已记录" in text
    path = tmp_path / "work" / ctx.project_id / "route.json"
    record = json.loads(path.read_text(encoding="utf-8"))
    assert record["automatic"] is True
    assert record["command"] == original
    assert record["observe"]
    assert isinstance(record["matched"], list)
    route_events = [p for kind, p in events if kind == "route_gate"]
    assert len(route_events) == 1
    assert route_events[0]["recorded"] is True
    assert route_events[0]["path"] == str(path)


def test_g0_failure_emits_error_without_blocking_or_faking_record(tmp_path, monkeypatch):
    from backend.ctfagent.engine import route_gate as gate_mod

    (tmp_path / "FINDINGS.md").write_text("# findings\n", encoding="utf-8")
    monkeypatch.setattr(gate_mod, "auto_route", lambda *_args: {
        "attempted": True, "recorded": False, "automatic": True,
        "status": "error", "error": "index unavailable",
        "note": "[G0 自动路由失败 · 不阻断原命令]",
    })
    _ctx, run_cmd, calls, events = _run_cmd_harness(tmp_path, monkeypatch)
    result = asyncio.run(run_cmd({"command": "nmap -sV target"}))
    assert not result.get("is_error")
    assert calls[0][0] == "nmap -sV target"
    assert not list(tmp_path.glob("work/*/route.json"))
    route_events = [p for kind, p in events if kind == "route_gate"]
    assert route_events[0]["status"] == "error"
    assert route_events[0]["recorded"] is False
