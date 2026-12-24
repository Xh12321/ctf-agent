"""P0 缓存正确性：认证隔离、安全失效与保守命令白名单。"""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent.http_cache import ResponseCache, cache_key as http_key  # noqa: E402
from backend.ctfagent.agents.cmdcache import CmdCache, cache_key, is_readonly  # noqa: E402


class _Resp:
    def __init__(
        self,
        url: str,
        status: int = 200,
        body: str = "",
        *,
        cookies: dict | None = None,
        set_cookie: str = "",
        history: list | None = None,
    ) -> None:
        self.url = url
        self.status_code = status
        self.text = body
        self.cookies = dict(cookies or {})
        self.headers = {"content-type": "text/plain"}
        if set_cookie:
            self.headers["set-cookie"] = set_cookie
        self.history = list(history or [])


def _context(monkeypatch, handler):
    import backend.ctfagent.exec.guard as guard_mod
    import backend.ctfagent.scope as scope_mod
    from backend.ctfagent.agents.context import AgentContext

    monkeypatch.setattr(guard_mod, "target_destructive_reason", lambda *a, **k: None)
    monkeypatch.setattr(scope_mod, "public_hosts_in_text", lambda *a, **k: set())
    calls: list[tuple[str, str, dict]] = []

    async def _fake_request(method, url, headers=None, content=None):
        hdrs = dict(headers or {})
        calls.append((method, url, hdrs))
        return handler(method, url, hdrs, content)

    async def _noop(*_a, **_kw):
        return None

    async def _not_gateway(*_a, **_kw):
        return False

    obj = object.__new__(AgentContext)
    obj.objective = None
    obj._cookies = {}
    obj._http_cache = ResponseCache(ttl=900)
    obj._request_http = _fake_request
    obj.refresh_intranet_gate = _noop
    obj._http_blocked = lambda _url: ""
    obj.host_of = lambda _url: "example.test"
    obj._host_is_ssrf_gateway = _not_gateway
    return obj, calls


def test_login_never_replays_prelogin_redirect(monkeypatch):
    """匿名 302 可以复用，但 POST 登录后同 URL 必须真实取得私有 200。"""
    state = {"authenticated": False}

    def _handler(method, url, _headers, _content):
        if method == "POST" and url.endswith("/login"):
            state["authenticated"] = True
            return _Resp(
                url, 302, "login-ok", cookies={"sid": "authenticated"},
                set_cookie="sid=authenticated; Path=/; HttpOnly",
            )
        if not state["authenticated"]:
            return _Resp(url, 302, "anonymous-redirect")
        return _Resp(url, 200, "private-200")

    obj, calls = _context(monkeypatch, _handler)

    async def _run():
        first = await obj.http("http://example.test/private")
        cached = await obj.http("http://example.test/private")
        login = await obj.http(
            "http://example.test/login", method="POST", data="user=a&password=b",
        )
        after = await obj.http("http://example.test/private")
        again = await obj.http("http://example.test/private")
        return first, cached, login, after, again

    first, cached, login, after, again = asyncio.run(_run())
    assert first["status"] == 302 and not first.get("cached")
    assert cached["status"] == 302 and cached["cached"] is True
    assert login["status"] == 302
    assert after["status"] == 200 and after["body"] == "private-200"
    assert not after.get("cached"), "登录后私有响应仍来自登录前缓存"
    assert again["cached"] is True, "登录后的新认证态仍应保留正常缓存能力"
    assert [(m, u.rsplit("/", 1)[-1]) for m, u, _ in calls] == [
        ("GET", "private"), ("POST", "login"), ("GET", "private"),
    ]
    assert obj._cookies["sid"] == "authenticated"


def test_different_effective_cookies_do_not_share_entries(monkeypatch):
    def _handler(_method, url, headers, _content):
        return _Resp(url, 200, f"identity={headers.get('Cookie', 'anonymous')}")

    obj, calls = _context(monkeypatch, _handler)

    async def _run():
        a = await obj.http("http://example.test/me", headers={"Cookie": "sid=a"})
        b = await obj.http("http://example.test/me", headers={"Cookie": "sid=b"})
        a_again = await obj.http("http://example.test/me", headers={"Cookie": "sid=a"})
        return a, b, a_again

    a, b, a_again = asyncio.run(_run())
    assert a["body"] == "identity=sid=a"
    assert b["body"] == "identity=sid=b" and not b.get("cached")
    assert a_again["body"] == "identity=sid=a" and a_again["cached"] is True
    assert len(calls) == 2


def test_write_invalidates_old_get_even_without_set_cookie(monkeypatch):
    state = {"body": "before-write"}

    def _handler(method, url, _headers, _content):
        if method == "POST":
            state["body"] = "after-write"
        return _Resp(url, 200, state["body"])

    obj, calls = _context(monkeypatch, _handler)

    async def _run():
        before = await obj.http("http://example.test/item")
        await obj.http("http://example.test/item", method="POST", data="x=1")
        after = await obj.http("http://example.test/item")
        cached = await obj.http("http://example.test/item")
        return before, after, cached

    before, after, cached = asyncio.run(_run())
    assert before["body"] == "before-write"
    assert after["body"] == "after-write" and not after.get("cached")
    assert cached["cached"] is True and cached["body"] == "after-write"
    assert len(calls) == 3


def test_failed_write_still_invalidates_old_get(monkeypatch):
    # 使用固定递增计数，避免依赖缓存条目内容。
    _calls = 0

    def _counting_handler(method, url, headers, content):
        nonlocal _calls
        _calls += 1
        if method == "POST":
            raise RuntimeError("connection lost after request body")
        return _Resp(url, 200, f"get-{_calls}")

    obj, calls = _context(monkeypatch, _counting_handler)

    async def _run():
        await obj.http("http://example.test/item")
        failed = await obj.http("http://example.test/item", method="POST", data="x=1")
        after = await obj.http("http://example.test/item")
        return failed, after

    failed, after = asyncio.run(_run())
    assert failed["status"] == 0
    assert after["body"] == "get-3" and not after.get("cached")
    assert len(calls) == 3


def test_set_cookie_response_is_not_cached(monkeypatch):
    counter = 0

    def _handler(_method, url, _headers, _content):
        nonlocal counter
        counter += 1
        sid = f"sid-{counter}"
        return _Resp(
            url, 200, f"response-{counter}", cookies={"sid": sid},
            set_cookie=f"sid={sid}; Path=/",
        )

    obj, calls = _context(monkeypatch, _handler)

    async def _run():
        return (
            await obj.http("http://example.test/rotate"),
            await obj.http("http://example.test/rotate"),
        )

    first, second = asyncio.run(_run())
    assert first["body"] == "response-1"
    assert second["body"] == "response-2" and not second.get("cached")
    assert len(calls) == 2


def test_no_cache_forces_network_and_strips_header(monkeypatch):
    counter = 0

    def _handler(_method, url, _headers, _content):
        nonlocal counter
        counter += 1
        return _Resp(url, 200, f"fresh-{counter}")

    obj, calls = _context(monkeypatch, _handler)

    async def _run():
        first = await obj.http("http://example.test/dynamic")
        bypass = await obj.http(
            "http://example.test/dynamic", headers={"x-ctfagent-no-cache": "1"},
        )
        third = await obj.http("http://example.test/dynamic")
        return first, bypass, third

    first, bypass, third = asyncio.run(_run())
    assert first["body"] == "fresh-1"
    assert bypass["body"] == "fresh-2" and not bypass.get("cached")
    assert third["body"] == "fresh-3" and not third.get("cached")
    assert len(calls) == 3
    assert all("x-ctfagent-no-cache" not in {k.lower() for k in h} for _, _, h in calls)


def test_inflight_old_generation_cannot_repopulate_cache():
    cache = ResponseCache(ttl=900)
    key = http_key("GET", "http://example.test/", {}, None)
    old_generation = cache.generation
    cache.clear()
    cache.put(key, {"status": 200, "body": "stale"}, expected_generation=old_generation)
    assert cache.get(key) is None


@pytest.mark.parametrize("command", [
    "python -c 'print(1)'",
    "python3 -c 'print(1)'",
    "python3 exploit.py",
    "py script.py",
    "curl -s http://target/",
    "curl -X POST -d a=1 http://target/",
    "wget -qO- http://target/",
    "sqlmap -u http://target/?id=1",
    "nmap -sV target",
    "ffuf -u http://target/FUZZ -w words.txt",
    "gobuster dir -u http://target/ -w words.txt",
    "sh -c 'cat /etc/passwd'",
    "find . -delete",
    "find . -exec cat {} \\;",
    "tail -f app.log",
    "tail -qf app.log",
    "cat app.log | head",
])
def test_dangerous_or_dynamic_commands_are_not_cacheable(command):
    assert not is_readonly(command), command


@pytest.mark.parametrize("command", [
    "cat notes.txt",
    "head -n 5 notes.txt",
    "tail -n 5 notes.txt",
    "read_file notes.txt",
    "pwd",
    "whoami",
    "id",
])
def test_true_local_read_commands_remain_cacheable(command):
    assert is_readonly(command), command


@pytest.mark.parametrize("command", [
    "ls -la",
    "find . -maxdepth 2",
    "grep root /etc/passwd",
    "grep -r root .",
    "cat notes-*.txt",
])
def test_directory_recursive_and_glob_commands_are_not_cacheable(command):
    assert not is_readonly(command), command


def test_command_cache_never_scans_directories(tmp_path, monkeypatch):
    import backend.ctfagent.agents.cmdcache as cmdcache

    note = tmp_path / "note.txt"
    note.write_text("contents", encoding="utf-8")

    def _forbidden_scandir(*_args, **_kwargs):
        raise AssertionError("cache key must not scan directories")

    monkeypatch.setattr(cmdcache.os, "scandir", _forbidden_scandir)
    first = cache_key("cat note.txt", str(tmp_path))
    second = cache_key("cat note.txt", str(tmp_path))
    assert first == second and "uncacheable" not in first


def test_directory_operand_gets_one_time_key(tmp_path):
    first = cache_key("cat .", str(tmp_path))
    second = cache_key("cat .", str(tmp_path))
    assert "uncacheable" in first
    assert first != second


def test_file_change_invalidates_command_cache_key(tmp_path):
    note = tmp_path / "note.txt"
    note.write_text("before", encoding="utf-8")
    key_before = cache_key("cat note.txt", str(tmp_path))
    cache = CmdCache()
    cache.put(key_before, {"text": "before"})
    assert cache.get(key_before, ttl=900)["text"] == "before"

    note.write_text("after-with-different-size", encoding="utf-8")
    key_after = cache_key("cat note.txt", str(tmp_path))
    assert key_after != key_before
    assert cache.get(key_after, ttl=900) is None


def test_command_cache_key_includes_cwd(tmp_path):
    one = tmp_path / "one"
    two = tmp_path / "two"
    one.mkdir()
    two.mkdir()
    assert cache_key("pwd", str(one)) != cache_key("pwd", str(two))


def _run_cmd_context(tmp_path, monkeypatch):
    from backend.ctfagent.agents import tools as tool_mod
    from backend.ctfagent.agents.context import AgentContext
    from backend.ctfagent.engine import route_gate as gate_mod
    from backend.ctfagent.engine import intent_gate as intent_mod
    from backend.ctfagent.exec.guard import Guard
    from backend.ctfagent.exec.runner import CmdResult
    from backend.ctfagent.scope import Scope
    from backend.ctfagent import http_trace as trace_mod

    scope = Scope(targets=[], mode="strict")
    cache = ResponseCache(ttl=900)
    ctx = AgentContext(
        project_id="p0-run-cmd-cache",
        workspace_dir=str(tmp_path),
        loot_dir=str(tmp_path / "loot"),
        scope=scope,
        guard=Guard(scope, "", objective="flag"),
        objective="flag",
        project={"config": {}},
        run_id="run-cache",
    )
    ctx._http_cache = cache

    async def fake_run(command, timeout=None):
        return CmdResult(exit_code=0, stdout="done", stderr="", duration=0.01)

    async def noop_async(*_args, **_kwargs):
        return None

    ctx.run_command = fake_run
    monkeypatch.setattr(tool_mod, "emit", noop_async)
    monkeypatch.setattr(intent_mod, "maybe_confirm_command", noop_async)
    monkeypatch.setattr(tool_mod, "maybe_autoland_shell", noop_async)
    monkeypatch.setattr(tool_mod, "maybe_absorb_intranet", noop_async)
    monkeypatch.setattr(tool_mod, "_out_summary", lambda out, err, *_args: (out, err))
    monkeypatch.setattr(gate_mod, "check", lambda *_args: None)
    monkeypatch.setattr(trace_mod, "trace_path", lambda _pid: str(tmp_path / "trace.jsonl"))
    monkeypatch.setattr(trace_mod, "mark", lambda _path: 0)
    monkeypatch.setattr(trace_mod, "read_new", lambda *_args: [])
    return ctx, cache, {tool._ctfagent_name: tool for tool in tool_mod.build_ctfagent_tools(ctx)}


def test_run_cmd_write_invalidates_http_cache_before_next_get(tmp_path, monkeypatch):
    ctx, cache, tools = _run_cmd_context(tmp_path, monkeypatch)
    key = http_key("GET", "http://target/private", {}, None)
    cache.put(key, {"status": 302, "body": "anonymous"})
    assert cache.get(key) is not None

    result = asyncio.run(tools["run_cmd"]({
        "command": "curl -X POST -d user=a http://target/login",
    }))
    assert not result.get("is_error")
    assert cache.get(key) is None, "写命令后不得再回放登录前 HTTP 响应"


def test_run_cmd_local_read_does_not_clear_http_cache(tmp_path, monkeypatch):
    (tmp_path / "note.txt").write_text("local", encoding="utf-8")
    ctx, cache, tools = _run_cmd_context(tmp_path, monkeypatch)
    key = http_key("GET", "http://target/private", {}, None)
    cache.put(key, {"status": 200, "body": "keep"})

    result = asyncio.run(tools["run_cmd"]({"command": "cat note.txt"}))
    assert not result.get("is_error")
    assert cache.get(key) is not None
