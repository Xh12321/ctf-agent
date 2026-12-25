"""首批 Schema/缓存回归（2026-12-07）。

钉死的机制：
- ``@tool("note_asset")`` 死定义（从未进 ``tools=[...]``）删除后，
  ``tool_names()`` 仍是 35 条，且所有构建路径都不再出现该名字。
- worker schema 不因补工具而重新拿到 lead 工具（delegate/request_hint/
  propose_intents）；web-exploit 恢复 report_pivot_capability，并保留
  relay_http/channel_request（横向仍受 ``_allow["channel"]`` 局面门控），
  reverse 补回 http_request。
- cmdcache 能识别 curl -F/--form/--json/--data-urlencode、probe.py 系列脚本
  与常见 POST 写法；只有命令文本里可证明存在远端 URL 时才失效。
- 写请求 / 认证转换 / Set-Cookie 清 default 与**全部命名 session** 的 HTTP
  缓存；只读 GET 不清，A/B 身份互不污染。
"""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent.agents.cmdcache import is_http_state_change  # noqa: E402
from backend.ctfagent.agents.context import AgentContext  # noqa: E402
from backend.ctfagent.agents.tools import (  # noqa: E402
    build_ctfagent_tools,
    role_tool_names,
    tool_names,
)
from backend.ctfagent.exec.guard import Guard  # noqa: E402
from backend.ctfagent.http_cache import ResponseCache, cache_key as http_key  # noqa: E402
from backend.ctfagent.scope import Scope  # noqa: E402


# --------------------------------------------------------------------------
# 1. Schema / 注册表
# --------------------------------------------------------------------------

LEAD_ONLY_TOOLS = ("delegate", "request_hint", "propose_intents")
WORKER_ROLES = (
    "recon", "web-exploit", "reverse", "protocol-model",
    "rce-hunt", "src-hunt", "privesc", "lateral", "flag-hunt", "other",
)


def _ctx(objective: str = "getshell") -> AgentContext:
    scope = Scope(targets=[], mode="strict")
    ctx = AgentContext(
        project_id="schema_cache_regression",
        workspace_dir="/tmp",
        loot_dir="/tmp",
        scope=scope,
        guard=Guard(scope),
    )
    ctx.project = {"config": {}}
    ctx.objective = objective
    return ctx


def _built_names(role: str, objective: str = "getshell") -> set[str]:
    return {t._ctfagent_name for t in build_ctfagent_tools(_ctx(objective), role=role)}


def test_tool_names_count_after_note_asset_removed():
    import backend.ctfagent.agents.tools as tools_mod

    names = tool_names()
    assert len(names) == 36, names      # 35 → 36：2026-12-24 新增 entry_probe
    assert len(set(names)) == len(names), "工具名不得重复"
    assert "note_asset" not in names
    # 死定义已被整段删除（不是只在名单里隐藏）
    assert "note_asset" not in Path(tools_mod.__file__).read_text(encoding="utf-8")
    built = _built_names("") | _built_names("", "flag")
    assert "note_asset" not in built


@pytest.mark.parametrize("role", WORKER_ROLES)
def test_workers_never_regain_lead_tools(role):
    available = tool_names("flag")
    for lead in LEAD_ONLY_TOOLS:
        assert lead in available, f"{lead} 应只存在于 lead 全量清单"
        assert lead not in role_tool_names(role, available), (
            f"{role} 不应获得 lead 工具 {lead}"
        )


def test_workers_have_no_lead_tool_in_real_registration():
    # default objective 下 relay/channel 可用，最容易顺带把 lead 工具带回来
    for role in WORKER_ROLES:
        built = _built_names(role, "getshell")
        assert not (set(LEAD_ONLY_TOOLS) & built), f"{role} 实际注册到了 lead 工具"
        assert "http_request" in built, f"{role} 应保留 http_request"


def test_web_exploit_restores_pivot_and_keeps_lateral_tools():
    # schema 层：可用清单里有就必须保留
    kept = set(role_tool_names("web-exploit", tool_names()))
    assert {"report_pivot_capability", "relay_http", "channel_request"} <= kept

    # 实际注册层（default objective 给出 channel 局面）
    built = _built_names("web-exploit", "getshell")
    assert {"report_pivot_capability", "relay_http", "channel_request"} <= built

    # 横向仍按现有局面门控：objective=flag 时 relay/channel 不注册
    gated = _built_names("web-exploit", "flag")
    assert "report_pivot_capability" in gated
    assert "relay_http" not in gated
    assert "channel_request" not in gated

    # 只有需要横向的 web 保留 relay/channel；recon 即使局面允许也不拿
    recon = _built_names("recon", "getshell")
    assert "http_request" in recon
    assert "relay_http" not in recon
    assert "channel_request" not in recon


def test_reverse_worker_regains_http_request():
    assert "http_request" in role_tool_names("reverse", tool_names())
    built = _built_names("reverse", "getshell")
    assert "http_request" in built
    assert not (set(LEAD_ONLY_TOOLS) & built)
    # reverse 仍不需要 web 横向/OOB 工具
    assert "relay_http" not in built
    assert "channel_request" not in built


# --------------------------------------------------------------------------
# 2. cmdcache 的写操作识别
# --------------------------------------------------------------------------

@pytest.mark.parametrize("command", [
    # curl 表单/JSON/编码数据：此前漏掉，写请求不会失效缓存
    "curl -F file=@exp.tpl http://target/upload",
    "curl --form file=@exp.tpl http://target/upload",
    "curl --form-string 'user=admin' http://target/upload",
    "curl --json '{\"name\":\"x\"}' http://target/api",
    "curl --data-urlencode 'q=a b&c=d' http://target/search",
    "curl --data-urlencode=x=1 http://target/search",
    # 常见 POST 写法
    "curl -sS -X POST -d 'user=admin&pass=x' http://target/login",
    "curl -sS -XPOST http://target/api",
    "curl --request PUT http://target/api",
    "curl -s -c jar.txt http://target/login",
    "wget --body-data a=1 http://target/api",
    "python3 -c \"import requests; requests.post('http://target/api', json={})\"",
    # probe.py 系列：只有带写旗标才清
    "python3 tools/webprobe/probe.py http://target/login -X POST -d user=admin",
    "python3 tools/webprobe/probe.py http://target/upload -F file=@exp.tpl",
    "python3 tools/webprobe/probe.py http://target/api --json '{\"a\":1}'",
    "python3 tools/webprobe/probe.py --url http://target/api --data-urlencode 'a=b c'",
])
def test_http_state_change_detects_remote_writes(command):
    assert is_http_state_change(command), command


@pytest.mark.parametrize("command", [
    # 本地处理/编译/脚本：即使复杂也不清
    "python3 solve.py",
    "python3 -c 'print(1)'",
    "cat notes.txt",
    "gcc -o exp exp.c",
    # 只读 HTTP 探测（含 probe.py 的 GET）
    "curl -s http://target/",
    "curl -s -o page.html http://target/",
    "curl -I http://target/",
    "wget -qO- http://target/",
    "python3 tools/webprobe/probe.py http://target/",
    "python3 tools/webprobe/probe.py --url http://target/ --extract 'token=[\\w-]+'",
    # 无远端 URL 的写旗标不能凭空失效
    "curl -F file=@exp.tpl",
    "curl --json '{}'",
    "python3 probe.py -F file=@exp.tpl",
    # 与 HTTP 无关的 -F（ssh 配置）不能被误判
    "ssh -F /tmp/ssh_config host",
])
def test_http_state_change_requires_provable_remote_write(command):
    assert not is_http_state_change(command), command


# --------------------------------------------------------------------------
# 3. HTTP 缓存失效：default + 全部命名 session
# --------------------------------------------------------------------------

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


def _session_context(monkeypatch, handler):
    """最小 AgentContext：只接 http() 需要的闸门与 _request_http 钩子。"""
    import backend.ctfagent.exec.guard as guard_mod
    import backend.ctfagent.scope as scope_mod

    monkeypatch.setattr(guard_mod, "target_destructive_reason", lambda *a, **k: None)
    monkeypatch.setattr(scope_mod, "public_hosts_in_text", lambda *a, **k: set())
    calls: list[tuple[str, str, str]] = []
    default_cache = ResponseCache(ttl=900)

    async def _fake_request(method, url, headers=None, content=None, session="default"):
        hdrs = dict(headers or {})
        calls.append((session, method, url))
        return handler(session, method, url, hdrs, content)

    async def _noop(*_a, **_kw):
        return None

    async def _not_gateway(*_a, **_kw):
        return False

    obj = object.__new__(AgentContext)
    obj.objective = None
    obj._cookies = {}
    obj._http_cache = default_cache
    obj._http_caches = {"default": default_cache}
    obj._request_http = _fake_request
    obj.refresh_intranet_gate = _noop
    obj._http_blocked = lambda _url: ""
    obj.host_of = lambda _url: "example.test"
    obj._host_is_ssrf_gateway = _not_gateway
    return obj, calls


def _cache_sizes(obj) -> dict[str, int]:
    rows = {"default": len(obj._cache_for_session("default"))}
    for name in ("A", "B"):
        rows[name] = len(obj._cache_for_session(name))
    return rows


def test_write_clears_default_and_all_named_session_caches(monkeypatch):
    state = {"n": 0}

    def _handler(session, method, url, _headers, _content):
        state["n"] += 1
        return _Resp(url, 200, f"{session}-{method}-{state['n']}")

    obj, calls = _session_context(monkeypatch, _handler)

    async def _run():
        await obj.http("http://example.test/data", session="default")
        await obj.http("http://example.test/data", session="A")
        await obj.http("http://example.test/data", session="B")
        assert _cache_sizes(obj) == {"default": 1, "A": 1, "B": 1}, _cache_sizes(obj)
        # A 身份的写请求，必须让 default/B 的旧响应也失效
        await obj.http(
            "http://example.test/item", method="POST", data="x=1", session="A",
        )
        assert _cache_sizes(obj) == {"default": 0, "A": 0, "B": 0}, _cache_sizes(obj)
        after_b = await obj.http("http://example.test/data", session="B")
        return after_b

    after_b = asyncio.run(_run())
    assert not after_b.get("cached"), "B 身份仍回放了写请求前的缓存"


def test_read_only_get_does_not_clear_other_sessions(monkeypatch):
    def _handler(session, _method, url, _headers, _content):
        return _Resp(url, 200, f"{session}-body")

    obj, calls = _session_context(monkeypatch, _handler)

    async def _run():
        await obj.http("http://example.test/data", session="A")
        await obj.http("http://example.test/data", session="B")
        hit_a = await obj.http("http://example.test/data", session="A")
        hit_b = await obj.http("http://example.test/data", session="B")
        return hit_a, hit_b

    hit_a, hit_b = asyncio.run(_run())
    assert hit_a.get("cached") is True
    assert hit_b.get("cached") is True
    assert _cache_sizes(obj) == {"default": 0, "A": 1, "B": 1}
    # A/B 各只真正请求一次，GET 命中没有互相清缓存
    assert len(calls) == 2, calls


def test_set_cookie_clears_default_and_all_named_session_caches(monkeypatch):
    def _handler(session, _method, url, _headers, _content):
        if url.endswith("/rotate"):
            return _Resp(
                url, 200, "rotated", cookies={"sid": f"sid-{session}"},
                set_cookie=f"sid={session}; Path=/",
            )
        return _Resp(url, 200, f"{session}-body")

    obj, calls = _session_context(monkeypatch, _handler)

    async def _run():
        await obj.http("http://example.test/data", session="default")
        await obj.http("http://example.test/data", session="A")
        await obj.http("http://example.test/data", session="B")
        await obj.http("http://example.test/rotate", session="A")
        return _cache_sizes(obj)

    assert asyncio.run(_run()) == {"default": 0, "A": 0, "B": 0}


def test_auth_transition_get_clears_all_sessions(monkeypatch):
    def _handler(session, _method, url, _headers, _content):
        return _Resp(url, 200, f"{session}-body")

    obj, calls = _session_context(monkeypatch, _handler)

    async def _run():
        await obj.http("http://example.test/data", session="default")
        await obj.http("http://example.test/data", session="A")
        await obj.http("http://example.test/data", session="B")
        # 认证转换即使方法是 GET 也要清所有身份
        await obj.http("http://example.test/logout", session="A")
        sizes = _cache_sizes(obj)
        after = await obj.http("http://example.test/data", session="B")
        return sizes, after

    sizes, after = asyncio.run(_run())
    assert sizes == {"default": 0, "A": 0, "B": 0}
    assert not after.get("cached")


def test_clear_http_caches_method_clears_everything(monkeypatch):
    def _handler(session, _method, url, _headers, _content):
        return _Resp(url, 200, f"{session}-body")

    obj, _calls = _session_context(monkeypatch, _handler)
    assert hasattr(AgentContext, "clear_http_caches")

    async def _seed():
        await obj.http("http://example.test/data", session="default")
        await obj.http("http://example.test/data", session="A")
        await obj.http("http://example.test/data", session="B")

    asyncio.run(_seed())
    cleared = obj.clear_http_caches()
    assert cleared == 3, cleared
    assert _cache_sizes(obj) == {"default": 0, "A": 0, "B": 0}


def _run_cmd_context(tmp_path, monkeypatch):
    """run_cmd 的最小集成环境（沿用 test_p0 的补丁方式）。"""
    from backend.ctfagent.agents import tools as tool_mod
    from backend.ctfagent.engine import intent_gate as intent_mod
    from backend.ctfagent.engine import route_gate as gate_mod
    from backend.ctfagent.exec.runner import CmdResult
    from backend.ctfagent import http_trace as trace_mod

    scope = Scope(targets=[], mode="strict")
    default_cache = ResponseCache(ttl=900)
    named_cache = ResponseCache(ttl=900)
    ctx = AgentContext(
        project_id="schema-cache-run-cmd",
        workspace_dir=str(tmp_path),
        loot_dir=str(tmp_path / "loot"),
        scope=scope,
        guard=Guard(scope, "", objective="flag"),
        objective="flag",
        project={"config": {}},
        run_id="run-cache",
    )
    ctx._http_cache = default_cache
    ctx._http_caches = {"default": default_cache, "B": named_cache}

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
    return ctx, default_cache, named_cache, {
        t._ctfagent_name: t for t in tool_mod.build_ctfagent_tools(ctx)
    }


def test_run_cmd_write_clears_all_named_session_caches(tmp_path, monkeypatch):
    ctx, default_cache, named_cache, tools = _run_cmd_context(tmp_path, monkeypatch)
    default_key = http_key("GET", "http://target/private", {}, None)
    named_key = http_key("GET", "http://target/private", {}, None, session="B")
    default_cache.put(default_key, {"status": 200, "body": "anon"})
    named_cache.put(named_key, {"status": 200, "body": "B-cookie"})
    assert len(default_cache) == 1 and len(named_cache) == 1

    result = asyncio.run(tools["run_cmd"]({
        "command": "curl -F file=@exp.tpl http://target/upload",
    }))
    assert not result.get("is_error")
    assert len(default_cache) == 0
    assert len(named_cache) == 0, "run_cmd 的写请求只清了 default"


def test_run_cmd_local_read_keeps_all_named_session_caches(tmp_path, monkeypatch):
    (tmp_path / "note.txt").write_text("local", encoding="utf-8")
    ctx, default_cache, named_cache, tools = _run_cmd_context(tmp_path, monkeypatch)
    default_key = http_key("GET", "http://target/private", {}, None)
    named_key = http_key("GET", "http://target/private", {}, None, session="B")
    default_cache.put(default_key, {"status": 200, "body": "anon"})
    named_cache.put(named_key, {"status": 200, "body": "B-cookie"})

    result = asyncio.run(tools["run_cmd"]({"command": "cat note.txt"}))
    assert not result.get("is_error")
    assert len(default_cache) == 1
    assert len(named_cache) == 1
