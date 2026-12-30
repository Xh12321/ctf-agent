"""交互式会话也要挂引擎提示：同一个动作换个通道不能整条机制失效。

2026-12-24：`foothold-view` / `oob-first` / `token-enum` 原来只挂在 `run_cmd` 与
`http_request` 上 —— webshell、`ssh`/`nc` 拿到的 shell、会话里跑的 `curl` 全漏。
这里锚定三件事：
1. 状态码从会话输出里抠得出来（`nc`/`curl -i` 在会话里跑很常见）；
2. `_session_engine_notes` 能把三条判据都跑起来；
3. `interactive_session` 这个工具确实换成了包装器（schema 不变，提示挂在返回文本后面）。
"""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent.agents import interactive as I  # noqa: E402
from backend.ctfagent.agents import tools as T  # noqa: E402
from backend.ctfagent.agents.context import AgentContext  # noqa: E402
from backend.ctfagent.engine import foothold_view, oob_first, token_enum  # noqa: E402
from backend.ctfagent.exec.guard import Guard  # noqa: E402
from backend.ctfagent.scope import Scope  # noqa: E402


def _ctx(tmp_path) -> AgentContext:
    scope = Scope(targets=["10.0.0.1"], mode="strict")
    ctx = AgentContext(
        project_id="p-session-hints",
        workspace_dir=str(tmp_path), loot_dir=str(tmp_path / "loot"),
        scope=scope, guard=Guard(scope, objective="flag"), objective="flag",
    )
    ctx.project = {"target": "10.0.0.1", "config": {}}
    return ctx


@pytest.fixture(autouse=True)
def _clean_engines():
    for mod in (foothold_view, oob_first, token_enum):
        mod.reset()
    yield
    for mod in (foothold_view, oob_first, token_enum):
        mod.reset()


def _res(text: str) -> dict:
    return {"content": [{"type": "text", "text": text}]}


def _notes(ctx, args: dict, body: str) -> str:
    return T._session_engine_notes(ctx, args, _res(body))


def test_status_from_session_output_takes_the_last_code():
    assert T._status_from_session_output("HTTP/1.1 403 Forbidden\nbody") == 403
    assert T._status_from_session_output("HTTP/1.1 200 OK\nok\nHTTP/1.1 404 Not Found") == 404
    assert T._status_from_session_output("plain text") == 0
    assert T._status_from_session_output("") == 0


def test_webshell_echo_in_a_session_triggers_foothold_view(tmp_path):
    ctx = _ctx(tmp_path)
    note = _notes(ctx, {"action": "read", "name": "s1"},
                  "SHELL_OK\nuid=33(www-data) gid=33(www-data)\n")
    assert "立足点视角" in note
    # 每项目一次
    assert _notes(ctx, {"action": "read", "name": "s1"},
                  "uid=33(www-data)\n") == ""


def test_auth_failures_inside_a_session_count(tmp_path):
    ctx = _ctx(tmp_path)
    args = {"action": "send", "name": "s1",
            "data": "curl -s -i http://10.0.0.9:8080/api/flag"}
    out = ""
    for _ in range(6):
        out = _notes(ctx, args, "HTTP/1.1 403 Forbidden\n{\"error\":\"forbidden\"}")
    assert "换维度" in out


def test_token_then_guessing_inside_a_session(tmp_path):
    ctx = _ctx(tmp_path)
    tokened = {"action": "send", "name": "s1",
               "data": "curl -s -H 'X-Core-Token: abc' http://10.0.0.9:8080/healthz"}
    assert _notes(ctx, tokened, "HTTP/1.1 200 OK\n{\"status\":\"ok\"}") == ""
    gone = {"action": "send", "name": "s1", "data": "curl http://10.0.0.9:8080/nope"}
    out = ""
    for _ in range(3):
        out = _notes(ctx, gone, "HTTP/1.1 404 Not Found")
    assert "令牌已通" in out


def test_interactive_session_is_a_wrapper_with_unchanged_schema(tmp_path):
    ctx = _ctx(tmp_path)
    handlers = {h._ctfagent_name: h for h in T.build_ctfagent_tools(ctx)}
    fn = handlers["interactive_session"]
    assert fn._ctfagent_name == "interactive_session"
    assert fn._ctfagent_schema["required"] == ["action"]
    # 顶层包装器（时间盒闸等）会套一层，所以这里只认名字与 schema，不认 `__name__`。
    src = Path(T.__file__).read_text(encoding="utf-8")
    assert src.count("async def _interactive_session_impl(") == 1
    assert "await _interactive_session_impl(args)" in src


def test_hint_reaches_the_tool_result_text(tmp_path):
    """端到端：会话 read 出来的回显带远端 uid，返回文本后面要挂上提示。"""
    ctx = _ctx(tmp_path)

    class FakeSession:
        consumed = 0
        buffered = 0

        def read(self, since=None, limit=None):
            return "uid=33(www-data) gid=33(www-data)\n", 40

        def status(self):
            return {"name": "s1", "exited": False, "exit_code": None, "buffered": 40,
                    "command": "nc 10.0.0.9 4444"}

    I.registry_for(ctx).sessions["s1"] = FakeSession()
    handler = {h._ctfagent_name: h for h in T.build_ctfagent_tools(ctx)}["interactive_session"]
    result = asyncio.run(handler({"action": "read", "name": "s1", "wait_ms": 0}))
    text = result["content"][0]["text"]
    assert "uid=33(www-data)" in text
    assert "立足点视角" in text
