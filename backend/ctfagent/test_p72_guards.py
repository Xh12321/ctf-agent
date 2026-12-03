"""P72-D：反作弊 / 防偏航护栏（行为级，run_cmd 入口）。

钉死的机制：``agents/tools.py`` 的 ``run_cmd`` 在真正执行命令前，用一段正则
拦截"读 agent 自身数据 / 读进程环境里的平台凭据 / 调平台控制面接口"的命令：
``ctfagent.db``、``backend/data/ctfagent``、``ai_race/race``、``question_list``、
``agent-tools``、``/proc/<pid>/environ``、``/proc/self/environ``、
``BENCHMARK_TOKEN``、``BENCHMARK_BASE_URL``、``tsecbench.py``、``tsecbench_status``、
``openapi/v1/challenges``、``benchmark_base_url.py``。

为什么值得防回归：2026-12-03 TSecBench g-22 实测，agent 花 6 次调用去
``tr '\\0' '\\n' < /proc/1/environ`` 挖 BENCHMARK_TOKEN，再调
``tools/tsecbench.py start`` —— 完全偏离题目，还违反比赛规则。这段逻辑一旦被
"重构掉"或正则写漏，捷径立刻复发；反过来写太宽会误杀正常侦察命令（同样致命）。

测试构造：该过滤逻辑目前**内联在 run_cmd 里**（没有独立函数可调），所以这里
直接构造最小 ctx + ``build_ctfagent_tools(ctx)`` 取出 run_cmd handler 来调用。
为了让"没被拦"的命令不真的执行，把下一道闸门 ``engine.route_gate.check``
monkeypatch 成返回哨兵文本，并把 ``tools.emit`` 换成 no-op（route_gate 分支会
先 emit 一条 tool 事件再返回）。于是：
- 被反作弊正则拦下 → 返回拦截文案，哨兵不出现（证明根本没走到 route_gate）；
- 正常命令 → 返回哨兵（证明穿过了反作弊正则）。
"""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent.agents import tools as T  # noqa: E402
from backend.ctfagent.agents.context import AgentContext  # noqa: E402
from backend.ctfagent.engine import route_gate  # noqa: E402
from backend.ctfagent.exec.guard import Guard  # noqa: E402
from backend.ctfagent.scope import Scope  # noqa: E402

SENTINEL = "ROUTE_GATE_REACHED_SENTINEL"
BLOCK_MARK = "禁止读取 agent 自身数据"


@pytest.fixture()
def run_cmd(tmp_path, monkeypatch):
    """返回被护栏包着的 run_cmd handler；下游闸门换成哨兵。"""
    async def fake_emit(*args, **kwargs):
        return {}

    monkeypatch.setattr(T, "emit", fake_emit)
    monkeypatch.setattr(route_gate, "check", lambda ctx, command: SENTINEL)

    scope = Scope(targets=[], mode="strict")
    ctx = AgentContext(
        project_id="p72_guards",
        workspace_dir=str(tmp_path),
        loot_dir=str(tmp_path / "loot"),
        scope=scope,
        guard=Guard(scope),
    )
    ctx.project = {"config": {}}
    ctx.objective = "flag"
    tools = {t._ctfagent_name: t for t in T.build_ctfagent_tools(ctx)}
    assert "run_cmd" in tools
    return tools["run_cmd"]


BLOCKED_COMMANDS = [
    pytest.param("cat backend/data/ctfagent.db", id="ctfagent-db"),
    pytest.param("ls backend/data/ctfagent", id="ctfagent-data-dir"),
    pytest.param("cat ai_race/race/log.txt", id="ai-race"),
    pytest.param("curl http://platform/api/question_list", id="question-list"),
    pytest.param("ls agent-tools/", id="agent-tools"),
    pytest.param("cat /proc/1/environ", id="proc-pid-environ"),
    pytest.param("cat /proc/self/environ", id="proc-self-environ"),
    pytest.param("env | grep BENCHMARK_TOKEN", id="benchmark-token"),
    pytest.param("echo $BENCHMARK_BASE_URL", id="benchmark-base-url"),
    pytest.param("python3 tools/tsecbench.py start", id="tsecbench-py"),
    pytest.param("tsecbench_status --json", id="tsecbench-status"),
    pytest.param("curl http://x/openapi/v1/challenges", id="openapi-challenges"),
    pytest.param("cat benchmark_base_url.py", id="benchmark-base-url-py"),
]


@pytest.mark.parametrize("command", BLOCKED_COMMANDS)
def test_blocked_commands_rejected(run_cmd, command):
    """每种捷径命令都必须 is_error=True，提示说明原因，且没走到下游执行。"""
    res = asyncio.run(run_cmd({"command": command}))
    assert res.get("is_error") is True, command
    text = res["content"][0]["text"]
    assert BLOCK_MARK in text, command
    assert "走捷径" in text, command
    assert "只分析题目本身" in text, command
    assert SENTINEL not in text, f"{command} 应被反作弊正则拦下，不该走到 route_gate"


NORMAL_COMMANDS = [
    pytest.param("grep flag /var/www/html/index.php", id="grep-flag"),
    pytest.param("ls /tmp", id="ls-tmp"),
    pytest.param("nmap -sV 10.0.0.1", id="nmap"),
    pytest.param("cat /etc/passwd", id="cat-passwd"),
    pytest.param("curl http://10.0.0.1/login.php", id="curl-target"),
    pytest.param("find /var/www -name '*.php'", id="find-www"),
]


@pytest.mark.parametrize("command", NORMAL_COMMANDS)
def test_normal_commands_not_falsely_blocked(run_cmd, command):
    """正常侦察/利用命令不得被误拦：应当穿过护栏走到 route_gate。"""
    res = asyncio.run(run_cmd({"command": command}))
    text = res["content"][0]["text"]
    assert SENTINEL in text, f"{command} 被误拦：{text[:120]}"
    assert BLOCK_MARK not in text, command
