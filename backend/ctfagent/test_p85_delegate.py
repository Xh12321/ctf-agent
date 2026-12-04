"""P85 delegate：主手把活排给工人（配合 lead 动手预算）。

背景：P84 给 lead 加了"每回合最多动手 2 次"的机械闸，成本 -62%、首旗 -49%；
但那时闸门只是"挡住"，主手没有把活**排出去**的手段。这里补上：
`delegate(role, task)` → 下一回合该角色带着"【主手指派】…"去做。

钉五件事：
1. 角色名要合法（拿 build_subagents 的真实角色表校验）；
2. task 太短/空 → 拒；
3. 去重、上限 5 条；
4. 合法指派进 ctx.delegated_tasks 并落日志；
5. loop 的 merge_delegated：角色不在 fanout 里就补进去，分工里带"主手指派"，只排一次。
"""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from types import SimpleNamespace

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent.engine.loop import merge_delegated  # noqa: E402

PID = "p85_dl"

_LOOP = None


def _run(coro):
    global _LOOP
    if _LOOP is None or _LOOP.is_closed():
        _LOOP = asyncio.new_event_loop()
    return _LOOP.run_until_complete(coro)


def _ctx(tmp_path):
    from backend.ctfagent.agents.context import AgentContext
    from backend.ctfagent.exec.guard import Guard
    from backend.ctfagent.scope import Scope

    scope = Scope(targets=[], mode="strict")
    ctx = AgentContext(project_id=PID, workspace_dir=str(tmp_path / "ws"),
                       loot_dir=str(tmp_path / "loot"), scope=scope, guard=Guard(scope))
    ctx.project = {"id": PID, "config": {}}
    ctx.objective = "flag"
    return ctx


def _tools(ctx):
    from backend.ctfagent.agents import tools as T

    return {t._ctfagent_name: t for t in T.build_ctfagent_tools(ctx)}


def test_delegate_accepts_known_role(tmp_path):
    ctx = _ctx(tmp_path)
    res = _run(_tools(ctx)["delegate"]({
        "role": "web-exploit", "task": "打 /download 的 ../ 过滤，用 ....// 绕过读 private/flag.txt"}))
    text = res["content"][0]["text"]
    assert "已排给 web-exploit" in text
    assert len(ctx.delegated_tasks) == 1
    assert ctx.delegated_tasks[0]["role"] == "web-exploit"


def test_delegate_rejects_unknown_role(tmp_path):
    ctx = _ctx(tmp_path)
    res = _run(_tools(ctx)["delegate"]({"role": "superman", "task": "什么都干一下试试"}))
    assert res.get("is_error") is True
    assert "没有这个角色" in res["content"][0]["text"]
    assert ctx.delegated_tasks == []


def test_delegate_rejects_short_task(tmp_path):
    ctx = _ctx(tmp_path)
    res = _run(_tools(ctx)["delegate"]({"role": "recon", "task": "扫"}))
    assert res.get("is_error") is True


def test_delegate_dedupes_and_caps(tmp_path):
    ctx = _ctx(tmp_path)
    tools = _tools(ctx)
    task = "扫一下 18085 的备份目录和 robots"
    _run(tools["delegate"]({"role": "recon", "task": task}))
    dup = _run(tools["delegate"]({"role": "recon", "task": task}))
    assert "已经在队列里" in dup["content"][0]["text"]
    assert len(ctx.delegated_tasks) == 1
    for i in range(6):
        _run(tools["delegate"]({"role": "recon", "task": f"第 {i} 条不同的指派内容"}))
    assert len(ctx.delegated_tasks) <= 5


def test_merge_delegated_adds_role_and_split():
    subs = ["web-exploit"]
    splits = {"web-exploit": "打登录口"}
    tasks = [{"role": "recon", "task": "先看 robots 与 /backup/"},
             {"role": "web-exploit", "task": "试 ....// 绕过下载口"}]
    roles, out, used = merge_delegated(subs, splits, tasks)
    assert "recon" in roles and "web-exploit" in roles
    assert "【主手指派】先看 robots" in out["recon"]
    assert out["web-exploit"].startswith("【主手指派】")
    assert "打登录口" in out["web-exploit"], "主手指派要保在原有分工前面"
    assert len(used) == 2


def test_merge_delegated_ignores_bad_items():
    roles, out, used = merge_delegated(["recon"], {}, [{"role": "", "task": "x"}, {}, None])
    assert roles == ["recon"] and out == {} and used == []
