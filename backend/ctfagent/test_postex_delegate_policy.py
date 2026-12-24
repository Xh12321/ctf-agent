"""Post-foothold evidence gates and two-lane delegate admission regressions."""
from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from .agents import tools as tools_mod
from .agents.context import AgentContext
from .chain import postex_evidence, required_foothold_tasks
from .exec.guard import Guard
from .graph.hypothesize import hypotheses_for_node
from .scope import Scope

HOST = "10.0.0.10"
DEFAULT_TASKS = {
    "chain_access_replay",
    "chain_local_state",
    "chain_credential_review",
    "chain_network_discovery",
}


def _target(host: str = HOST) -> dict:
    return {"key": f"target:{host}", "type": "target", "title": host, "host": host}


def _foothold(host: str = HOST) -> dict:
    return {
        "key": f"foothold:shell@{host}", "type": "foothold", "host": host,
        "title": "confirmed shell", "detail": "verified access evidence",
        "is_rce": True, "status": "open", "severity": "critical",
        "tags": ["getshell", f"host:{host}"],
    }


def _graph() -> dict:
    return {
        "nodes": [_target(), _foothold()], "edges": [], "findings": [],
        "intents": [], "disproved": [], "tasks": [], "negative_facts": [],
    }


def _clue(text: str, host: str = HOST) -> dict:
    return {
        "key": f"info:postex-clue@{host}", "type": "info", "host": host,
        "title": text, "detail": text, "status": "verified",
        "tags": [f"host:{host}"],
    }


def _tactic(item) -> str:
    return str(item.strategy_key or "").split("::")[-1]


def test_default_tasks_exclude_privesc_and_network_discovery_is_open_without_new_target():
    graph = _graph()
    tasks = required_foothold_tasks(graph)
    assert {task["strategy_key"] for task in tasks} == DEFAULT_TASKS
    assert len(tasks) == 4
    network = next(task for task in tasks if task["strategy_key"] == "chain_network_discovery")
    assert "no new target or scope" in network["description"]
    assert "report_pivot/scope" in network["description"]

    # Exercise the real IntentIn adapter: a single confirmed host is sufficient;
    # absence of an internal target must not defer or suppress the network intent.
    generated = hypotheses_for_node(graph["nodes"][1], objective="flag", graph=graph)
    chained = [item for item in generated if _tactic(item) in DEFAULT_TASKS]
    assert {_tactic(item) for item in chained} == DEFAULT_TASKS
    network_intent = next(item for item in chained if _tactic(item) == "chain_network_discovery")
    assert network_intent.status == "open"
    assert "privesc_lateral" not in {_tactic(item) for item in generated}
    assert "chain_privesc_candidates" not in {_tactic(item) for item in generated}


@pytest.mark.parametrize("text", [
    "cat /flag: Permission denied",
    "the second flag is root-only",
    "sudo -l shows (ALL) NOPASSWD: /usr/bin/vim",
    "SUID binary -rwsr-xr-x /usr/local/bin/helper",
    "process capability cap_setuid is effective",
    "/root/flag.txt requires root permission",
    "读取第二面 flag 需要 root 权限",
])
def test_concrete_graph_clue_adds_exactly_one_privesc_task(text: str):
    graph = _graph()
    graph["nodes"].append(_clue(text))
    tasks = required_foothold_tasks(graph)
    privesc = [task for task in tasks if task["strategy_key"] == "chain_privesc_candidates"]
    assert len(privesc) == 1
    assert {task["strategy_key"] for task in tasks} == DEFAULT_TASKS | {"chain_privesc_candidates"}
    assert postex_evidence(graph)["privesc"] == {HOST}


def test_unconfirmed_clue_does_not_trigger_and_disproved_privesc_never_regenerates():
    graph = _graph()
    clue = _clue("SUID helper is a candidate")
    clue["tags"].append("candidate")
    graph["nodes"].append(clue)
    assert "chain_privesc_candidates" not in {
        task["strategy_key"] for task in required_foothold_tasks(graph)
    }

    negative_graph = _graph()
    negative_graph["nodes"].append(_clue("no SUID binaries and no sudo rights; no flag found"))
    assert postex_evidence(negative_graph)["privesc"] == set()
    assert postex_evidence(negative_graph)["flag_hunt"] == set()
    assert "chain_privesc_candidates" not in {
        task["strategy_key"] for task in required_foothold_tasks(negative_graph)
    }

    clue["tags"].remove("candidate")
    first = required_foothold_tasks(graph)
    assert sum(task["strategy_key"] == "chain_privesc_candidates" for task in first) == 1
    graph["disproved"].append({
        "id": "privesc-negative", "status": "disproved",
        "strategy_key": f"chain:{HOST}::chain_privesc_candidates",
        "description": f"[{HOST}] the sole SUID candidate was independently disproved",
        "from_keys": [_foothold()["key"]],
    })
    second = required_foothold_tasks(graph)
    assert "chain_privesc_candidates" not in {task["strategy_key"] for task in second}
    assert {task["strategy_key"] for task in second} == DEFAULT_TASKS


def _delegate_ctx(tmp_path: Path, monkeypatch, graph: dict):
    async def get_graph(_project_id):
        return graph

    async def no_emit(*_args, **_kwargs):
        return None

    monkeypatch.setattr(tools_mod.gstore, "get_graph", get_graph)
    monkeypatch.setattr(tools_mod, "emit", no_emit)
    scope = Scope(targets=[HOST], mode="strict")
    ctx = AgentContext(
        project_id="p-postex-policy", workspace_dir=str(tmp_path / "ws"),
        loot_dir=str(tmp_path / "loot"), scope=scope, guard=Guard(scope),
    )
    ctx.project = {"id": ctx.project_id, "target": HOST, "config": {}}
    ctx.objective = "flag"
    tools = {item._ctfagent_name: item for item in tools_mod.build_ctfagent_tools(ctx)}
    return ctx, tools["delegate"]


def _text(result: dict) -> str:
    return result["content"][0]["text"]


def test_delegate_network_discovery_needs_no_internal_target(tmp_path, monkeypatch):
    graph = _graph()  # Deliberately no second/internal target and no PIVOTS_TO edge.
    ctx, delegate = _delegate_ctx(tmp_path, monkeypatch, graph)

    async def scenario():
        ctx.task_subagents = ["web-exploit"]
        result = await delegate({
            "role": "lateral",
            "task": "仅经现有 shell 采集 interfaces routes hosts neighbours，不访问任何新 IP",
        })
        assert result.get("is_error") is not True
        assert "已排给 lateral" in _text(result)
        assert len(ctx.delegated_tasks) == 1
        item = ctx.delegated_tasks[0]
        # 队列项 2026-12 起携带本步合约（Muteki 拆解 L1）：只钉角色与任务。
        assert item["role"] == "lateral"
        assert item["task"] == "仅经现有 shell 采集 interfaces routes hosts neighbours，不访问任何新 IP"
        assert item["step_id"].startswith("stp_")
        assert ctx.task_subagents == ["web-exploit"]

    asyncio.run(scenario())


def test_two_postex_lanes_reject_third_immediately_without_queueing(tmp_path, monkeypatch):
    ctx, delegate = _delegate_ctx(tmp_path, monkeypatch, _graph())

    async def scenario():
        wake = asyncio.Event()
        ctx._delegate_wake = wake
        first = await delegate({"role": "web-exploit", "task": "继续当前应用已确认的下载入口利用链"})
        second = await delegate({"role": "lateral", "task": "经现有立足点采集本机路由网卡与 hosts 邻居"})
        assert first.get("is_error") is not True and second.get("is_error") is not True
        assert len(ctx.delegated_tasks) == 2
        ctx.task_subagents = ["web-exploit", "lateral"]  # normal workers now running
        wake.clear()
        before_queue = list(ctx.delegated_tasks)
        before_roles = list(ctx.task_subagents)

        third = await asyncio.wait_for(delegate({
            "role": "rce-hunt", "task": "再开第三条当前应用命令执行利用主线",
        }), timeout=0.2)
        assert third.get("is_error") is True
        assert "lane_full" in _text(third)
        assert "不排队" in _text(third)
        assert ctx.delegated_tasks == before_queue
        assert ctx.task_subagents == before_roles
        assert not wake.is_set(), "rejected delegate must not schedule or wake another Pi"

        # Existing same-role follow-up remains serial and does not kill/replace work.
        followup = await delegate({"role": "lateral", "task": "同一 lateral 会话串行复核已采集的路由证据"})
        assert followup.get("is_error") is not True
        assert len(ctx.delegated_tasks) == 3

    asyncio.run(scenario())


def test_postex_flag_and_privesc_delegates_require_graph_evidence(tmp_path, monkeypatch):
    ctx, delegate = _delegate_ctx(tmp_path, monkeypatch, _graph())

    async def scenario():
        for role in ("privesc", "flag-hunt"):
            result = await delegate({"role": role, "task": f"在 {HOST} 默认开启一条新的 {role} 后渗透主线"})
            assert result.get("is_error") is True
            assert "evidence_required" in _text(result)
        assert ctx.delegated_tasks == []

    asyncio.run(scenario())


def test_postex_flag_and_privesc_delegates_admit_concrete_evidence(tmp_path, monkeypatch):
    graph = _graph()
    graph["nodes"].append(_clue("located flag file /home/ctf/flag.txt; SUID helper -rws is verified"))
    ctx, delegate = _delegate_ctx(tmp_path, monkeypatch, graph)

    async def scenario():
        # They share the single application lane: the first is admitted, the
        # second does not silently create another concurrent current-host line.
        first = await delegate({"role": "flag-hunt", "task": f"读取 {HOST} 已定位的 /home/ctf/flag.txt"})
        assert first.get("is_error") is not True
        second = await delegate({"role": "privesc", "task": f"验证 {HOST} 已确认的 SUID helper 提权候选"})
        assert second.get("is_error") is True and "lane_full" in _text(second)
        assert len(ctx.delegated_tasks) == 1

    asyncio.run(scenario())


def test_simple_non_postex_delegate_behavior_is_unchanged(tmp_path, monkeypatch):
    graph = _graph()
    graph["nodes"] = [
        _target(),
        {"key": f"service:http@{HOST}", "type": "service", "host": HOST, "title": "HTTP"},
    ]
    ctx, delegate = _delegate_ctx(tmp_path, monkeypatch, graph)

    async def scenario():
        for role, task in (
            ("web-exploit", "检查当前 HTTP 应用的下载参数并验证文件读取"),
            ("recon", "枚举当前应用的公开路由和静态资源入口"),
            ("privesc", "非后渗透阶段仍按原有角色队列处理这条长指派"),
            ("flag-hunt", "非后渗透阶段仍按原有角色队列处理另一条长指派"),
        ):
            result = await delegate({"role": role, "task": task})
            assert result.get("is_error") is not True, _text(result)
            assert "lane_full" not in _text(result)
        assert len(ctx.delegated_tasks) == 4

    asyncio.run(scenario())
