"""多阶段链接入现有意图图与 ProjectAgent 的真实运行时回归。"""
from __future__ import annotations

import asyncio
import copy
import json
from types import SimpleNamespace

from . import chain as chain_mod
from .agents import prompts as prompts_mod
from .agents.session import ProjectAgent
from .graph import store as graph_store
from .graph.hypothesize import append_required_foothold_tasks, hypotheses_for_node
from .scope import Scope


TACTICS = {
    "chain_access_replay",
    "chain_local_state",
    "chain_credential_review",
    "chain_network_discovery",
}
HOST = "10.0.0.10"


def _target(host: str = HOST) -> dict:
    return {
        "key": f"target:{host}", "type": "target", "title": host,
        "tags": ["entry", f"host:{host}"],
    }


def _foothold(host: str = HOST) -> dict:
    return {
        "key": f"foothold:shell@{host}", "type": "foothold",
        "title": "confirmed shell", "detail": "verified access evidence",
        "is_rce": True, "status": "open", "severity": "critical",
        "tags": ["getshell", f"host:{host}"],
    }


def _graph(*, multi: bool = False) -> dict:
    shell = _foothold()
    nodes = [_target(), shell]
    if multi:
        nodes.append(_target("10.0.0.20"))
    return {
        "nodes": nodes, "edges": [], "findings": [],
        "intents": [], "disproved": [], "tasks": [], "negative_facts": [],
    }


def _tactic(item) -> str:
    return str(item.strategy_key or "").split("::")[-1]


def _runtime_agent(tmp_path) -> ProjectAgent:
    """只绕过进程启动；被测 refresh/focus/system 均为真实实现。"""
    agent = object.__new__(ProjectAgent)
    agent.project_id = "p-chain-runtime"
    agent.workspace_dir = str(tmp_path)
    agent.project = {
        "id": agent.project_id, "target": HOST,
        "config": {"objective": "flag", "ctf_category": "web"},
    }
    agent.objective = "flag"
    agent.brief = "authorized multi-stage challenge"
    agent.scope = Scope(targets=[HOST], mode="strict")
    agent.binary_mode = False
    agent._roles = {
        name: {"prompt": f"{name} static role", "description": name}
        for name in ("privesc", "lateral", "flag-hunt", "research")
    }
    agent._worker_templates = {}
    agent.ctx = SimpleNamespace(run_id="run-chain-runtime", project=agent.project)
    return agent


async def _install_graph(monkeypatch, graph: dict) -> None:
    async def get_graph(_project_id):
        return copy.deepcopy(graph)

    monkeypatch.setattr(graph_store, "get_graph", get_graph)


def test_foothold_appends_default_scoped_candidates_without_generic_overlap():
    graph = _graph(multi=True)
    rejected = _foothold("10.0.0.20")
    rejected["tags"].append("out-of-scope")
    graph["nodes"].append(rejected)

    out = hypotheses_for_node(graph["nodes"][1], objective="flag", graph=graph)
    chained = [item for item in out if _tactic(item) in TACTICS]
    assert {_tactic(item) for item in chained} == TACTICS
    assert len(chained) == 4
    assert all(item.from_keys == [_foothold()["key"]] for item in chained)
    assert all(item.strategy_key.startswith(f"chain:{HOST}::") for item in chained)
    assert all(HOST in item.description for item in chained)
    # 旧的“提权 + 横向”总括项不能与两条更具体的链任务重复派工。
    assert "privesc_lateral" not in {_tactic(item) for item in out}
    # 原有非重复意图仍保留，未引入 PhaseManager tactic/role。
    assert {"stabilize", "flag_hunt"} <= {_tactic(item) for item in out}
    assert "PhaseManager" not in {item.strategy_key for item in out}

    rejected_out = hypotheses_for_node(rejected, objective="flag", graph=graph)
    assert not any(_tactic(item) in TACTICS for item in rejected_out)
    assert all("10.0.0.20" not in item.description for item in chained)


def test_chain_candidate_merge_is_idempotent_and_preserves_more_specific_existing():
    graph = _graph()
    shell = graph["nodes"][1]
    graph["nodes"].append({
        "key": f"info:sudo@{HOST}", "type": "info", "host": HOST,
        "title": "sudo -l shows a concrete SUID helper candidate", "status": "verified",
        "tags": [f"host:{HOST}"],
    })
    first = hypotheses_for_node(shell, objective="flag", graph=graph)
    second = append_required_foothold_tasks(graph, first, node=shell)
    assert len(second) == len(first)
    keys = [item.strategy_key for item in second]
    assert len(keys) == len(set(keys))

    # 一个更具体的现有 privesc 意图占据该缺口；其它四类仍补齐，且不修改原图。
    specific = {
        "id": "i-specific-privesc", "status": "open",
        "strategy_key": f"{shell['key']}::privesc_lateral",
        "description": f"[{HOST}] sudo -l 已给出具体提权候选，逐条独立验证",
        "from_keys": [shell["key"]],
    }
    graph["intents"] = [specific]
    before = copy.deepcopy(graph)
    merged = hypotheses_for_node(shell, objective="flag", graph=graph)
    tactics = {_tactic(item) for item in merged}
    assert "chain_privesc_candidates" not in tactics
    assert TACTICS - {"chain_privesc_candidates"} <= tactics
    assert graph == before


def test_terminal_chain_fact_is_not_regenerated_but_missing_gap_remains():
    graph = _graph()
    shell = graph["nodes"][1]
    graph["disproved"] = [{
        "id": "i-no-local-state", "status": "disproved",
        "strategy_key": f"chain:{HOST}::chain_local_state",
        "description": f"[{HOST}] local state collection was conclusively unavailable",
        "from_keys": [shell["key"]],
    }]
    out = hypotheses_for_node(shell, objective="flag", graph=graph)
    tactics = {_tactic(item) for item in out}
    assert "chain_local_state" not in tactics
    assert TACTICS - {"chain_local_state"} <= tactics


async def _check_candidates_use_real_store_dedupe_and_existing_ranker(tmp_path, monkeypatch):
    from .db import Database

    database = Database(str(tmp_path / "chain-runtime.db"))
    await database.connect()
    monkeypatch.setattr(graph_store, "db", database)

    async def no_emit(*_args, **_kwargs):
        return None

    monkeypatch.setattr(graph_store, "emit", no_emit)
    try:
        graph = _graph()
        generated = hypotheses_for_node(graph["nodes"][1], objective="flag", graph=graph)
        chained = [item for item in generated if _tactic(item) in TACTICS]
        for _ in range(2):
            for item in chained:
                await graph_store.add_intent("p-chain-runtime", item, run_id="run-chain-runtime")
        rows = await database.fetchall(
            "SELECT strategy_key FROM intents WHERE project_id=? AND strategy_key LIKE 'chain:%'",
            ("p-chain-runtime",),
        )
        assert {row["strategy_key"] for row in rows} == {
            f"chain:{HOST}::{tactic}" for tactic in TACTICS
        }
        assert len(rows) == 4

        ranked = await graph_store.list_open_intents("p-chain-runtime", limit=50)
        ranked_chain = [row for row in ranked if str(row.get("strategy_key", "")).startswith("chain:")]
        assert len(ranked_chain) == 4
        assert all(isinstance(row.get("_score"), float) and row.get("_why") for row in ranked_chain)
        assert all(row.get("from") == [_foothold()["key"]] for row in ranked_chain)
    finally:
        await database.close()


def test_candidates_use_real_store_dedupe_and_existing_ranker(tmp_path, monkeypatch):
    asyncio.run(_check_candidates_use_real_store_dedupe_and_existing_ranker(tmp_path, monkeypatch))


async def _check_multi_stage_brief_is_dynamic_user_and_checkpoint_is_written(tmp_path, monkeypatch):
    graph = _graph(multi=True)
    assert chain_mod.chain_status(graph)["multi_stage"] is True
    agent = _runtime_agent(tmp_path)
    await _install_graph(monkeypatch, graph)
    monkeypatch.setattr(prompts_mod, "worker_capability_block", lambda *_a, **_k: "")

    static_before = agent._lead_system()
    await agent._refresh_focus_graph()
    static_after = agent._lead_system()
    assert static_after == static_before
    assert "CHAIN multi_stage=true" not in static_after

    for role in ("lead", "privesc", "lateral", "flag-hunt", "research"):
        instruction = agent._focused_instruction(role, "work")
        assert "【多阶段攻击链 · 仅此 user 消息有效】" in instruction
        assert "CHAIN multi_stage=true" in instruction
        assert HOST in instruction
    # 未知角色不会借链简报变成一个新的 PhaseManager 调度角色。
    assert agent._focused_instruction("PhaseManager", "work") == "work"

    checkpoint_path = tmp_path / "chain.json"
    assert checkpoint_path.is_file()
    saved = json.loads(checkpoint_path.read_text(encoding="utf-8"))
    assert saved["run_id"] == "run-chain-runtime"
    assert saved["multi_stage"] is True
    assert saved["hosts"][HOST]["stage"] == "foothold"
    assert {task["strategy_key"] for task in saved["next_tasks"]} == TACTICS
    assert saved["extra"] == {"brief_chars": len(agent._chain_brief)}


def test_multi_stage_brief_is_dynamic_user_and_checkpoint_is_written(tmp_path, monkeypatch):
    asyncio.run(_check_multi_stage_brief_is_dynamic_user_and_checkpoint_is_written(tmp_path, monkeypatch))


async def _check_declared_multi_flag_starts_chain_before_first_goal(tmp_path, monkeypatch):
    agent = _runtime_agent(tmp_path)
    agent.project["config"]["flag_count"] = 3
    await _install_graph(monkeypatch, {"nodes": [], "edges": [], "intents": []})
    await agent._refresh_focus_graph()
    assert (tmp_path / "chain.json").is_file()
    assert agent._turn_graph["stats"]["flag_count"] == 3
    assert "【多阶段攻击链" in agent._focused_instruction("lead", "work")


def test_declared_multi_flag_starts_chain_before_first_goal(tmp_path, monkeypatch):
    asyncio.run(_check_declared_multi_flag_starts_chain_before_first_goal(tmp_path, monkeypatch))


async def _check_single_stage_has_no_brief_checkpoint_or_instruction_change(tmp_path, monkeypatch):
    graph = _graph(multi=False)
    graph["nodes"] = [
        _target(),
        {
            "key": f"svc:http@{HOST}", "type": "service", "title": "HTTP service",
            "status": "verified", "tags": ["http", f"host:{HOST}"],
        },
    ]
    assert chain_mod.chain_status(graph)["multi_stage"] is False
    agent = _runtime_agent(tmp_path)
    await _install_graph(monkeypatch, graph)
    monkeypatch.setattr(prompts_mod, "worker_capability_block", lambda *_a, **_k: "")

    static_before = agent._lead_system()
    baseline = {
        role: agent._focused_instruction(role, "work")
        for role in ("lead", "privesc", "lateral", "flag-hunt", "research")
    }
    await agent._refresh_focus_graph()
    assert agent._chain_brief == ""
    assert not (tmp_path / "chain.json").exists()
    assert agent._lead_system() == static_before
    for role, before in baseline.items():
        assert agent._focused_instruction(role, "work") == before

    # 普通 service 的既有假设完全沿用原规则，不掺入链任务。
    out = hypotheses_for_node(graph["nodes"][1], objective="flag", graph=graph)
    assert not ({_tactic(item) for item in out} & TACTICS)


def test_single_stage_has_no_brief_checkpoint_or_instruction_change(tmp_path, monkeypatch):
    asyncio.run(_check_single_stage_has_no_brief_checkpoint_or_instruction_change(tmp_path, monkeypatch))
