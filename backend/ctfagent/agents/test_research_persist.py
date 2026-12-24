from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock

from backend.ctfagent.agents import research as R
from backend.ctfagent.agents import session as S
from backend.ctfagent.scope import Scope


def test_research_state_normalization_is_bounded_and_typed():
    state = R.normalize_research_state({
        "last_signature": "sig", "last_run_at": "12.5", "run_count": "2",
        "failures": "bad", "last_status": "completed",
    })
    assert state["run_count"] == 2
    assert state["failures"] == 0
    assert state["last_run_at"] == 12.5
    assert R.research_state_from_project({"config": {}})["run_count"] == 0


def test_project_agent_restores_persistent_cursor(tmp_path, monkeypatch):
    monkeypatch.setattr(S.settings, "workspaces_dir", str(tmp_path))
    project = {
        "id": "p-research-restore",
        "config": {"objective": "flag", "research_state": {
            "last_signature": "same-entry", "last_run_at": 100.0,
            "run_count": 1, "failures": 2, "last_status": "completed",
        }},
    }
    agent = S.ProjectAgent(project, Scope(targets=[]))
    assert agent._research_last_signature == "same-entry"
    assert agent._research_run_count == 1
    assert agent._research_failures == 2
    assert agent._research_last_status == "completed"


def test_two_agents_do_not_repeat_same_entry_after_restart(tmp_path, monkeypatch):
    monkeypatch.setattr(S.settings, "workspaces_dir", str(tmp_path))
    monkeypatch.setattr(S.settings, "research_cooldown_sec", 0)
    monkeypatch.setattr(S, "emit", AsyncMock())
    calls = []

    def entry(graph, *, run_count=0, **_kwargs):
        calls.append(run_count)
        return ("entry: test", "same-entry") if run_count == 0 else ("", "")

    def no_stall(*_args, **_kwargs):
        return "", ""

    monkeypatch.setattr(R, "entry_research_trigger", entry)
    monkeypatch.setattr(R, "research_trigger", no_stall)
    project = {"id": "p-research-restart", "config": {"objective": "flag"}}

    async def get_project(pid):
        assert pid == project["id"]
        return project

    async def update_config(pid, cfg):
        assert pid == project["id"]
        project["config"] = cfg

    import backend.ctfagent.projects as projects
    monkeypatch.setattr(projects, "get_project", get_project)
    monkeypatch.setattr(projects, "update_config", update_config)

    first = S.ProjectAgent(project, Scope(targets=[]))
    assert asyncio.run(first._prepare_research({})) is not None
    assert project["config"]["research_state"]["run_count"] == 1

    second = S.ProjectAgent(project, Scope(targets=[]))
    assert asyncio.run(second._prepare_research({})) is None
    # 第二次仅执行本地触发器检查，不会再次启动研究模型。
    assert calls == [0, 1]
    assert second._research_last_signature == "same-entry"
