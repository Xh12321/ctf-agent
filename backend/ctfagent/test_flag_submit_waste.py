"""消除无谓交旗浪费：重复提交、跨题串旗、占位假旗。

2026-12-09 平台实测（3 题 7 旗）浪费点：
1. 16 条 flag 事件里 7 条是 duplicate；`flag{23b5cd40-...}` 一个值被提交 4 次；
2. pace-26 把 pace-24 的真旗交上去被判错（跨题串味，扣一次错旗）；
3. `flag{missing_flag_txt}` 这种占位串被自动扫到就交，判错。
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
from backend.ctfagent.exec.guard import Guard  # noqa: E402
from backend.ctfagent.scope import Scope  # noqa: E402


def _ctx(pid: str = "p-waste") -> AgentContext:
    sc = Scope(targets=["10.0.0.5"], mode="strict")
    ctx = AgentContext(
        project_id=pid,
        workspace_dir=f"/tmp/{pid}-ws",
        loot_dir=f"/tmp/{pid}-loot",
        scope=sc,
        guard=Guard(sc),
    )
    ctx.project = {"id": pid, "config": {"benchmark": {"unique_code": "mk-1"}}}
    ctx.objective = "flag"
    ctx.benchmark = {"unique_code": "mk-1"}
    return ctx


def test_placeholder_flag_is_not_auto_submitted() -> None:
    """占位/示例旗值不自动提交（模型手工 report_flag 仍允许）。"""
    for v in (
        "flag{missing_flag_txt}",
        "flag{example}",
        "flag{placeholder}",
        "flag{dummy}",
        "flag{changeme}",
    ):
        assert T._is_placeholder_flag(v), v
    # 真实旗不能被误杀
    for v in (
        "flag{d55f48bc-a63e-4bc5-acd3-cb38f3fc12ce}",
        "flag{23b5cd40-b696-41fd-b3f3-434b66d140e2}",
        "flag{abc123}",
    ):
        assert not T._is_placeholder_flag(v), v


def test_placeholder_not_in_auto_candidates() -> None:
    out = T._auto_flag_candidates(
        "正文 flag{missing_flag_txt} 和真旗 flag{23b5cd40-b696-41fd-b3f3-434b66d140e2}"
    )
    assert "flag{missing_flag_txt}" not in out
    assert "flag{23b5cd40-b696-41fd-b3f3-434b66d140e2}" in out


def test_accepted_flag_is_shared_across_projects() -> None:
    """平台已接受的旗进共享集合后，别的题扫到它必须跳过。"""
    T._ACCEPTED_FLAG_VALUES.clear()
    value = "flag{shared-across-projects-0001}"
    try:
        T._remember_accepted_flag(value)
        assert value in T._accepted_flag_values()
        assert asyncio.run(T._flag_accepted_elsewhere(value)) is True
    finally:
        T._ACCEPTED_FLAG_VALUES.clear()


def test_auto_submit_skips_flag_accepted_in_another_project(monkeypatch) -> None:
    """跨题串味护栏：别题已接受的旗，本题不自动交。"""
    T._ACCEPTED_FLAG_VALUES.clear()
    value = "flag{cross-task-guard-0002}"
    T._remember_accepted_flag(value)
    ctx = _ctx("p-cross")
    submitted: list[str] = []

    async def submitter(args):
        submitted.append(str(args.get("flag") or ""))
        return {"content": [{"type": "text", "text": "已提交"}]}

    try:
        out = asyncio.run(
            T._auto_submit_flags(ctx, submitter, f"抓到 {value}")
        )
    finally:
        T._ACCEPTED_FLAG_VALUES.clear()

    assert submitted == [], f"别题已接受的旗不应被重交：{submitted}"
    assert "跨题串味" in out


def test_auto_submit_does_not_resubmit_same_flag_twice(monkeypatch) -> None:
    """同一题里同一个旗值只自动交一次。"""
    T._ACCEPTED_FLAG_VALUES.clear()
    value = "flag{once-only-0003}"
    ctx = _ctx("p-once")
    submitted: list[str] = []

    async def submitter(args):
        submitted.append(str(args.get("flag") or ""))
        return {"content": [{"type": "text", "text": "已提交"}]}

    try:
        asyncio.run(T._auto_submit_flags(ctx, submitter, f"抓到 {value}"))
        asyncio.run(T._auto_submit_flags(ctx, submitter, f"又抓到 {value}"))
    finally:
        T._ACCEPTED_FLAG_VALUES.clear()

    assert submitted == [value], submitted
