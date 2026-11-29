"""P46 回归：续跑恢复 flag 进度 + 知识注入排序（2026-11-29）。

## 背景

1. `ProjectAgent` 每轮/run 重建，`AgentContext.flags_correct` 默认 0。
   多 flag 题续跑后「已拿 1/2」会被误报成「0/2」。
2. BCTF 第 4 轮发现 7 道老轮解出的题没复现；核查发现正解 lesson 全在活跃集，
   但骨架 lesson 的分数虚高，正解被压到第 66 位。
"""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from types import SimpleNamespace

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

import backend.ctfagent.engine.loop as loop_mod  # noqa: E402
from backend.ctfagent.memory.methodology import score_methodology  # noqa: E402
from backend.ctfagent.objective import flag_progress_line  # noqa: E402


class _FakeDb:
    async def fetchone(self, _sql, _args):
        return {"n": 2}

    async def fetchall(self, _sql, _args):
        return [("flag{a}",), ("flag{b}",)]


def test_resume_restores_flag_progress(monkeypatch):
    monkeypatch.setattr(loop_mod, "db", _FakeDb())
    agent = SimpleNamespace(ctx=SimpleNamespace(flags_correct=0, flags_captured=[]))
    n = asyncio.run(loop_mod._restore_flag_progress(agent, "p_x"))
    assert n == 2
    assert agent.ctx.flags_correct == 2
    assert agent.ctx.flags_captured == ["flag{a}", "flag{b}"]
    assert "已拿 2/2" in loop_mod._flag_progress(
        {"config": {"flag_count": 2}}, agent)


def test_resume_failure_is_safe(monkeypatch):
    class BadDb:
        async def fetchone(self, *_):
            raise RuntimeError("db down")

    monkeypatch.setattr(loop_mod, "db", BadDb())
    agent = SimpleNamespace(ctx=SimpleNamespace(flags_correct=1, flags_captured=[]))
    assert asyncio.run(loop_mod._restore_flag_progress(agent, "p_x")) == 0


def test_skeleton_is_demoted_against_meat():
    sig = {"inject_surface", "sqli"}
    skeleton = {"when": ["inject_surface", "sqli", "debug_endpoint"],
                "confidence": 0.9, "idea": "", "do": []}
    meat = {"when": ["inject_surface"], "confidence": 0.7,
            "idea": "q 参数 PostgreSQL UNION 注入", "wins": 3, "do": []}
    assert score_methodology(meat, sig, strict=True) > score_methodology(skeleton, sig, strict=True)


def test_proven_meat_outranks_one_off():
    sig = {"inject_surface"}
    a = {"when": ["inject_surface"], "confidence": 0.6,
         "idea": "某路径 注入", "wins": 0}
    b = {"when": ["inject_surface"], "confidence": 0.6,
         "idea": "某路径 注入", "wins": 5}
    assert score_methodology(b, sig, strict=True) > score_methodology(a, sig, strict=True)


def test_avoid_lesson_not_penalized():
    sig = {"ssrf"}
    avoid = {"when": ["ssrf"], "confidence": 0.6, "idea": "",
             "avoid": ["ssrf"], "do": []}
    # 失败教训仍应保留并得分，不因没有 idea 被降权
    assert score_methodology(avoid, sig, strict=True) > 0


def test_flag_hunt_added_after_confirmed_vuln():
    from backend.ctfagent.agents.prompts import ensure_live_page_reader, graph_needs_rce_hunter

    roles = ensure_live_page_reader(["web-exploit", "recon"], "flag", http=True, keep_rce=True)
    assert roles[0] == "flag-hunt", f"拿到漏洞后没把夺旗工人加进来：{roles}"
    assert "web-exploit" in roles and "recon" in roles

    before = ensure_live_page_reader(["web-exploit", "recon"], "flag", http=True, keep_rce=False)
    assert "flag-hunt" not in before


def test_rce_hunter_signal_for_flag_closure():
    from backend.ctfagent.agents.prompts import graph_needs_rce_hunter

    assert graph_needs_rce_hunter({"nodes": [{"type": "vuln"}]})
    assert not graph_needs_rce_hunter({"nodes": [{"type": "foothold"}]})
    assert not graph_needs_rce_hunter({"nodes": []})


def test_graph_stack_text_improves_exact_match():
    """真实事故：图上写 PostgreSQL 时，Postgres 正解要压过通用 SQL/骨架。"""
    from backend.ctfagent.memory.methodology import graph_methodology_signals

    graph = {"nodes": [
        {"title": "/api/search q 参数 PostgreSQL UNION 注入 双 WAF", "tags": ["sql"]},
    ]}
    sig = graph_methodology_signals(graph)
    assert "postgres" in sig or "postgresql" in sig
    exact = {"when": ["inject_surface"], "confidence": 0.7,
             "idea": "某路径 q 参数 PostgreSQL UNION 注入", "wins": 3}
    generic = {"when": ["inject_surface", "sqli"], "confidence": 0.9,
               "idea": "某路径 q 参数 SQL 注入", "wins": 0}
    assert score_methodology(exact, sig, strict=True) > score_methodology(generic, sig, strict=True)
