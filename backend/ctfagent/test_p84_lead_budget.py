"""P84 lead 工具预算：连续工具循环交回工人，lead 只规划与收口。

为什么值得防回归：三轮 A/B（工人数量、旁路、难题上的旁路）都指向同一个结论——
**成本大头是 lead 自己**（18k~40k 输出，占 37%~55%）。而"别下场"只写在提示词里
是不管用的（实测 lead 输出从 26k 涨到 40k）。所以要一个机械的闸：lead 每回合最多
自己执行 N 次动手类工具，超了就把剩下的交回工人。

钉五件事：
1. 默认 0 = 不限（旧行为）；
2. 超预算时**拒绝这次调用**（is_error），并给出"交给工人"的明确指令；
3. 只算动手类（run_cmd/http_request/…），读文件/记图这类不算；
4. 别的角色（worker）不受影响；
5. 每回合由 loop 清零（计数在 ctx 上）。
"""
from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent.agents import mcp_http as M  # noqa: E402

PID = "p84_lead"


def _ctx():
    return SimpleNamespace(lead_tools_used=0)


def _bind(monkeypatch, budget: int):
    from backend.ctfagent.config import settings

    monkeypatch.setattr(settings, "lead_tool_budget_per_turn", budget, raising=False)
    ctx = _ctx()
    monkeypatch.setitem(M._CTX, PID, ctx)
    return ctx


def test_unlimited_by_default(monkeypatch):
    ctx = _bind(monkeypatch, 0)
    for _ in range(20):
        assert M._lead_budget_block(PID, "lead", "run_cmd") == ""
    assert getattr(ctx, "lead_tools_used", 0) == 0


def test_budget_blocks_after_limit(monkeypatch):
    _bind(monkeypatch, 2)
    assert M._lead_budget_block(PID, "lead", "run_cmd") == ""
    assert M._lead_budget_block(PID, "lead", "http_request") == ""
    blocked = M._lead_budget_block(PID, "lead", "run_cmd")
    assert blocked and "预算" in blocked and "工人" in blocked, blocked


def test_meta_tools_do_not_count(monkeypatch):
    ctx = _bind(monkeypatch, 1)
    for _ in range(5):
        assert M._lead_budget_block(PID, "lead", "read_file") == ""
        assert M._lead_budget_block(PID, "lead", "add_node") == ""
        assert M._lead_budget_block(PID, "lead", "report_flag") == ""
    assert getattr(ctx, "lead_tools_used", 0) == 0
    assert M._lead_budget_block(PID, "lead", "run_cmd") == ""
    assert M._lead_budget_block(PID, "lead", "run_cmd") != ""


def test_workers_unaffected(monkeypatch):
    ctx = _bind(monkeypatch, 1)
    for _ in range(10):
        assert M._lead_budget_block(PID, "web-exploit", "run_cmd") == ""
        assert M._lead_budget_block(PID, "recon", "http_request") == ""
    assert getattr(ctx, "lead_tools_used", 0) == 0


def test_reset_per_turn(monkeypatch):
    ctx = _bind(monkeypatch, 1)
    assert M._lead_budget_block(PID, "lead", "run_cmd") == ""
    assert M._lead_budget_block(PID, "lead", "run_cmd") != ""
    # loop 在每回合开头清零（这里模拟）
    ctx.lead_tools_used = 0
    assert M._lead_budget_block(PID, "lead", "run_cmd") == ""
