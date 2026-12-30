"""遍末重排的量尺（engine/pass_replan.py）：先只看、不排。

依据 T-Vuls 那轮「遍间只回两道题」：8 道 0 旗的题只跑了一遍。这一版只打点，不动顺序。
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO))

from backend.ctfagent.engine import pass_replan as pr  # noqa: E402


@pytest.fixture(autouse=True)
def _clean():
    pr.reset()
    yield
    pr.reset()


def _row(pid, flags=0, attempts=1, elapsed=None):
    return {"id": pid, "flags": flags, "attempts": attempts, "elapsed_sec": elapsed}


def test_classify_counts_three_kinds():
    rows = [
        _row("a", flags=0, attempts=1, elapsed=10.0),    # 0 旗 + 预算用得少
        _row("b", flags=2, attempts=1, elapsed=900.0),   # 都不是
        _row("c", flags=0, attempts=0, elapsed=0.0),     # 0 旗 + 从没跑过 + 预算少
    ]
    info = pr.classify(rows, budget_sec=1200)
    assert info["total"] == 3
    assert info["zero"] == ["a", "c"]
    assert info["never_run"] == ["c"]
    assert info["low_budget"] == ["a", "c"]


def test_unknown_elapsed_is_not_low_budget():
    """没有 hunt 时钟的老题：'不知道'不能当成'用得少'。"""
    info = pr.classify([_row("a", flags=0, elapsed=None)], budget_sec=1200)
    assert info["low_budget"] == []
    assert info["zero"] == ["a"]


def test_zero_budget_never_marks_low():
    info = pr.classify([_row("a", elapsed=0.1)], budget_sec=0)
    assert info["low_budget"] == []


def test_threshold_is_strictly_below_thirty_percent():
    rows = [_row("a", elapsed=359.0), _row("b", elapsed=360.0)]
    info = pr.classify(rows, budget_sec=1200)
    assert info["low_budget"] == ["a"]


def test_line_text_and_empty_pool():
    rows = [_row("a", flags=0, attempts=0, elapsed=5.0), _row("b", flags=1, elapsed=800.0)]
    line = pr.candidates_line(rows, budget_sec=1200)
    assert line == "🛈 本遍候选：2 道（0 旗 1 道、本遍预算用 <30% 1 道、从没跑过 1 道）"
    assert pr.candidates_line([], budget_sec=1200) == ""
    assert pr.candidates_line(None) == ""


def test_junk_rows_do_not_crash():
    rows = [None, "x", {"id": "a", "flags": "bad", "attempts": None, "elapsed_sec": "???"}]
    line = pr.candidates_line(rows, budget_sec=1200)
    assert "1 道" in line              # 只有带 id 的那条算数


def test_note_dedupes_identical_lines():
    assert pr.note("p1", "line-a") is True
    assert pr.note("p1", "line-a") is False
    assert pr.note("p1", "line-b") is True
    assert pr.note("p2", "line-a") is True      # 分项目
    assert pr.note("p1", "") is False


def test_wired_into_the_fill_loop():
    src = (REPO / "backend/ctfagent/benchmark.py").read_text(encoding="utf-8")
    assert "from .engine.pass_replan import candidates_line" in src
    i = src.index("from .engine.pass_replan import candidates_line")
    assert "candidates_line(" in src[i:i + 1200]
    # 位置要求：打点必须在"候选池算完"之后、`slots <= 0` 早退**之前** ——
    # 否则槽一满就永远看不到读数（这条是本地 e2e 第一次跑就打回来才改的）。
    assert src.rindex("by_id = {s[\"id\"]: s for s in candidates}", 0, i) > 0
    assert src.index("if slots <= 0:", i) > i
