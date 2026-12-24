"""test9 审计的 6 条缺陷修复（2026-12-16）。

对照 `test9-defects.md`：

| 编号 | 缺陷 | 修法 |
|---|---|---|
| D-1 | 成功结果也计入失败签名 → 停损劝退有效路径 | `by_sig` 移进 `if kind:` |
| D-2 | 同因：连续成功把观察者请出来 | `should_observe` 的 repeat 条件要求 kinds 非空 |
| D-3 | refused/timeout 算战术失败、502/503 算环境抖动 | `_ENV_KINDS` 归 infra（我们自己的墙钟超时仍算失败） |
| D-4 | 观察者/反驳者任务无 cancel 路径 | gather 加 try/except/finally cancel |
| D-5 | 时钟行 51 字符 × 每次调用（多 block 重复贴） | 14 字符 + 只贴最后一个 text block |
| D-6 | kb 缺数据时静默 0 命中 | `missing_sources` 显式告知"查不了不是没命中" |
"""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent.agents import stoploss as S  # noqa: E402
from backend.ctfagent.agents import observer as O  # noqa: E402
from backend.ctfagent import clock as C  # noqa: E402


def _rows(text, n=6, tool="http_request"):
    return [{"type": "tool_result",
             "payload": {"tool": tool, "stdout_preview": text, "url": "http://h/x"}}
            for _ in range(n)]


# ---------------------------------------------------------------- D-1

def test_successes_are_not_counted_as_failure_signature():
    """D-1：200 OK 重复不该产出 stop_note（原来 by_sig 不分成功/失败）。"""
    sig = S.collect_signals(_rows("HTTP/1.1 200 OK welcome"))
    assert sig["repeat_count"] == 0, sig
    assert sig["kinds"] == {}
    assert S.stop_note(sig) == ""


def test_failures_still_counted():
    sig = S.collect_signals(_rows("HTTP/1.1 403 Forbidden"))
    assert sig["kinds"].get("denied") == 6
    assert sig["repeat_count"] >= 3
    assert S.stop_note(sig) != ""


# ---------------------------------------------------------------- D-2

def test_observer_not_triggered_by_healthy_repeats():
    rows = [{"tool": "http_request", "text": "200 OK", "url": "http://h/same"}
            for _ in range(8)]
    assert O.should_observe(rows) is False


def test_observer_triggered_by_failing_repeats():
    rows = [{"tool": "http_request", "text": "403 Forbidden", "url": "http://h/same"}
            for _ in range(8)]
    assert O.should_observe(rows) is True


# ---------------------------------------------------------------- D-3

def test_refused_is_environment_noise():
    sig = S.collect_signals(_rows("connection refused", tool="run_cmd"))
    assert sig["kinds"] == {}
    assert sig["infra"] == 6


def test_generic_timeout_is_environment_noise():
    sig = S.collect_signals(_rows("timed out", tool="run_cmd"))
    assert sig["kinds"] == {}, sig
    assert sig["infra"] == 6


def test_own_wall_timeout_still_a_failure():
    """我们自己 runner 掐的 `timeout after 90s` 仍算失败（说明这条路慢）。"""
    sig = S.collect_signals(_rows("timeout after 90s", tool="run_cmd"))
    assert sig["kinds"].get("timeout") == 6, sig
    assert sig["infra"] == 0


def test_502_still_infra():
    sig = S.collect_signals(_rows("502 Bad Gateway", tool="run_cmd"))
    assert sig["kinds"] == {}
    assert sig["infra"] == 6


# ---------------------------------------------------------------- D-4

def test_gather_has_cancel_fallback():
    src = (REPO / "backend/ctfagent/engine/loop.py").read_text(encoding="utf-8")
    i = src.index("_pending = [x for x in (")
    seg = src[i:i + 1200]
    assert "try:" in seg and "finally:" in seg
    assert "_t.cancel()" in seg, "gather 中断时没 cancel 观察者/反驳者/挑战者任务"
    assert "except BaseException:" in seg
    # 挂到 gather 上的每个模型任务都必须进 _pending（漏一个就会白烧 20s 配额）
    head = src[i:i + 200]
    assert "_obs_task" in head and "_rf_task" in head
    assert "_chal_task" in head, "挑战者任务没进 gather 的 _pending"


# ---------------------------------------------------------------- D-5

def test_clock_line_is_short():
    line = C.clock_line()
    assert len(line) <= 20, f"时钟行太长（{len(line)} 字符）：{line}"
    assert line.startswith("⏱ ") and line.endswith("(UTC+8)")


def test_prompt_has_the_long_explanation_once():
    src = (REPO / "backend/ctfagent/agents/prompts.py").read_text(encoding="utf-8")
    assert src.count("禁止按各资产耗时/worker 时长累计推算") >= 2
    assert "⏱ 现在(UTC+8)" not in src, "prompt 里别引用旧的 51 字符格式"


def test_mcp_multi_block_only_clock_once():
    src = (REPO / "backend/ctfagent/agents/mcp_http.py").read_text(encoding="utf-8")
    seg = src[src.index("if isinstance(content, list):"):][:700]
    assert "last_text" in seg, "多 block 时只应贴最后一个 text block"


# ---------------------------------------------------------------- D-6

def test_kb_partial_missing_sources_are_labelled(tmp_path, monkeypatch):
    from backend.ctfagent import kb
    # 只给 cards，不给 docs / wp → 应标 missing_sources
    cards = tmp_path / "playbooks" / "cards"
    cards.mkdir(parents=True)
    (cards / "x.md").write_text("# card\nsql injection", encoding="utf-8")
    monkeypatch.setattr(kb, "_kb_dirs", lambda: {
        "docs": tmp_path / "nonexistent_docs",
        "cards": cards,
    })
    monkeypatch.setattr(kb, "_wp_index", lambda: {})
    res = kb.kb_search("sql injection", kind="all", limit=3)
    assert res.get("missing_sources"), res
    assert "writeups" in res["missing_sources"]
    assert "docs" in res["missing_sources"]
    out = kb.fmt_kb_result(res)
    assert "部分数据未加载" in out
