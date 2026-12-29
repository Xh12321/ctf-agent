"""零动作回合的刹车（2026-12-24）：想了一整回合、什么都没干，下一回合必须动手。

## 素材（T-Vuls 96 份日志实测）

23 个会话**一条工具都没调**，合计 121,390 out tok（占全部输出的 13.7%）。最大那个
（会话 6051498）单回合 `thinking` 61,898 字 / 18,476 out tok，可见正文只有 1,204 字，
`stop_reason=stop`，然后关闭原因 `compacted`。

## 为什么原先拦不住

`engine/antispin.py` 的 `detect_spin` 要求「最近 N 轮没有 tool 事件」且 ≥4 轮无进展。
但零动作回合**在事件流里是隐形的**：没跑工具就没有 tool 事件，下一回合读到的
`_recent_events_rows` 和上一回合一模一样 —— 于是 `tail_no_tool` 永远数不到那几轮，
刹车永远不响（96 份日志里 `⚠ 空转` / `⚠ 自造观测` 计数都是 0）。

## 本文件锁死

1. 每回合收口落一条 `turn_stat`（`tool_uses` / `secs` / `text_chars`）；
2. 只有「0 个动作 **且** 耗时 ≥ 120s」才算死回合 —— 短回合没动作不算（可能是必要的一句澄清）；
3. 连续 ≥2 个死回合话术升级：**不许再写报告**，第一条消息必须是工具调用；
4. `_recent_events_rows` 是 ts DESC（最新在前），检测默认按这个顺序读。
"""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from backend.ctfagent.engine.antispin import (      # noqa: E402
    anti_spin_block, detect_dead_turn,
)


def _stat(tool_uses=0, secs=300.0, newest_first=True, n=1) -> list[dict]:
    rows = [{"type": "turn_stat", "payload": {"tool_uses": tool_uses, "secs": secs,
                                              "text_chars": 1200}} for _ in range(n)]
    return rows if newest_first else list(reversed(rows))


def test_one_long_dead_turn_is_detected():
    hit = detect_dead_turn(_stat(tool_uses=0, secs=240))
    assert hit and hit["kind"] == "dead_turn" and hit["turns"] == 1
    assert hit["secs"] == 240


def test_short_dead_turn_is_not_a_dead_turn():
    assert detect_dead_turn(_stat(tool_uses=0, secs=20)) is None


def test_turn_with_tool_calls_is_never_dead():
    assert detect_dead_turn(_stat(tool_uses=7, secs=900)) is None


def test_consecutive_dead_turns_accumulate_and_stop_at_a_live_one():
    rows = _stat(tool_uses=0, secs=180, n=2) + _stat(tool_uses=3, secs=600)
    hit = detect_dead_turn(rows)                 # 最新在前：两条死回合，然后是一条干活回合
    assert hit["turns"] == 2 and hit["secs"] == 360


def test_chronological_order_can_be_opted_in():
    # 时间顺序：先干活回合，后死回合。按"最新在前"读会把干活回合当成最新 → 不该命中。
    rows = _stat(tool_uses=5, secs=600) + _stat(tool_uses=0, secs=180)
    assert detect_dead_turn(rows) is None
    assert detect_dead_turn(rows, newest_first=False)["turns"] == 1


def test_block_says_dont_write_a_report_after_two_dead_turns():
    block = anti_spin_block(_stat(tool_uses=0, secs=200, n=2))
    assert "连续 2 个回合只有思考" in block
    assert "不许再写报告" in block


def test_block_for_a_single_dead_turn_is_short_and_actionable():
    block = anti_spin_block(_stat(tool_uses=0, secs=150))
    assert "0 个动作" in block and "≤ 120 字" in block
    assert "不许再写报告" not in block


def test_no_turn_stat_means_no_noise():
    assert anti_spin_block([{"type": "log", "payload": {"message": "x"}}]) == ""
    assert anti_spin_block([]) == ""


def test_loop_emits_turn_stat_after_every_guarded_turn():
    src = (REPO / "backend/ctfagent/engine/loop.py").read_text(encoding="utf-8")
    assert '"turn_stat"' in src
    i = src.index('"turn_stat"')
    head = src[max(0, i - 900):i]
    assert "_run_turn_guarded" in head            # 落点紧跟回合调用
    assert "time.monotonic() - _turn_t0" in head  # 耗时是真量的，不是估的


def test_turn_stat_carries_whether_the_turn_was_cut():
    """被墙钟砍断 vs 模型自己收尾，必须能分开：30/96 个会话以 timeout 关，占 70% 时间。"""
    src = (REPO / "backend/ctfagent/engine/loop.py").read_text(encoding="utf-8")
    i = src.index('"turn_stat"')
    block = src[i:i + 900]
    for key in ('"forced_close"', '"error"', '"goal_reached"'):
        assert key in block, key


def test_cut_turn_is_not_a_dead_turn():
    """被墙钟砍断的回合工具数是 -1（未知），不能算成"只思考没动作"。"""
    rows = [{"type": "turn_stat", "payload": {"tool_uses": -1, "secs": 420, "forced_close": True}}]
    assert detect_dead_turn(rows) is None
    # 而被砍的标记本身要被 tail_resume 用上 —— 那边由 test_tail_resume 锁着
