"""回合预算：只说"还剩多少秒 + 时序动作怎么排"，不猜题目。"""
from __future__ import annotations

from pathlib import Path

from ctfagent.engine import turn_window as tw

REPO = Path(__file__).resolve().parents[3]


def test_no_wall_clock_means_silence():
    assert tw.note(0) == ""
    assert tw.note(-1) == ""
    assert tw.note(None) == ""


def test_note_states_budget_and_the_window_rule():
    text = tw.note(600)
    assert "600 秒" in text
    assert "墙钟" in text and "一次做完" in text and "离线准备" in text


def test_parse_need_reads_explicit_timeouts_only():
    assert tw.parse_need("timeout 60 nc -u 10.0.0.5 5353") == 60
    assert tw.parse_need("nmap -w 3 10.0.0.5") == 3
    assert tw.parse_need("curl --max-time 120 http://10.0.0.5/") == 120
    assert tw.parse_need("python3 x.py --timeout 45") == 45
    assert tw.parse_need("sleep 90 && echo hi") == 90


def test_parse_need_takes_the_longest_when_several():
    assert tw.parse_need("sleep 5; timeout 45 curl --max-time 120 http://x/") == 120


def test_parse_need_is_none_without_explicit_numbers():
    assert tw.parse_need("ls -la") is None
    assert tw.parse_need("ssh player@10.0.0.5 id") is None
    assert tw.parse_need("") is None


def test_fit_verdicts():
    assert tw.fit(None, 600) == "unknown"
    assert tw.fit(60, None) == "unknown"
    assert tw.fit(60, 600) == "ok"
    assert tw.fit(60, 64) == "short"      # 60 + 5 > 64：连余量都不够
    assert tw.fit(60, 70) == "tight"      # 塞得下但没有余量（60*1.2+5=77 > 70）
    assert tw.fit(60, 200) == "ok"        # 77 ≤ 200
    assert tw.fit(160, 190) == "tight"    # 160*1.2+5=197 > 190
    assert tw.fit(60, 0) == "short"


def test_wiring_puts_the_budget_note_into_every_guarded_turn():
    src = (REPO / "backend/ctfagent/engine/loop.py").read_text(encoding="utf-8")
    i = src.index("async def _run_turn_guarded")
    # 窗口到 create_task 那行为止（原来写死 2600 字符，回合边界一加东西就滑出去）
    j = src.index("task = asyncio.create_task(agent.run_turn(", i)
    block = src[i:j + 80]
    assert "turn_window.note(timeout)" in block
    assert 'instruction = f"{_budget_note}' in block
    # 这条提示也要进"回合中提示"那行（否则下回合才报，读起来像串行）
    assert '_ht_b.line_side([("turn-budget"' in block
    # 必须在 create_task 之前拼好，否则模型看不到
    assert block.index("_budget_note") < block.index("asyncio.create_task")


def test_should_warn_only_when_need_reaches_the_turn_cap():
    assert tw.should_warn(60, 0) is False          # 没有回合上限（不限时）
    assert tw.should_warn(None, 600) is False
    assert tw.should_warn(60, 600) is False
    assert tw.should_warn(540, 600) is True        # ≥ 90%
    assert tw.should_warn(600, 600) is True


def test_wiring_logs_window_magnitude_once_per_command_shape():
    src = (REPO / "backend/ctfagent/agents/tools.py").read_text(encoding="utf-8")
    assert "_WINDOW_WARNED: set[tuple[str, int, int]] = set()" in src
    i = src.index("窗口量级（2026-12-30）")
    block = src[i:i + 1200]
    assert "turn_window" in block and "should_warn" in block
    assert "_WINDOW_WARNED.add(_wkey)" in block
