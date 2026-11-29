"""P50 回归：ID 区间扫描零命中 → 提示扩段，而不是结案（2026-11-29）。

现场：新轮 `p_452b517088f5` 写了正确的 `scan_archive2.py`，但只扫
`300000-300600`，零命中就判定越权面是死路；赢家 300682 差 82 个号在范围外。
"""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent.agents.scanstop import scan_futility_note, sweep_gap_note  # noqa: E402


def test_gap_note_for_empty_seq_sweep():
    cmd = (
        "for id in $(seq 300000 300600); do c=$(curl -s -o /dev/null -w '%{http_code}' "
        "\"http://h/order/$id/archive\"); [ \"$c\" = 200 ] && echo \"HIT $id\"; done"
    )
    note = sweep_gap_note(cmd, "scan done\n")
    assert "枚举空转" in note
    assert "300601-301600" in note          # 提示往上扩一段
    assert "archive/receipt" in note        # 提示换同族端点
    assert "不说明没有别人的对象" in note


def test_gap_note_for_script_range_args():
    """`python3 scan_archive2.py 300000 300600` 这种也要认出来。"""
    note = sweep_gap_note("cd /tmp && python3 scan_archive2.py 300000 300600", "scan done\n")
    assert "枚举空转" in note


def test_gap_note_silent_when_hits():
    cmd = "for id in $(seq 300000 300600); do curl -s http://h/order/$id/archive; done"
    assert sweep_gap_note(cmd, "300682 -> 200") == ""


def test_gap_note_silent_for_small_range_and_non_sweep():
    assert sweep_gap_note("for i in $(seq 1 20); do echo $i; done", "") == ""
    assert sweep_gap_note("ls -la /tmp", "") == ""
    # 普通命令里两个大数（端口/时间戳）不应该误报
    assert sweep_gap_note("ping -c 1 10.0.0.1", "") == ""


def test_gap_note_dedupes_same_range():
    cmd = "for id in $(seq 100 900); do curl -s http://h/order/$id/archive; done"
    state: set = set()
    assert sweep_gap_note(cmd, "", state=state) != ""
    assert sweep_gap_note(cmd, "", state=state) == ""


def test_futility_note_still_works():
    """P47-2 的旧行为不能被这次改动带掉。"""
    cmd = "ffuf -u http://x/FUZZ -w words.txt"
    bad = "\n".join(["/a 404", "/b 404", "/c 404"] * 10)
    assert "无效扫描" in scan_futility_note(cmd, bad)
    good = "\n".join(["/a 404", "/admin 200", "/b 404"] * 10)
    assert scan_futility_note(cmd, good) == ""
