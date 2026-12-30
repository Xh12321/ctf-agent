"""工作区状态丢失 = 很可能的实例重建：读过的东西不见了才报警，新路径不报。

出处（CourseCrack 第二轮）：中段实例重建 → `evidence/*.txt` 全部变成"⛔ 不是文件"，
而 handoff 里还写着"两个值仍被平台识别"；模型为此花了十几分钟对账。
"""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO))

from backend.ctfagent.engine import state_loss as sl  # noqa: E402


def test_never_read_before_is_not_a_signal():
    sl.reset()
    assert sl.observe("p1", "evidence/x.txt", exists=False, now=1000.0) == ""
    assert sl.lost_paths("p1") == []


def test_read_then_missing_fires_the_banner():
    sl.reset()
    assert sl.observe("p1", "evidence/x.txt", exists=True, now=1000.0) == ""
    banner = sl.observe("p1", "evidence/x.txt", exists=False, now=1200.0)
    assert "工作区状态丢了" in banner
    assert "stale" in banner and "重取入口指纹" in banner
    assert "不要在新箱上直接复交旧值" in banner
    assert sl.lost_paths("p1") == ["evidence/x.txt"]


def test_banner_is_debounced_but_count_keeps_growing():
    sl.reset()
    for name in ("a.txt", "b.txt", "c.txt"):
        sl.observe("p1", name, exists=True, now=1000.0)
    first = sl.observe("p1", "a.txt", exists=False, now=1100.0)
    assert "本局已丢 1 个文件" in first
    assert sl.observe("p1", "b.txt", exists=False, now=1110.0) == ""      # 去抖
    later = 1100.0 + sl.GAP_SEC + 1
    again = sl.observe("p1", "c.txt", exists=False, now=later)
    assert "本局已丢 3 个文件" in again


def test_reading_again_after_loss_does_not_clear_the_record():
    sl.reset()
    sl.observe("p1", "a.txt", exists=True, now=1000.0)
    sl.observe("p1", "a.txt", exists=False, now=1100.0)
    sl.observe("p1", "a.txt", exists=True, now=1200.0)
    assert sl.lost_paths("p1") == ["a.txt"]      # 记账只增，供收工时体检


def test_projects_are_isolated():
    sl.reset()
    sl.observe("p1", "a.txt", exists=True, now=1000.0)
    assert sl.observe("p2", "a.txt", exists=False, now=1000.0) == ""


def test_read_file_wires_both_directions():
    src = (REPO / "backend/ctfagent/agents/tools.py").read_text(encoding="utf-8")
    i = src.index("from ..engine import state_loss as _sl")
    assert "exists=False" in src[i:i + 300]
    assert "⛔ 不是文件" in src[i - 400:i + 400]
    j = src.index("from ..engine import state_loss as _sl2")
    assert "exists=True" in src[j:j + 200]
