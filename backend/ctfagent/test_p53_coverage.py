"""P53 回归：覆盖式分析（无领域经验时的推进方法，2026-11-30）。

平台三套结果：
- CourseCrack（1 题 9 flag）：首旗 10 分钟，之后 30+ 分钟 0 旗；同场别人 30 分钟 6 旗。
- T-Vuls IPTV：首旗 3.6 分钟，第二旗 42 分钟没有（要换一层：内网）。
- hideonbush：2/7，5 题各 40+ 分钟 0 分。

共同点：有知识卡就快（同面多旗 27 秒–3 分钟），没卡片时只会继续扫同一面。
本块补「方法」：功能清单 × 对象/角色/状态 × 通用不变式 + 最小差分 + COVERAGE.md。
"""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent.objective import coverage_block  # noqa: E402

HOLE = {"nodes": [{"type": "vuln", "severity": "high", "title": "IDOR"}]}


def _proj(n: int = 1, objective: str = "flag") -> dict:
    return {"config": {"objective": objective, "flag_count": n}}


def test_multi_flag_coverage_after_first_flag():
    block = coverage_block(_proj(9), HOLE, 1, 8)
    assert "覆盖模式" in block
    assert "功能清单" in block
    assert "对象" in block and "角色" in block and "状态" in block
    assert "COVERAGE.md" in block
    assert "差分" in block


def test_multi_flag_none_when_full():
    assert coverage_block(_proj(2), HOLE, 2, 30) == ""


def test_single_flag_no_block_early():
    assert coverage_block(_proj(1), HOLE, 0, 5) == ""


def test_single_flag_switch_face_late():
    block = coverage_block(_proj(1), HOLE, 0, 25)
    assert "换面分析" in block
    assert "COVERAGE.md" in block


def test_single_flag_switch_face_with_strong_evidence():
    block = coverage_block(_proj(1), HOLE, 0, 13)
    assert "换面分析" in block


def test_non_flag_objective_no_block():
    assert coverage_block(_proj(1, objective="redteam"), HOLE, 0, 30) == ""


def test_wiring_in_pipeline():
    src = (REPO / "backend/ctfagent/agents/prompts.py").read_text(encoding="utf-8")
    assert "{coverage}" in src
    loop = (REPO / "backend/ctfagent/engine/loop.py").read_text(encoding="utf-8")
    assert "coverage=(_coverage(" in loop
    assert "from ..objective import coverage_block" in loop


# ---- P54：反欺骗 + 内网纵深 ----

FOOTHOLD = {"nodes": [{"type": "foothold", "severity": "critical"}, {"type": "vuln", "severity": "high"}]}


def test_deception_block_on_real_stall():
    """P55：只在“图连续 N 轮没新增”时给，避免活跃探测期被“停扫描”误伤。"""
    block = coverage_block(_proj(1), {"nodes": []}, 0, 12, 3)
    assert "真实性与检测纪律" in block
    assert "两条独立通道" in block
    assert "外带" in block


def test_deception_base_without_stall():
    """P56：验证纪律常驻（轮次 ≥10、0 旗），但“停扫描/降频”只在真停滞时追加。"""
    base = coverage_block(_proj(1), {"nodes": []}, 0, 30, 0)
    assert "真实性与检测纪律" in base
    assert "停扫描" not in base
    stall = coverage_block(_proj(1), {"nodes": []}, 0, 30, 3)
    assert "停扫描" in stall


def test_deception_off_when_flag_or_flags():
    assert "真实性与检测纪律" not in coverage_block(_proj(1), {"nodes": []}, 1, 20, 5)
    assert "真实性与检测纪律" not in coverage_block(_proj(2), {"nodes": []}, 1, 20, 5)


def test_internal_pivot_block_with_foothold():
    block = coverage_block(_proj(2), FOOTHOLD, 1, 10)
    assert "内网纵深" in block
    assert "逐台找旗" in block
    assert "proxychains" in block
    assert "诊断类接口" in block


def test_internal_pivot_fires_on_high_vuln_without_foothold():
    """P55：IPTV 第一旗可能是 SSRF/文件读拿的（没有 shell 节点），也要给内网纵深。"""
    block = coverage_block(_proj(2), HOLE, 1, 10)
    assert "内网纵深" in block
    assert "运维网横向套路" in block


def test_internal_pivot_skips_plain_service_nodes():
    assert "内网纵深" not in coverage_block(_proj(2), {"nodes": [{"type": "service"}]}, 1, 10)


def test_internal_pivot_off_when_full():
    assert coverage_block(_proj(1), FOOTHOLD, 1, 10) == ""


def test_coverage_bootstrap_wired():
    """多旗题开局要强制建覆盖格子（CourseCrack 5 旗后卡住的修法）。"""
    src = (REPO / "backend/ctfagent/engine/loop.py").read_text(encoding="utf-8")
    assert "def _coverage_bootstrap(" in src
    assert "覆盖 bootstrap" in src
    assert "coverage_mark(surface" in src
