"""P46-4 回归：有洞无旗强制收官（2026-11-29）。

复测 7 题发现：01/08/23 已拿到 RCE/注入/SSRF，却继续扫描/上传/枚举，没读 flag。
本文件锁死：
1. 有 foothold/high vuln 且 flag 未满时，prompt 必须出现「收官模式」；
2. 已有立足点时，fanout 只保留 flag-hunt；
3. 没有洞时不误触发。
"""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent.objective import flag_closure_block  # noqa: E402
from backend.ctfagent.agents.prompts import (  # noqa: E402
    ensure_live_page_reader,
    graph_has_foothold,
    build_turn_instruction,
)


def _proj(n=1):
    return {"config": {"flag_count": n, "objective": "flag", "track": "ctf"}}


def test_closure_block_on_shell():
    g = {"nodes": [{"type": "foothold", "severity": "critical"}]}
    s = flag_closure_block(_proj(1), g, 0)
    assert "收官模式" in s and "不要再做目录扫描" in s and "report_flag" in s


def test_closure_block_on_high_vuln():
    g = {"nodes": [{"type": "vuln", "severity": "high"}]}
    assert "收官模式" in flag_closure_block(_proj(1), g, 0)


def test_no_closure_without_evidence():
    g = {"nodes": [{"type": "info", "severity": "info"}]}
    assert flag_closure_block(_proj(1), g, 0) == ""
    assert flag_closure_block(_proj(1), g, 1) == ""


def test_foothold_disables_scanners():
    g = {"nodes": [{"type": "foothold"}]}
    assert graph_has_foothold(g)
    roles = ensure_live_page_reader(["web-exploit", "recon"], "flag", http=True, keep_rce=True)
    assert "flag-hunt" in roles
    # 模拟 loop 里的额外过滤
    if graph_has_foothold(g):
        roles = [r for r in roles if r == "flag-hunt"] or ["flag-hunt"]
    assert roles == ["flag-hunt"]


def test_prompt_renders_closure():
    out = build_turn_instruction(
        turn=3, target="http://h", graph_summary="", intents="",
        objective="flag", flag_closure="【收官模式 · 立即停止扫描/枚举】",
    )
    assert "收官模式" in out
