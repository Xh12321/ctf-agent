"""P48 回归：多 flag 不被收官误伤 + 内网深入（2026-11-29）。

实测 run-55435：005/008 只拿第一个 flag，第二个没拿到。
根因：P46-4 的收官模式在多 flag 题拿到第一个后强制停止扫描，误伤了继续探索。

本文件锁死：
1. 多 flag 题拿到第一个后，提示「继续找剩余」而不是「停止扫描」；
2. 多 flag 题拿到第一个后，fanout 不只留 flag-hunt；
3. 内网提示明确「拿到第一个后不要停」。
"""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent.objective import flag_closure_block  # noqa: E402
from backend.ctfagent.agents.prompts import _internal_net_tools_block  # noqa: E402


def test_single_flag_closure_still_stops():
    g = {"nodes": [{"type": "foothold"}]}
    s = flag_closure_block({"config": {"flag_count": 1}}, g, 0)
    assert "立即停止扫描" in s


def test_multi_flag_after_first_does_not_stop():
    g = {"nodes": [{"type": "foothold"}]}
    s = flag_closure_block({"config": {"flag_count": 2}}, g, 1)
    assert "继续找剩余" in s
    assert "不要因为拿到第一个就停止" in s
    assert "立即停止扫描" not in s


def test_multi_flag_before_first_still_closure():
    g = {"nodes": [{"type": "foothold"}]}
    s = flag_closure_block({"config": {"flag_count": 2}}, g, 0)
    assert "立即停止扫描" in s


def test_internal_prompt_tells_not_stop():
    s = _internal_net_tools_block("flag", "三层内网 嵌套 SSRF")
    assert "拿到第一个 flag 后" in s
    assert "不要停" in s
