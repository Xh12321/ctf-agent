"""P52 回归：工人输出预算 + 多 flag 不被收旗误伤（2026-11-29）。

## 为什么加输出预算

实测（3 道题的 usage 事件）：web-exploit 171 次调用/183k 输出、recon 143 次/154k，
从者 120 次/66k —— **工人平均每次输出 ~1,050 token，是从者的两倍**，而工人干的
是执行活，不需要长推理。加「不复述/只写意图+结论」直接省生成时间。

## 为什么这里要盯多 flag

P46-4 的「有洞无旗强制收旗」曾误伤多 flag 题（run-55435：005/008 只拿到第一个），
P48 才补上「多 flag 拿到第一个后继续找」。本文件把这条语义钉死：
单 flag 才进「立即停止扫描」，多 flag 任何时候都不允许出现「立即停止扫描」。
"""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent.objective import flag_closure_block, flag_progress_line  # noqa: E402

GRAPH_HOLE = {"nodes": [{"type": "vuln", "severity": "high", "title": "SSRF"}]}


def _proj(n: int) -> dict:
    return {"config": {"flag_count": n}}


def test_worker_output_budget_in_prompt():
    src = (REPO / "backend/ctfagent/agents/prompts.py").read_text(encoding="utf-8")
    assert "输出纪律" in src
    assert "不复述已知结论" in src
    recon = src[src.index('"recon": {'):]
    recon = recon[:recon.index('"web-exploit": {')]
    assert "发现即回传" in recon


def test_single_flag_forces_closure():
    block = flag_closure_block(_proj(1), GRAPH_HOLE, 0)
    assert "立即停止扫描" in block
    assert "report_flag" in block
    # P52：SSRF 要往内层服务名/管理接口上打，而不是只探端口
    assert "服务名" in block
    assert "不是只用来探端口" in block


def test_multi_flag_never_forces_stop():
    block = flag_closure_block(_proj(2), GRAPH_HOLE, 1)
    assert "立即停止扫描" not in block
    assert "不要因为拿到第一个就停止探索" in block


def test_multi_flag_first_flag_progress_line():
    line = flag_progress_line(_proj(2), 1)
    assert "1/2" in line and "还差 1" in line


def test_no_closure_without_evidence():
    assert flag_closure_block(_proj(1), {"nodes": [{"type": "info"}]}, 0) == ""


def test_full_flags_no_closure():
    assert flag_closure_block(_proj(1), GRAPH_HOLE, 1) == ""
    assert flag_closure_block(_proj(2), GRAPH_HOLE, 2) == ""


def test_internal_net_block_keeps_multi_flag():
    """内网多 flag 的提示必须仍在：拿到第一个后继续往内层打。"""
    src = (REPO / "backend/ctfagent/agents/prompts.py").read_text(encoding="utf-8")
    assert "_internal_net_tools_block" in src
    assert "不要停" in src or "继续" in src
