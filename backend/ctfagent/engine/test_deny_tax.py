"""拒绝读数（`deny_tax`）：自家闸 vs 目标侧。"""
import pathlib

import pytest

from ctfagent.engine import deny_tax as dt

REPO = pathlib.Path(__file__).resolve().parents[3]


@pytest.fixture(autouse=True)
def _clean():
    dt.reset()
    yield
    dt.reset()


def test_our_scope_gate_is_not_counted_as_target_denial():
    """这一格要修的混淆：闸的措辞里也有"拦截"，先认我方。"""
    guard = "⛔ 拦截越界私网：10.255.255.1 不在作业范围。只打当前入口；邻题 IP/端口不是横向。"
    assert dt.classify(guard) == "guard_scope"
    target = "HTTP/1.1 403 Forbidden\naccess denied by waf"
    assert dt.classify(target) == "target_denied"


def test_confirm_and_rate_limit_are_separate_labels():
    assert dt.classify("这条命令需要确认后才会执行（needs_confirm）") == "guard_confirm"
    assert dt.classify("HTTP/1.1 429 Too Many Requests") == "target_blocked_other"
    assert dt.classify("ok，一切正常") == ""


def test_bump_counts_by_label_and_ignores_noise():
    dt.bump("p", "拦截越界私网：1.2.3.4")
    dt.bump("p", "403 Forbidden")
    dt.bump("p", "403 Forbidden")
    dt.bump("p", "正常输出，没有拒绝")
    st = dt.stats("p")
    assert st["guard_scope"] == 1 and st["target_denied"] == 2


def test_line_is_silent_when_nothing_was_denied():
    assert dt.line(["p"]) == ""
    dt.bump("p", "越界：邻题 IP 不是横向")
    line = dt.line(["p"])
    assert "自家闸 1 发" in line and "目标侧拒绝 0 发" in line


def test_stats_many_aggregates_children():
    dt.bump("parent", "越界：x")
    dt.bump("sub1", "401 Unauthorized")
    st = dt.stats_many(["parent", "sub1"])
    assert st["guard_scope"] == 1 and st["target_denied"] == 1


def test_wiring_anchor_single_entry_point():
    src = (REPO / "backend/ctfagent/agents/tools.py").read_text(encoding="utf-8")
    assert "from ..engine import deny_tax as _dt" in src
    assert "_dt.bump(ctx.project_id, _content_text(out))" in src
    bmk = (REPO / "backend/ctfagent/benchmark.py").read_text(encoding="utf-8")
    assert "from .engine.deny_tax import line as _deny_line" in bmk


def test_intranet_reach_wording_is_ours_not_theirs():
    """本地实测：打 10.255.255.1 返回的是内网可达性闸那句话（既没"越界"也没"拦截"）。"""
    text = ("只有内网线索，没有可达前置条件，不能对内网操作。先在已验证 SSRF、立足点 shell "
            "或隧道上看到该主机，再经该能力访问。")
    assert dt.classify(text) == "guard_scope"


def test_guard_wording_with_blocked_word_still_stays_ours():
    # 闸的措辞里带"拦截"时**不能**落到 target_denied（这正是本格要修的混淆）
    assert dt.classify("拦截：目标不在范围内，blocked") == "guard_scope"
