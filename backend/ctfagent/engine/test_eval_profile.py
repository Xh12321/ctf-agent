"""评测参数对齐（2026-12-24）：把"我们在用什么预算"和 muteki 的 tsec_eval_defaults 摆在一起。

只做对照与提示，**不**偷偷改默认值——预算类参数一改，A/B 比的就是预算而不是机制了。
"""
from __future__ import annotations

from types import SimpleNamespace

from backend.ctfagent.engine import eval_profile as ep


def _st(**kw) -> SimpleNamespace:
    base = {
        "benchmark_max_concurrency": 3,
        "runtime_hard_stop_sec": 4000,
        "benchmark_first_pass_dwell_sec": 4000,
        "benchmark_run_budget_sec": 21300,
        "campaign_multi_flag": True,
    }
    base.update(kw)
    return SimpleNamespace(**base)


def test_aligned_settings_have_no_diff():
    assert ep.diff(_st()) == []
    assert "对齐" in ep.render(ep.diff(_st()))
    assert ep.env_hints(_st()) == ""


def test_short_per_question_is_a_warning_with_env_hint():
    items = ep.diff(_st(runtime_hard_stop_sec=1200, benchmark_first_pass_dwell_sec=1200))
    keys = {i["key"]: i for i in items}
    assert keys["per_question_sec"]["level"] == "warn"
    assert keys["first_pass_dwell_sec"]["level"] == "warn"
    hints = ep.env_hints(_st(runtime_hard_stop_sec=1200, benchmark_first_pass_dwell_sec=1200))
    assert "CTF_AGENT_RUNTIME_HARD_STOP_SEC=4000" in hints
    assert "CTF_AGENT_BENCHMARK_FIRST_PASS_DWELL_SEC=4000" in hints


def test_too_long_is_only_informational():
    items = ep.diff(_st(runtime_hard_stop_sec=90 * 60))
    keys = {i["key"]: i for i in items}
    assert keys["per_question_sec"]["level"] == "info"
    assert "长尾题" in keys["per_question_sec"]["note"]


def test_unlimited_total_budget_is_informational():
    items = ep.diff(_st(benchmark_run_budget_sec=0))
    keys = {i["key"]: i for i in items}
    assert keys["total_budget_sec"]["level"] == "info"
    assert "靠平台墙钟终止" in keys["total_budget_sec"]["note"]


def test_campaign_off_is_a_warning():
    items = ep.diff(_st(campaign_multi_flag=False))
    keys = {i["key"]: i for i in items}
    assert keys["campaign_multi_flag"]["level"] == "warn"
    assert "CTF_AGENT_CAMPAIGN_MULTI_FLAG=true" in ep.env_hints(_st(campaign_multi_flag=False))


def test_concurrency_mismatch_is_reported():
    items = ep.diff(_st(benchmark_max_concurrency=5))
    assert any(i["key"] == "concurrency" and i["have"] == 5 for i in items)


def test_render_marks_warnings():
    text = ep.render(ep.diff(_st(runtime_hard_stop_sec=1200)))
    assert "⚠" in text and "建议调整" in text


def test_current_tolerates_broken_values():
    bad = SimpleNamespace(
        benchmark_max_concurrency="abc",
        runtime_hard_stop_sec=None,
        benchmark_first_pass_dwell_sec="",
        benchmark_run_budget_sec=None,
        campaign_multi_flag=None,
    )
    cur = ep.current(bad)
    assert isinstance(cur["concurrency"], int)
    assert isinstance(cur["total_budget_sec"], int)
    assert cur["campaign_multi_flag"] is False     # None → False（宁可按"关着"提示）
