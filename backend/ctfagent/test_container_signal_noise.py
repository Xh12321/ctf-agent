"""容器掉线告警的两个误报源（2026-12-25 实测报告回归）。

首跑实测暴露的问题（报告 §5）：

> autopilot 对全部 30 道题（包括从未 start 的题）都打印了
> 「平台容器 pace-XX 连续 2 次非运行状态，建议确认后重开」

根因有两个，第二个比报告里说的更严重：

1. **从未启动过的题**也会累计"连续非运行" —— 平台当然回 `stopped`，那不是异常；
2. **健康运行的题**也被判成非运行 —— 因为 `available`（接入文档 §5.1：已就绪、可访问）
   不在"开着"集合里，而平台**从不返回** `running`。于是每道真在跑的题连看两次就被
   建议重开，真出事的那道反而淹没在 30 条误报里。

误报的代价不是吵：这个建议是让人/agent 去 close+start 的，对着好容器重开等于丢状态。
"""
from __future__ import annotations

from backend.ctfagent.platform_stability import (
    CONTAINER_RUNNING_STATES,
    container_is_open,
    observe_container,
    observe_container_config,
)


def test_available_counts_as_open():
    """文档语义：available = 已就绪可访问。平台没有 running 这个值。"""
    assert "available" in CONTAINER_RUNNING_STATES
    for st in ("available", "running"):
        assert container_is_open(st) is True
    for st in ("pending", "stopped", "stop_pending", ""):
        assert container_is_open(st) is False


def test_never_started_question_never_gets_a_reopen_suggestion():
    """没 start 过的题：观测一百次也不该建议重开。"""
    cfg = {"benchmark": {"unique_code": "pace-05"}}
    for i in range(5):
        cfg, rep = observe_container_config(cfg, "stopped", expect_running=False)
        assert rep["new_reopen_suggestion"] is False
        assert rep["observation"] == "not_tracked"
        assert rep["unhealthy_streak"] == 0, f"第 {i + 1} 次观测累计了 streak"


def test_completed_question_closure_is_not_an_incident():
    """已通关、我们自己 close 掉的题回 stopped 是正常收尾。"""
    state = {"stable_status": "available", "unhealthy_streak": 0}
    for _ in range(3):
        state, rep = observe_container(state, "stopped", expect_running=False)
        assert rep["reopen_suggested"] is False


def test_running_to_available_is_healthy_not_a_death():
    """曾经的误报：running → available 被判"掉线"。现在它是正常状态刷新。"""
    state = {"stable_status": "running", "unhealthy_streak": 0}
    state, rep = observe_container(state, "available")
    assert rep["observation"] == "healthy"
    assert rep["reopen_suggested"] is False
    assert state["stable_status"] == "available"


def test_real_death_still_warns_after_two_observations():
    """真掉线必须仍然报警：本地见过 available，平台连续两次回 stopped。"""
    state = {"stable_status": "available", "unhealthy_streak": 0}
    state, rep = observe_container(state, "stopped", expect_running=True)
    assert rep["new_reopen_suggestion"] is False   # 单次异常不报
    state, rep = observe_container(state, "stopped", expect_running=True)
    assert rep["new_reopen_suggestion"] is True    # 连续两次才报
    # 恢复即清零
    state, rep = observe_container(state, "available", expect_running=True)
    assert rep["recovered"] is True and state["unhealthy_streak"] == 0


def test_expect_running_without_prior_open_state_does_not_warn():
    """刚提交 start（还没见过一次"开着"）时，pending/stopped 都可能是正常的。"""
    state = {"stable_status": "", "unhealthy_streak": 0}
    for _ in range(3):
        state, rep = observe_container(state, "pending", expect_running=True)
        assert rep["reopen_suggested"] is False


def test_config_wrapper_is_pure_and_forwards_expect_running():
    cfg = {"benchmark": {"unique_code": "x"}, "container_stability": {"stable_status": "available"}}
    snapshot = {"benchmark": dict(cfg["benchmark"]),
                "container_stability": dict(cfg["container_stability"])}
    out, rep = observe_container_config(cfg, "stopped", expect_running=False)
    assert cfg == snapshot, "观测不能改入参"
    assert out["container_reopen_suggested"] is False
    assert rep["observation"] == "not_tracked"
