"""观察者节流：别让"旁路监督"变成第二支主队（少问一次，不是不问）。"""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO))

from backend.ctfagent.engine import observer_budget as ob  # noqa: E402


def test_first_call_allowed_then_cooling_down():
    ob.reset()
    assert ob.allow("p1", now=1000.0) is True
    ob.note("p1", verdict="loop", advice="换个入口", now=1000.0)
    assert ob.allow("p1", now=1000.0 + 30) is False
    assert ob.allow("p1", now=1000.0 + ob.MIN_GAP + 1) is True


def test_hourly_cap_is_enforced_per_project():
    ob.reset()
    t = 5000.0
    for i in range(ob.MAX_PER_HOUR):
        assert ob.allow("p1", now=t + i * (ob.MIN_GAP + 1)) is True
        ob.note("p1", verdict="stuck", advice=f"a{i}", now=t + i * (ob.MIN_GAP + 1))
    assert ob.allow("p1", now=t + ob.MAX_PER_HOUR * (ob.MIN_GAP + 1)) is False
    # 别的项目不受影响
    assert ob.allow("p2", now=t + ob.MAX_PER_HOUR * (ob.MIN_GAP + 1)) is True


def test_window_slides_after_an_hour():
    ob.reset()
    t = 9000.0
    for i in range(ob.MAX_PER_HOUR):
        ob.note("p1", verdict="loop", advice="x", now=t + i * (ob.MIN_GAP + 1))
    later = t + ob.WINDOW + 10
    assert ob.allow("p1", now=later) is True


def test_same_advice_is_not_asked_twice_within_gap():
    ob.reset()
    ob.note("p1", verdict="loop", advice="别再扫同一段端口", now=1000.0)
    assert ob.same_advice("p1", "别再扫同一段端口", now=1000.0 + 60) is True
    assert ob.same_advice("p1", "别再扫同一段端口",
                          now=1000.0 + ob.SAME_ADVICE_GAP + 1) is False
    assert ob.same_advice("p1", "另一句话", now=1000.0 + 60) is False


def test_unknown_project_is_not_throttled():
    ob.reset()
    assert ob.allow("", now=1000.0) is True
    assert ob.same_advice("", "x") is False
    ob.note("", verdict="ok", advice="")     # 不该抛


def test_stats_shows_counts_and_idle_time():
    ob.reset()
    ob.note("p1", verdict="drift", advice="a", now=1000.0)
    ob.note("p1", verdict="drift", advice="b", now=1200.0)
    st = ob.stats()
    assert st["p1"]["calls_1h"] >= 0 and st["p1"]["since_last"] is not None


def test_wiring_checks_budget_before_asking_the_model():
    src = (REPO / "backend/ctfagent/engine/loop.py").read_text(encoding="utf-8")
    i = src.index("if _obs_gate and _obs_allow:")
    assert "observer_budget" in src[:i]
    assert "note(project_id" in src[i:]
