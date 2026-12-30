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


def test_reason_says_why_and_with_numbers():
    """真跑复核靠这句 log：必须带数字，不能只说「按额度跳过」。"""
    ob.reset()
    ok, why = ob.reason("p1", now=1000.0)
    assert ok is True and "第 1 次" in why
    ob.note("p1", verdict="loop", advice="换个入口", now=1000.0)
    ok, why = ob.reason("p1", now=1030.0)
    assert ok is False and "30 秒" in why and "120 秒" in why


def test_reason_names_the_hourly_cap_when_hit():
    ob.reset()
    t = 20000.0
    for i in range(ob.MAX_PER_HOUR):
        ob.note("p1", verdict="loop", advice=f"a{i}", now=t + i * (ob.MIN_GAP + 1))
    ok, why = ob.reason("p1", now=t + ob.MAX_PER_HOUR * (ob.MIN_GAP + 1))
    assert ok is False and f"{ob.MAX_PER_HOUR} 次" in why


def test_allow_and_reason_always_agree():
    ob.reset()
    for now in (0.0, 10.0, 500.0, 5000.0):
        assert ob.allow("p1", now=now) == ob.reason("p1", now=now)[0]
        ob.note("p1", verdict="loop", advice="x", now=now)


def test_note_counts_repeats_of_the_same_advice():
    ob.reset()
    assert ob.note("p1", verdict="loop", advice="别再扫同一段端口", now=1000.0) == 1
    assert ob.note("p1", verdict="loop", advice="别再扫同一段端口", now=1100.0) == 2
    assert ob.note("p1", verdict="loop", advice="别再扫同一段端口", now=1200.0) == 3
    # 换了建议 → 重新算第一次
    assert ob.note("p1", verdict="drift", advice="换个入口", now=1300.0) == 1
    # 空建议不计数，也不打乱上一条
    assert ob.note("p1", verdict="ok", advice="", now=1400.0) == 0
    assert ob.note("p1", verdict="loop", advice="换个入口", now=1500.0) == 2


def test_repeats_reset_after_the_gap():
    ob.reset()
    ob.note("p1", verdict="loop", advice="同一句", now=1000.0)
    assert ob.note("p1", verdict="loop", advice="同一句",
                   now=1000.0 + ob.SAME_ADVICE_GAP + 1) == 1


def test_loop_logs_reason_and_escalates_on_repeats():
    src = (REPO / "backend/ctfagent/engine/loop.py").read_text(encoding="utf-8")
    assert "_obs_allow, _obs_why = _ob.reason(project_id)" in src
    assert "本次按额度跳过（{_obs_why}）" in src
    i = src.index("if _obs_rep >= 2 and _observer_text:")
    assert "收工交旗" in src[i:i + 400]


def test_skipped_is_not_reported_as_a_failure():
    """本地靶场实测：200 秒里刷了上百条「观察者：调用失败/超时」，而观察者一次都没被请。

    不区分"没请"和"请了但挂了"，复盘就会把"按规则/按额度跳过"读成"观察者一直挂"，
    于是去修一个根本不存在的故障。
    """
    src = (REPO / "backend/ctfagent/engine/loop.py").read_text(encoding="utf-8")
    assert "_obs_asked = False" in src
    assert "_obs_asked = True" in src
    i = src.index('if _obs_res is None:')
    block = src[i:i + 400]
    assert '"观察者：调用失败/超时（不影响流程）" if _obs_asked' in block
    assert "本回合没请（门槛/额度未放行）" in block
