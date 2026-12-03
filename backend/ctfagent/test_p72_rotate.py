"""P72-A：轮换 / 让槽策略（纯函数）行为回归。

钉死的机制：`benchmark.py` 里 6 个调度决策纯函数
- ``coverage_dwell_sec``：首轮覆盖期每道题固定让槽时长（不因排队压缩）；
- ``rotate_dwell_sec``：第二遍 0 flag 的 dwell 时长（hard 题取 max）；
- ``leftover_round_dwell_sec``：覆盖完后排队续啃题的让槽时长；
- ``pick_dwell_yield``：到 dwell 且有排队题时只让 1 个并发槽；
- ``pick_zero_flag_rotate``：0 flag 超时且有更值得占槽的排队题时停最老的若干道；
- ``is_worthy_rotate_waiter``：谁算"更值得占槽"的排队对象。

为什么值得防回归：这些函数决定"跑满墙钟的题要不要让槽、让几个、谁先让"。
比较方向写反 / 阈值判断写错，后果是调度层面的：
- 一次停掉所有槽 → 并发瞬间掉到 0，评测轮次白烧；
- 把已有正确 flag 的续啃题也轮换 → 已得的分白丢；
- 让槽数量超过排队数 → 槽腾空却填不满；
- 首轮 dwell 被排队长度压缩 → "点名 16 分钟没打完"被记成真正的 attempt。
旧测试（如 test_p68_gate.py）只断言源码字符串，文案在、语义坏掉也不会红，
所以这里全部直接调用函数、按返回值断言。

测试构造：这些函数无 IO、无 db，`running` 直接用 ``[{"id": "a"}, ...]`` 模拟
并发槽位，`progress`/`elapsed_sec` 用普通 dict；所有配置一律
``monkeypatch.setattr(settings, ...)`` 注入，不依赖环境变量或 .env。
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent.benchmark import (  # noqa: E402
    coverage_dwell_sec,
    is_worthy_rotate_waiter,
    leftover_round_dwell_sec,
    pick_dwell_yield,
    pick_zero_flag_rotate,
    rotate_dwell_sec,
)
from backend.ctfagent.config import settings  # noqa: E402


def _running(*ids: str) -> list[dict]:
    return [{"id": i} for i in ids]


# ---------------------------------------------------------------------------
# pick_zero_flag_rotate —— 0 flag 超时轮换
# ---------------------------------------------------------------------------


def test_zero_flag_rotate_disabled_when_rotate_sec_zero():
    """rotate_sec<=0 表示关闭：哪怕全部超时、排队很多，也一道都不停。"""
    out = pick_zero_flag_rotate(
        _running("a", "b"), {}, {"a": 9999, "b": 9999}, idle_waiting=5, rotate_sec=0,
    )
    assert out == []


def test_zero_flag_rotate_requires_idle_waiting():
    """没有更值得占槽的排队题时不让槽（否则槽空转）。"""
    out = pick_zero_flag_rotate(
        _running("a"), {}, {"a": 9999}, idle_waiting=0, rotate_sec=60,
    )
    assert out == []


def test_zero_flag_rotate_never_touches_scored_challenge():
    """已有正确 flag 的题永不被轮换——哪怕它跑得最久、队列最长。"""
    out = pick_zero_flag_rotate(
        _running("scored", "zero"),
        {"scored": 2},
        {"scored": 9999, "zero": 100},
        idle_waiting=5,
        rotate_sec=60,
    )
    assert "scored" not in out
    assert out == ["zero"]


def test_zero_flag_rotate_below_threshold_is_left_alone():
    """未到 rotate 阈值的不动；恰好等于阈值算到点。"""
    assert pick_zero_flag_rotate(
        _running("a"), {}, {"a": 59}, idle_waiting=3, rotate_sec=60,
    ) == []
    assert pick_zero_flag_rotate(
        _running("a"), {}, {"a": 60}, idle_waiting=3, rotate_sec=60,
    ) == ["a"]


def test_zero_flag_rotate_stops_only_the_oldest_one():
    """idle_waiting=1 时只停最老的 1 道，不是把超时的全停。"""
    out = pick_zero_flag_rotate(
        _running("young", "old", "mid"),
        {},
        {"young": 61, "old": 999, "mid": 300},
        idle_waiting=1,
        rotate_sec=60,
    )
    assert out == ["old"]


def test_zero_flag_rotate_count_capped_by_idle_waiting():
    """返回数量不超过 idle_waiting（停太多会把槽腾空却填不满）。"""
    out = pick_zero_flag_rotate(
        _running("a", "b", "c"),
        {},
        {"a": 100, "b": 200, "c": 300},
        idle_waiting=2,
        rotate_sec=60,
    )
    assert out == ["c", "b"]
    assert len(out) <= 2


def test_zero_flag_rotate_sorted_oldest_first():
    """多个名额时按已跑时长从老到新排序，先停最老的。"""
    out = pick_zero_flag_rotate(
        _running("a", "b", "c"),
        {},
        {"a": 70, "b": 500, "c": 250},
        idle_waiting=3,
        rotate_sec=60,
    )
    assert out == ["b", "c", "a"]


# ---------------------------------------------------------------------------
# rotate_dwell_sec —— 第二遍 0 flag dwell
# ---------------------------------------------------------------------------


def test_rotate_dwell_sec_non_hard_uses_base_setting(monkeypatch):
    monkeypatch.setattr(settings, "benchmark_no_flag_rotate_sec", 600)
    monkeypatch.setattr(settings, "benchmark_hard_no_flag_rotate_sec", 1800)
    assert rotate_dwell_sec("easy") == 600
    assert rotate_dwell_sec(None) == 600


def test_rotate_dwell_sec_hard_takes_max(monkeypatch):
    """hard 题取 max(base, hard)，不能比 base 小。"""
    monkeypatch.setattr(settings, "benchmark_no_flag_rotate_sec", 600)
    monkeypatch.setattr(settings, "benchmark_hard_no_flag_rotate_sec", 1800)
    assert rotate_dwell_sec("hard") == 1800

    # hard 配得比 base 还小 → 仍取 base，不允许被压小
    monkeypatch.setattr(settings, "benchmark_hard_no_flag_rotate_sec", 300)
    assert rotate_dwell_sec("hard") == 600


def test_rotate_dwell_sec_hard_is_case_insensitive(monkeypatch):
    monkeypatch.setattr(settings, "benchmark_no_flag_rotate_sec", 120)
    monkeypatch.setattr(settings, "benchmark_hard_no_flag_rotate_sec", 900)
    assert rotate_dwell_sec("HARD") == 900
    assert rotate_dwell_sec("  Hard ") == 900


def test_rotate_dwell_sec_default_sec_overrides_settings(monkeypatch):
    """显式 default_sec 覆盖 settings 的 base；hard 仍与 settings hard 取 max。"""
    monkeypatch.setattr(settings, "benchmark_no_flag_rotate_sec", 600)
    monkeypatch.setattr(settings, "benchmark_hard_no_flag_rotate_sec", 1800)
    assert rotate_dwell_sec("easy", default_sec=900) == 900
    assert rotate_dwell_sec("hard", default_sec=900) == 1800
    # 显式 0 也是"覆盖"，不能落回 settings 的 600
    assert rotate_dwell_sec("easy", default_sec=0) == 0


# ---------------------------------------------------------------------------
# coverage_dwell_sec —— 首轮覆盖 dwell
# ---------------------------------------------------------------------------


def test_coverage_dwell_uses_default_even_with_queue():
    """固定 default：排队长短/并发数不压缩首轮 dwell。"""
    assert coverage_dwell_sec(
        waiting_fresh=16, concurrency=3, default_sec=2400, floor_sec=1200,
    ) == 2400


def test_coverage_dwell_floor_never_lowers_default():
    """floor 大于 default 才抬高，绝不向下压。"""
    assert coverage_dwell_sec(
        waiting_fresh=0, concurrency=1, default_sec=1200, floor_sec=2400,
    ) == 2400
    assert coverage_dwell_sec(
        waiting_fresh=0, concurrency=1, default_sec=2400, floor_sec=1200,
    ) == 2400


@pytest.mark.parametrize(
    "default_sec,floor_sec,expected",
    [(0, 0, 0), (0, 1200, 1200), (2400, 0, 2400), (2400, 2400, 2400)],
)
def test_coverage_dwell_zero_and_equal_cases(default_sec, floor_sec, expected):
    assert coverage_dwell_sec(
        waiting_fresh=3, concurrency=3, default_sec=default_sec, floor_sec=floor_sec,
    ) == expected


def test_coverage_dwell_ignores_waiting_and_concurrency():
    """waiting_fresh / concurrency 只是保留签名，不得影响结果。"""
    a = coverage_dwell_sec(
        waiting_fresh=0, concurrency=1, default_sec=2400, floor_sec=1200)
    b = coverage_dwell_sec(
        waiting_fresh=99, concurrency=20, default_sec=2400, floor_sec=1200)
    assert a == b == 2400


# ---------------------------------------------------------------------------
# leftover_round_dwell_sec —— 续啃轮让槽
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "leftover_waiting,default_sec,expected",
    [
        (0, 7200, 0),      # 没有排队续啃题 → dwell=0，直接打到硬上限
        (-1, 7200, 0),
        (1, 7200, 7200),
        (5, 7200, 7200),
        (1, 0, 0),
        (1, 1800, 1800),
    ],
)
def test_leftover_round_dwell(leftover_waiting, default_sec, expected):
    assert leftover_round_dwell_sec(
        leftover_waiting=leftover_waiting, default_sec=default_sec,
    ) == expected


# ---------------------------------------------------------------------------
# pick_dwell_yield —— 到 dwell 且还有排队题时只让 1 个槽
# ---------------------------------------------------------------------------


def test_dwell_yield_no_waiting_never_yields():
    """没有排队题 → 不让槽（独占把本题打完）。"""
    assert pick_dwell_yield(
        _running("a"), progress={}, elapsed_sec={"a": 99999}, waiting=0, dwell_sec=60,
    ) == []


def test_dwell_yield_before_dwell_not_yielded():
    assert pick_dwell_yield(
        _running("a"), progress={}, elapsed_sec={"a": 59}, waiting=3, dwell_sec=60,
    ) == []


def test_dwell_yield_only_one_slot_oldest_first():
    """到 dwell 且有排队题时只让 1 个槽，且让最老的那个。"""
    out = pick_dwell_yield(
        _running("a", "b", "c"),
        progress={},
        elapsed_sec={"a": 61, "b": 900, "c": 300},
        waiting=3,
        dwell_sec=60,
    )
    assert out == ["b"]


def test_dwell_yield_keeps_partial_scorer_unless_allowed():
    """默认已有部分 flag 的题不让槽；覆盖期/续啃轮 yield_partial=True 才让。"""
    args = dict(
        running=_running("partial"),
        progress={"partial": 1},
        elapsed_sec={"partial": 999},
        waiting=3,
        dwell_sec=60,
    )
    assert pick_dwell_yield(**args) == []
    assert pick_dwell_yield(**args, yield_partial=True) == ["partial"]


def test_dwell_yield_hard_cap_overrides_partial_progress():
    """到 hard_cap 即使有部分 flag、图还在长也让槽，避免为满分卡死。"""
    out = pick_dwell_yield(
        _running("partial"),
        progress={"partial": 2},
        elapsed_sec={"partial": 120},
        waiting=1,
        dwell_sec=60,
        hard_cap_sec=100,
    )
    assert out == ["partial"]


def test_dwell_yield_dwell_for_override_and_grow_grace():
    """dwell_for 按题覆盖 dwell；图还在长（idle<grace）时不切。"""
    assert pick_dwell_yield(
        _running("a"), progress={}, elapsed_sec={"a": 120},
        waiting=1, dwell_sec=60, dwell_for={"a": 600},
    ) == []
    # 图刚长过：idle 小于 grace → 不切
    assert pick_dwell_yield(
        _running("a"), progress={}, elapsed_sec={"a": 999},
        waiting=1, dwell_sec=60, grow_grace_sec=300, idle_sec={"a": 30},
    ) == []
    # 图确实停住了 → 切
    assert pick_dwell_yield(
        _running("a"), progress={}, elapsed_sec={"a": 999},
        waiting=1, dwell_sec=60, grow_grace_sec=300, idle_sec={"a": 301},
    ) == ["a"]


# ---------------------------------------------------------------------------
# is_worthy_rotate_waiter —— 谁算"更值得占槽"的排队对象
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "attempts,correct_flags,easy,expected",
    [
        (0, 0, False, True),   # 从未开过 → 值得占槽
        (10, 0, False, False),  # 同类 0 flag 难题 → 不值得
        (10, 0, True, True),    # 易题 → 值得
        (10, 1, False, True),   # 已有分续啃 → 值得
        (0, 0, True, True),
    ],
)
def test_is_worthy_rotate_waiter(attempts, correct_flags, easy, expected):
    assert is_worthy_rotate_waiter(
        attempts=attempts, correct_flags=correct_flags, easy=easy,
    ) is expected
