"""`multiflag_budget`：读数要准，而且**不许改跑法**（2026-12-31）。

两条都必须有：
1. 表驱动锁住"最终墙钟"与旧代码逐字等价——这条挂了就是把跑法改了；
2. 读数文案覆盖 `pinned / off / already / applied` 四种原因，`single`（不是多旗题）**不打**。

反向验证（写在这里，便于下一个人复核）：把 `plan()` 里 `if pinned: return ...` 那行删掉，
`test_pinned_keeps_clock` 必须报红；把 `line()` 里的 `"🛈 多旗预算读数："` 改一个字，
`test_line_prefix` 必须报红。
"""
from __future__ import annotations

from backend.ctfagent.engine.multiflag_budget import line, plan


# ---------------- 等价性（旧逻辑：flag_count>=3 且没钉死 且 multi>hard 才抬高）
def _old(flag_count, runtime_hard, multi, pinned):
    if flag_count >= 3 and not pinned and multi > runtime_hard:
        return multi
    return runtime_hard


def test_equivalence_table():
    cases = [
        # (旗数, 原墙钟, 放宽, 钉死)
        (1, 1200, 1800, False), (3, 1200, 1800, False), (9, 420, 1800, True),
        (9, 420, 1800, False), (9, 420, 0, False), (3, 3600, 1800, False),
        (0, 1200, 1800, False), (9, 1800, 1800, False),
    ]
    for flags, hard, multi, pinned in cases:
        got = plan(flag_count=flags, runtime_hard=hard, multiflag_sec=multi, pinned=pinned)
        assert got["final"] == _old(flags, hard, multi, pinned), (flags, hard, multi, pinned, got)


def test_pinned_keeps_clock():
    got = plan(flag_count=9, runtime_hard=420, multiflag_sec=1800, pinned=True)
    assert got == {"final": 420, "multi": 1800, "flags": 9, "reason": "pinned"}, got


def test_single_flag_says_nothing():
    p = plan(flag_count=1, runtime_hard=1200, multiflag_sec=1800, pinned=False)
    assert p["reason"] == "single" and line(p) == ""


def test_line_prefix_and_reasons():
    pinned = plan(flag_count=9, runtime_hard=420, multiflag_sec=1800, pinned=True)
    txt = line(pinned)
    assert txt.startswith("🛈 多旗预算读数："), txt
    assert "9 面旗" in txt and "7 分钟" in txt and "420 秒" in txt, txt
    assert "模板时钟钉死" in txt, txt

    off = plan(flag_count=3, runtime_hard=1200, multiflag_sec=0, pinned=False)
    assert "benchmark_multiflag_hard_stop_sec=0" in line(off)

    applied = plan(flag_count=9, runtime_hard=420, multiflag_sec=1800, pinned=False)
    assert applied["final"] == 1800 and "已按多旗放宽抬到 1800 秒" in line(applied)

    already = plan(flag_count=3, runtime_hard=3600, multiflag_sec=1800, pinned=False)
    assert already["final"] == 3600 and "原墙钟已经不比放宽值短" in line(already)
