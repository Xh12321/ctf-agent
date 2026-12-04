"""P87-2 多旗调度增强（借 rui-ctf-agent）。

rui 的两处做法：
1. `rank_key = (难度, flag_count 多者优先, -分值, 题号)` —— 多旗题优先排；
2. 协调者没方向时，兜底派活的**第一条**是"剩余旗（还差 N 面，再拿至少一面）"。

我们：拿到第一面之后，把"本回合第一优先：剩余旗"直接写进回合指令，
并在补槽排序里让多旗题在同档内优先。
"""
from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent.benchmark import schedule_fill_ids  # noqa: E402


def _sub(sid: str, code: str, fc: int, score: int, focus_rank: int = 1):
    return {"id": sid, "unique_code": code, "focus_rank": focus_rank,
            "total_score": score, "config": {"flag_count": fc}}


def test_multiflag_first_within_same_tier():
    pool = [_sub("s1", "a-01", 1, 500), _sub("s2", "b-01", 4, 1200), _sub("s3", "a-02", 1, 500)]
    ids = schedule_fill_ids(
        pool, started=set(), running=set(), attempts={}, progress={},
        scores=None, any_fresh=False, real_attempts={},
    )
    assert ids[0] == "s2", ids


def test_fresh_still_wins_over_multiflag():
    """从未 launch 的题优先：多旗题不能把没开过的题挤掉。"""
    pool = [_sub("s1", "a-01", 1, 100), _sub("s2", "b-01", 4, 1200)]
    ids = schedule_fill_ids(
        pool, started=set(), running=set(), attempts={}, progress={},
        scores=None, any_fresh=True, real_attempts={},
    )
    assert ids[0] == "s1", ids


def test_remaining_flag_note_prefix():
    from backend.ctfagent.engine.loop import _flag_progress

    agent = SimpleNamespace(ctx=SimpleNamespace(flags_correct=2))
    proj = {"config": {"flag_count": 6, "benchmark": {"matched_flag_index": "1,2"}}}
    line = _flag_progress(proj, agent)
    assert line.startswith("【本回合第一优先：剩余旗（还差 4 面）】"), line
    assert "还差 4 个" in line


def test_no_prefix_when_no_flag_yet():
    from backend.ctfagent.engine.loop import _flag_progress

    agent = SimpleNamespace(ctx=SimpleNamespace(flags_correct=0))
    line = _flag_progress({"config": {"flag_count": 4}}, agent)
    assert "第一优先" not in line
