"""同一道策略门反复拦：第 3/6/12 次起给"换面"提示（只提示，不放行）。"""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent.engine import block_streak  # noqa: E402


def test_note_silent_before_threshold():
    block_streak.reset()
    assert block_streak.note("p1", "selfdata") == ""
    assert block_streak.note("p1", "selfdata") == ""
    third = block_streak.note("p1", "selfdata")
    assert "拦了 3 次" in third


def test_note_fires_on_6_and_12_not_every_time():
    block_streak.reset()
    fired = [i for i in range(1, 14) if block_streak.note("p1", "destructive")]
    assert fired == [3, 6, 12], fired


def test_family_and_project_are_counted_separately():
    block_streak.reset()
    for _ in range(3):
        block_streak.note("p1", "selfdata")
    assert block_streak.note("p1", "sshbanner") == ""      # 另一道门，自己数
    assert block_streak.note("p2", "selfdata") == ""       # 另一个项目，自己数
    n = block_streak.counts()
    assert n["selfdata@p1"] == 3 and n["sshbanner@p1"] == 1 and n["selfdata@p2"] == 1


def test_selfdata_says_which_road_is_open():
    block_streak.reset()
    for _ in range(3):
        txt = block_streak.note("p1", "selfdata", detail="cat backend/data/x.db")
    assert "自己工作区" in txt and "只读接口" in txt
    assert "最近一次：cat backend/data/x.db" in txt
    assert "拦了 3 次" in txt and "再试第 4 次" in txt


def test_unknown_family_gets_generic_redirect():
    block_streak.reset()
    for _ in range(3):
        txt = block_streak.note("p1", "whatever")
    assert "whatever" in txt and "本地复刻" in txt


def test_note_never_blocks_or_changes_verdict():
    """提示只是字符串：没有任何"放行/降级"分支可被触发。"""
    block_streak.reset()
    for _ in range(20):
        out = block_streak.note("p1", "selfdata")
        assert isinstance(out, str)
    assert block_streak.counts()["selfdata@p1"] == 20
