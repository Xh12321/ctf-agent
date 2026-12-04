"""P87 多旗调度：借 rui-ctf-agent 的 flag_index_note + "剩余旗" 纪律。

rui 的做法（0.6.1 源码）：
- `views.flag_index_note()`：平台判对时给出 `matched_flag_index`，任务书里写"已得 1、还缺 2,3"
  ——"多旗的题常常一面在低权限处、一面要提权之后，知道缺的是哪一面，就知道该往哪一层找"；
- `captain._fallback_hyps()`：协调者没方向时，兜底派活的第一条就是"剩余旗"（还差 N 面）。

我们已有 x/y 进度行，但缺"缺第几面"和"按层找"的纪律。
"""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent.objective import flag_progress_line  # noqa: E402


def _proj(**bm):
    return {"config": {"flag_count": 4, "benchmark": bm}}


def test_progress_shows_missing_indices():
    line = flag_progress_line(_proj(matched_flag_index="1,2"), flags_correct=2)
    assert "已得 1、2" in line, line
    assert "还缺 3、4" in line, line
    assert "低权限" in line and "提权" in line, "要写按层找的纪律"


def test_progress_without_index_still_has_layer_hint():
    line = flag_progress_line(_proj(), flags_correct=1)
    assert "还差 3 个" in line
    assert "按层找" in line
    assert "平台序号" not in line


def test_single_flag_no_multi_note():
    line = flag_progress_line({"config": {"flag_count": 1}}, flags_correct=0)
    assert line == "" or "多 flag" not in line


def test_full_score_note():
    line = flag_progress_line(_proj(matched_flag_index="1,2,3,4"), flags_correct=4)
    assert "满" in line and "收工" in line


def test_submit_records_matched_index(monkeypatch):
    """submit_flag 要把平台的 matched_flag_index 记进 config（下一回合才能显示缺哪面）。"""
    import asyncio

    from backend.ctfagent import benchmark as B

    class _Client:
        async def submit(self, uc, flag):
            return {"correct": True, "cumulative_score": 250,
                    "correct_flag_count": 2, "matched_flag_index": "1,2",
                    "total_flag_count": 4}

    async def _run():
        async def _fake_client_for_sub(sub):
            return _Client(), "ch-x"

        monkeypatch.setattr(B, "_client_for_sub", _fake_client_for_sub)
        saved = {}

        async def _fake_update(pid, cfg):
            saved["cfg"] = cfg

        import backend.ctfagent.projects as P

        monkeypatch.setattr(P, "update_config", _fake_update)
        sub = {"id": "p1", "parent_id": "parent", "config": {"benchmark": {}}}
        res = await B.submit_flag(sub, "flag{x}")
        return res, saved

    res, saved = asyncio.new_event_loop().run_until_complete(_run())
    assert res["correct"] is True
    bm = saved["cfg"]["benchmark"]
    assert bm.get("matched_flag_index") == "1,2"
    assert bm.get("total_flag_count") == 4
