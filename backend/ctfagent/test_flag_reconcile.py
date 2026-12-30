"""交旗回执接线（2026-12-31）：账本只记得住经 `report_flag` 交的旗，记分牌不止。

## 为什么要这个（CourseCrack 两轮）

- 第二轮 92 个会话里 `report_flag` 只有 1 次，而平台记分牌上已经接受了 6 面 ——
  另外 5 面是上一片会话/平台侧交的。账本的「面」清单因此不完整，模型拿它去
  **排除还没打的面**，把已经开始的那条链当成"这面已经出了"。
- 反向也出现过：账本说 7 面、记分牌说 5 面（换箱前的旧值），差点按账本收工。

本文件的断言：

1. `reconcile()` 只在两个数字**对不上**时说话，且说清「以哪边为准」；
2. 换箱前（`epoch` 不符）的 accepted 不算当前进度，但仍会被告知是旧值；
3. 平台/网络错误要落成 `error` 行（以前这条路径直接 return，账本一条都没有），
   且同值同错 5 分钟内不重复写（别把 200 条上限挤爆）；
4. 简报里真的接了 `reconcile()`，工具里真的记了 `error`。
"""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent import flag_ledger as fl  # noqa: E402


def _proj(rows, *, epoch=None, platform=None):
    cfg: dict = {"flag_ledger": rows}
    if epoch is not None:
        cfg["instance_epoch"] = epoch
    if platform is not None:
        cfg["benchmark"] = {"correct_flag_count": platform}
    return {"id": "p1", "config": cfg}


def _row(verdict, *, surface="", epoch=None, ts=1000.0, h="abc"):
    row = {"h": h, "v": verdict, "surface": surface, "awarded": 0.0, "ts": ts}
    if epoch is not None:
        row["epoch"] = epoch
    return row


def test_platform_ahead_says_the_gap_is_unrecorded_not_unearned():
    p = _proj([_row("accepted", surface="cos-keys")], platform=3)
    msg = fl.reconcile(p)
    assert "3 面" in msg and "1 面" in msg and "2 面" in msg
    assert "没记账" in msg
    assert "不能拿它去排除" in msg


def test_ledger_ahead_points_at_the_scoreboard():
    rows = [_row("accepted", surface="a"), _row("accepted", surface="b")]
    p = _proj(rows, platform=1)
    msg = fl.reconcile(p)
    assert "以记分牌为准" in msg and "2 面" in msg


def test_equal_counts_say_nothing():
    p = _proj([_row("accepted", surface="a")], platform=1)
    assert fl.reconcile(p) == ""


def test_no_platform_number_means_no_noise():
    assert fl.reconcile(_proj([], platform=None)) == ""
    assert fl.platform_correct(_proj([])) is None
    assert fl.reconcile({"config": {"benchmark": {"correct_flag_count": "x"}}}) == ""
    assert fl.platform_correct({"config": {"benchmark": {"correct_flag_count": "3"}}}) == 3
    assert fl.platform_correct({"config": {"correct_flag_count": 2}}) == 2


def test_stale_epoch_values_do_not_count_as_progress():
    rows = [_row("accepted", surface="old", epoch=1), _row("accepted", surface="new", epoch=2)]
    p = _proj(rows, epoch=2, platform=1)
    # 只有 epoch=2 那条算当前进度 → 与记分牌 1 面一致，不该吵
    assert fl.reconcile(p) == ""
    # 记分牌说 2 面时，仍然按「账本 1 面」算差（旧实例那面不算）
    msg = fl.reconcile(p, platform=2)
    assert "1 面" in msg and "2 面" in msg


def test_explicit_platform_argument_wins():
    p = _proj([], platform=4)
    assert fl.reconcile(p, platform=0) == ""


def _patch_projects(monkeypatch, store: dict) -> dict:
    """只在本条测试内替换项目读写 —— 全局赋值会串到别的测试（实测 19 条连带失败）。"""
    from backend.ctfagent import projects as proj_mod

    async def get_project(pid):
        return store.get(pid)

    async def update_config(pid, cfg):
        store[pid] = {**store[pid], "config": cfg}

    monkeypatch.setattr(proj_mod, "get_project", get_project)
    monkeypatch.setattr(proj_mod, "update_config", update_config)
    return store


def test_error_verdict_is_recorded_and_deduped(monkeypatch):
    store = _patch_projects(monkeypatch, {"p1": {"id": "p1", "config": {}}})

    async def main():
        await fl.record("p1", value="flag{err1}", verdict="error", surface="api", now=1000.0)
        rows = fl.entries(store["p1"])
        assert [r["v"] for r in rows] == ["error"]
        # 同一值同一 verdict，5 分钟内不重复写
        await fl.record("p1", value="flag{err1}", verdict="error",
                        surface="api", now=1100.0, dedupe_s=300.0)
        assert len(fl.entries(store["p1"])) == 1
        # 过了窗口就写
        await fl.record("p1", value="flag{err1}", verdict="error",
                        surface="api", now=1400.0, dedupe_s=300.0)
        assert len(fl.entries(store["p1"])) == 2
        # 不同 verdict 不会被吞
        await fl.record("p1", value="flag{err1}", verdict="rejected", now=1450.0, dedupe_s=300.0)
        assert [r["v"] for r in fl.entries(store["p1"])] == ["error", "error", "rejected"]

    asyncio.run(main())


def test_wiring_in_brief_and_report_flag():
    prompts = (REPO / "backend/ctfagent/agents/prompts.py").read_text(encoding="utf-8")
    i = prompts.index("from ..flag_ledger import reconcile as _ledger_reconcile")
    assert "_ledger_reconcile(cfg)" in prompts[i:i + 900]
    tools = (REPO / "backend/ctfagent/agents/tools.py").read_text(encoding="utf-8")
    j = tools.index('verdict="error"')
    assert "dedupe_s=300.0" in tools[j:j + 400]
