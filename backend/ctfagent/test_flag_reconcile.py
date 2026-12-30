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
from backend.ctfagent.engine import flag_seen as fs  # noqa: E402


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
    # 2026-12-24：改成传整份 project + 项目 id（reconcile 要靠 id 去取未交的候选值）
    assert "_ledger_reconcile(project or cfg" in prompts[i:i + 1200]
    tools = (REPO / "backend/ctfagent/agents/tools.py").read_text(encoding="utf-8")
    j = tools.index('verdict="error"')
    assert "dedupe_s=300.0" in tools[j:j + 400]


# ---- 回执的第二半（2026-12-24）：账本补不出面，就用"见过但没交过"的候选值补 ----

def test_gap_points_at_observed_but_unsubmitted_values():
    fs.reset()
    fs.note("p1", ["flag{seen-but-never-sent}"], where="http http://10.0.171.18:80/api/flag")
    p = _proj([_row("accepted", surface="cos-keys")], platform=2)
    msg = fl.reconcile(p)
    assert "补料" in msg
    assert fl.value_hash("flag{seen-but-never-sent}") in msg
    assert "10.0.171.18:80" in msg
    assert "先核对、再交" in msg and "别为了对齐数字去补写账本行" in msg
    fs.reset()


def test_gap_says_so_when_there_is_nothing_to_add():
    fs.reset()
    p = _proj([_row("accepted", surface="cos-keys")], platform=2)
    msg = fl.reconcile(p)
    assert "没有记录到未交的候选值" in msg
    assert "别自己编一个值" in msg


def test_candidates_already_in_the_ledger_do_not_count():
    fs.reset()
    value = "flag{already-accepted}"
    fs.note("p1", [value])
    p = _proj([_row("accepted", surface="cos-keys", h=fl.value_hash(value))], platform=2)
    msg = fl.reconcile(p)
    assert "没有记录到未交的候选值" in msg
    fs.reset()


def test_no_gap_no_extra_noise():
    fs.reset()
    fs.note("p1", ["flag{x}"])
    p = _proj([_row("accepted", surface="a")], platform=1)
    assert fl.reconcile(p) == ""
    fs.reset()


def test_tools_record_observed_values_on_both_paths():
    """接线锚定：run_cmd 与 http_request 落完 events 就把候选值记进 flag_seen。"""
    src = (REPO / "backend/ctfagent/agents/tools.py").read_text(encoding="utf-8")
    assert src.count("_note_flag_seen(") == 3        # 定义一处 + 两处调用
    assert 'where="run_cmd"' in src
    assert 'where=f"http {str(url)[:48]}"' in src


def test_gap_explains_what_the_ledger_can_account_for():
    """差的几面里，判过重复的面 = 平台早就有（别再打）；平台报错的面 = 重交就能补。"""
    fs.reset()
    rows = [
        _row("accepted", surface="cos-keys"),
        _row("duplicate", surface="db-dump", h="d1"),
        _row("error", surface="api-flag", h="e1"),
    ]
    p = _proj(rows, platform=4)
    msg = fl.reconcile(p)
    assert "对账" in msg and "差的 3 面里有 2 面" in msg
    assert "判过重复的 1 面" in msg and "别再打" in msg
    assert "平台报错的 1 面" in msg and "重交一次" in msg
    assert "剩下 1 面没有任何痕迹" in msg
    fs.reset()


def test_errors_alone_are_enough_to_explain():
    fs.reset()
    rows = [_row("error", surface="api-flag", h="e1")]
    msg = fl.reconcile(_proj(rows, platform=1))
    assert "重交一次" in msg and "判过重复" not in msg
    fs.reset()


# ---- 换箱重打（2026-12-24）：旧值作废之后，别重走全链 ----

def test_epoch_change_tells_it_to_verify_with_one_shot_first():
    rows = [_row("accepted", surface="cos-keys", epoch=0),
            _row("accepted", surface="db-dump", epoch=0)]
    p = _proj(rows, epoch=1)
    msg = fl.epoch_note(p)
    assert "换箱重打" in msg and "2 条" in msg and "epoch=1" in msg
    assert "不要重走全链" in msg
    assert "一发" in msg and "断点" in msg
    assert "不要直接复交" in msg


def test_no_epoch_no_guess():
    rows = [_row("accepted", surface="a", epoch=0)]
    assert fl.epoch_note(_proj(rows)) == ""              # 没 epoch 概念：不说话
    assert fl.epoch_note({}) == ""


def test_same_epoch_is_silent():
    rows = [_row("accepted", surface="a", epoch=2)]
    assert fl.epoch_note(_proj(rows, epoch=2)) == ""


def test_cleared_ledger_without_rows_still_speaks():
    cfg = _proj([], epoch=3)
    cfg["config"]["flag_epoch_cleared"] = True
    msg = fl.epoch_note(cfg)
    assert "被清零" in msg and "epoch=3" in msg and "不要重走全链" in msg


def test_epoch_note_is_wired_into_the_brief():
    src = (REPO / "backend/ctfagent/agents/prompts.py").read_text(encoding="utf-8")
    assert "from ..flag_ledger import epoch_note as _epoch_note" in src
    i = src.index("from ..flag_ledger import epoch_note as _epoch_note")
    assert "_epoch_note(project or cfg)" in src[i:i + 400]


def test_brief_composition_really_contains_the_epoch_line():
    """组合层证据：`build_brief()` 的产物里真有这一行（不是只在纯函数里存在）。"""
    from backend.ctfagent.agents.prompts import build_brief

    proj = {"id": "p1", "config": {
        "objective": "flag", "flag_count": 2, "instance_epoch": 2,
        "flag_ledger": [{"h": "abc", "v": "accepted", "surface": "cos-keys",
                         "awarded": 100, "ts": 1000.0, "epoch": 1}],
    }}
    txt = build_brief(proj, None)
    assert "旧实例值 1 条" in txt          # 账本行先说了它是旧值
    assert "换箱重打" in txt and "不要重走全链" in txt
