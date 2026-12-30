"""兄弟题缺口（2026-12-24，`engine/supervisor_brief.py`）。

依据：T-Vuls 那轮第 2–7 遍只剩两道题拿回合，被放掉的 8 道里 6 道还有旗；
三份监督简报的 `next_plan` **都只谈那两道 web 题**。根因不是监督笨，是**它的输入里没有
"别的题还差多少"**（`assemble_supervisor_brief` 只喂本题攻击图）。

这节只喂数字，并且明说"不要去打它们" —— 用途只有一个：让 `next_plan` 回答
"这一遍还值不值得继续占回合"。
"""
from __future__ import annotations

import json
import pathlib

from ctfagent.engine import supervisor_brief as SB

REPO = pathlib.Path(__file__).resolve().parents[3]


def _row(pid, *, total=2, flags=0, pct=None, turns=1, code=""):
    cfg = {"flag_count": total, "benchmark": {"correct_flag_count": flags}}
    if code:
        cfg["benchmark"]["unique_code"] = code
    hunt = {"turn": turns}
    if pct is not None:
        cfg["hunt"] = hunt
        # pct 通过 runtime_hard_stop_sec 折算；测试里用 3600 秒做分母最直观
        hunt["pass_elapsed_sec"] = float(pct) * 36.0
    return {"id": pid, "config": json.dumps(cfg, ensure_ascii=False)}


def test_no_siblings_no_section():
    assert SB.sibling_gaps_line(SB.sibling_gap_rows([], self_id="a")) == ""


def test_self_is_excluded():
    rows = [_row("a", flags=0)]
    assert SB.sibling_gap_rows(rows, self_id="a") == []


def test_full_flag_siblings_are_not_gaps():
    rows = [_row("b", total=2, flags=2), _row("c", total=1, flags=1)]
    assert SB.sibling_gaps_line(SB.sibling_gap_rows(rows, self_id="a")) == ""


def test_unfinished_siblings_are_listed_with_numbers():
    # 百分比渲染单独验（不受本机 settings 的预算值影响）
    line = SB.sibling_gaps_line([
        {"code": "b-01", "flags": 0, "total": 2, "pct": 6.0, "turns": 1},
        {"code": "c-02", "flags": 1, "total": 2, "pct": 33.0, "turns": 1},
        {"code": "d-03", "flags": 0, "total": 1, "pct": 3.0, "turns": 0},
    ])
    assert "3 道" in line and "b-01" in line
    assert "0/2 面" in line and "1/2 面" in line
    assert "预算 6%" in line
    # 落点必须是"还要不要占回合"，且明说别去打
    assert "不要去打它们" in line
    assert "这一遍还要不要继续占回合" in line


def test_sorted_by_biggest_gap_then_lowest_budget():
    rows = [{"id": "b", "config": json.dumps({"flag_count": 2, "hunt": {"pass_elapsed_sec": 100.0},
            "benchmark": {"correct_flag_count": 1, "unique_code": "one-left"}})},
            {"id": "c", "config": json.dumps({"flag_count": 2, "hunt": {"pass_elapsed_sec": 1200.0},
             "benchmark": {"correct_flag_count": 0, "unique_code": "two-left"}})},
            {"id": "d", "config": json.dumps({"flag_count": 3, "hunt": {"pass_elapsed_sec": 50.0},
             "benchmark": {"correct_flag_count": 0, "unique_code": "three-left"}})}]
    codes = [r["code"] for r in SB.sibling_gap_rows(rows, self_id="a")]
    assert codes[0] == "three-left" and codes[1] == "two-left" and codes[-1] == "one-left"


def test_unknown_numbers_are_not_invented():
    # 不知道总旗数 → 不算缺口（不猜）；没有 hunt → 不写百分比，但要标"还没拿到回合"
    rows = [{"id": "b", "config": json.dumps({"benchmark": {}})},
            {"id": "c", "config": json.dumps({"flag_count": 2, "benchmark": {"correct_flag_count": 0}})}]
    got = SB.sibling_gap_rows(rows, self_id="a")
    assert [r["code"] for r in got] == ["c"[-6:]] or len(got) == 1
    line = SB.sibling_gaps_line(got)
    assert "%" not in line and "本遍还没拿到回合" in line


def test_limit_keeps_line_short():
    rows = [_row(f"p{i}", total=2, flags=0) for i in range(10)]
    line = SB.sibling_gaps_line(SB.sibling_gap_rows(rows, self_id="a"), limit=3)
    assert "等 10 道" in line


def test_wired_into_the_brief():
    """接线锚定：`assemble_supervisor_brief` 真的调了它，且节标题写死。"""
    src = (REPO / "backend/ctfagent/engine/supervisor_brief.py").read_text(encoding="utf-8")
    i = src.index("async def assemble_supervisor_brief(")
    body = src[i:]
    assert "_sib = await load_sibling_gaps(proj" in body
    assert '"## 兄弟题缺口（只用来算机会成本，**不要去打它们**）"' in body
    # 接线必须紧跟「局面摘要」之后（在攻击图之前），别塞到最后被 budget 截掉
    assert body.index('"## 兄弟题缺口') < body.index('"## 攻击图（与控制台图例相同）"')
