#!/usr/bin/env python3
"""跑完一轮，一条命令出"这一轮到底发生了什么 + 下一步看哪"（按 VERIFY §1.5 的顺序）。

## 为什么

`VERIFY-NEXT-RUN-2026-12-31.md` 里有 350 多行判读表。真跑完一轮，人面对的是**一堆日志行**，
而判读表是**逐条**的 —— 没人会在累了一小时之后还照着表格一行行对。

这个脚本做的是**只读**的编排：从库里取这一轮的读数，按 §1.5 的六步顺序印出来，
每一步后面直接给出"这一轮的实际值"和"该走哪个分支"，最后给一条最该动的。

不改任何东西、不写库、不联网。

用法：
    python3 tools/run_postmortem.py --db data/ctfagent.db [--parent p_xxx]
"""
from __future__ import annotations

import argparse
import json
import re
import sqlite3
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from backend.ctfagent import bench_report as BR  # noqa: E402

# 这几行没进 `bench_report.READING_PREFIXES`（它们是遍级读数，不参与对账节的 4 行）
EXTRA_PREFIXES = {
    "本遍候选": "🛈 本遍候选：",
    "遍次": "🛈 遍次读数：",
    "遍末": "🛈 遍末读数：",
    "0 旗题": "🛈 0 旗题读数：",
    "收工": "🛈 本遍收工读数：",
}


def _last_lines(db: Path, pids: list[str]) -> dict[str, str]:
    """每种读数取最后一次（父子都查）。"""
    out: dict[str, str] = {}
    if not pids:
        return out
    marks = ",".join("?" * len(pids))
    conn = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    try:
        rows = conn.execute(
            f"SELECT payload FROM events WHERE project_id IN ({marks}) AND type='log' ORDER BY ts, id",
            pids,
        ).fetchall()
    finally:
        conn.close()
    for (raw,) in rows:
        try:
            msg = str((json.loads(raw or "{}") or {}).get("message") or "")
        except json.JSONDecodeError:
            continue
        for label, prefix in EXTRA_PREFIXES.items():
            if msg.startswith(prefix):
                out[label] = msg[len(prefix):].strip()
        for label, prefix in BR.READING_PREFIXES:
            if msg.startswith(prefix):
                out[label] = msg[len(prefix):].strip()
    return out


def _num(pattern: str, text: str, default: int = 0) -> int:
    m = re.search(pattern, text or "")
    return int(m.group(1)) if m else default


def _step(n: str, title: str) -> None:
    print(f"\n{'=' * 4} {n} {title}")


def _say(who: str, text: str) -> None:
    print(f"  {who}：{text}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="跑完一轮的只读复盘：按 §1.5 顺序给读数与分支")
    ap.add_argument("--db", default="data/ctfagent.db")
    ap.add_argument("--parent", default="", help="父项目 id；不给就取最近一个有子题的")
    ap.add_argument("--check", action="store_true",
                    help="严格模式：必备读数缺任何一条就退出码 1（真靶场流水线里可以直接 && 串联）")
    args = ap.parse_args(argv)

    db = Path(args.db)
    if not db.exists():
        print(f"找不到数据库：{db}")
        return 2
    pid = args.parent or BR.latest_parent(db)
    if not pid:
        print("这棵树里没有父项目（单题跑的话用 --parent <项目 id>）")
        return 2
    data = BR.collect(db, pid)
    agg = data.get("aggregate") or {}
    pids = [pid, *[q["project_id"] for q in (data.get("questions") or [])]]
    lines = _last_lines(db, pids)

    print(f"# 一轮复盘：{data['parent']['name']}（{pid}）")
    print("口径：只读库，不改任何东西；顺序照 `VERIFY-NEXT-RUN` §1.5。")

    # ---------------------------------------------------------------- ① 遍
    _step("①", "这轮到底跑满过没有（遍末读数 / 遍次读数）")
    end_line = lines.get("遍末", "")
    pass_line = lines.get("遍次", "")
    if not end_line and not pass_line:
        _say("缺", "两条遍级读数都没有 → 打点没跑到（先确认这轮跑的是带 §40–§50 的代码）")
    else:
        _say("遍末", end_line or "（没有）")
        _say("遍次", pass_line or "（没有）")
        runtime_cap = _num(r"runtime_cap (\d+) 道", end_line)
        second = _num(r"第 2 遍 (\d+)", pass_line)
        if runtime_cap == 0 and second == 0:
            _say("→", "runtime_cap=0 且全是第 1 遍：**第二遍从未存在**。停在这里，"
                       "去看收工判据那一族（别去调回捞名额/预算）")
        else:
            _say("→", f"runtime_cap={runtime_cap}、第 2 遍={second}：遍真的推进了，继续往下看")

    # ---------------------------------------------------------------- ② 候选
    _step("②", "有没有题根本没被轮到（本遍候选 + 未进候选）")
    cand = lines.get("本遍候选", "")
    _say("本遍候选", cand or "（没有）")
    if cand:
        excluded = re.search(r"未进候选 (\d+) 道", cand)
        if excluded and int(excluded.group(1)):
            reason = re.search(r"未进候选 [^（]*（([^）]*)）", cand)
            _say("→", f"有 {excluded.group(1)} 道被挡（{reason.group(1) if reason else '原因未写'}）："
                       "先看是设计（等覆盖完）还是闸（第二遍没开/资源）")
        else:
            _say("→", "没有题被挡在候选外（或这一版没打 `未进候选` 后缀）")

    # ---------------------------------------------------------------- ③ 0 旗题
    _step("③", "0 旗题回来了吗（0 旗题读数）")
    zero = lines.get("0 旗题", "")
    _say("0 旗题读数", zero or "（没有）")
    if zero:
        back = _num(r"跑过 ≥2 遍 (\d+) 道", zero)
        started = _num(r"起跑 ≥2 次 (\d+)", zero)
        budget = _num(r"预算用 <30% (\d+) 道", zero)
        if back > 0:
            _say("→", f"`跑过 ≥2 遍`={back}：回捞在起作用，问题变成「回来之后打不打得动」"
                       "（看同轮的 连发读数 / lead 读数）")
        elif started > 0:
            _say("→", f"`跑过 ≥2 遍`=0 但 `起跑 ≥2 次`={started}：题被反复拉起却没跑满一遍，"
                       "看收尾判据（不是调度）")
        elif budget > 0:
            _say("→", f"`跑过 ≥2 遍`=0、`预算用 <30%`={budget}：名额给了但没落地，下一格才该动桶顺序")
        else:
            _say("→", "既没回来也没踩到 30% 门槛：覆盖面还在，这一轮算不上「回捞失败」")

    # ---------------------------------------------------------------- ④ 对账
    _step("④", "钱花在哪（对账读数：拒绝 / 状态 / 图形码 / lead / 满分后）")
    if not any(lines.get(k) for k in ("拒绝", "状态", "图形码", "lead")):
        _say("缺", "四行都没出现 → 这一局四路都没触发（正常），或读数的 emit 没跑到")
    # `满分后` 不出现在日志里（它在复盘表里由 events 现算），这里补算一次
    if not lines.get("满分后"):
        try:
            conn = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
            try:
                post = BR._post_score_signals(conn, pids)
            finally:
                conn.close()
            if post.get("n"):
                top = sorted((post.get("tools") or {}).items(), key=lambda kv: -kv[1])[:3]
                lines["满分后"] = (f"满分之后仍有 {post['n']} 发有动作调用"
                                  f"（{'、'.join(f'{k} {v}' for k, v in top)}）")
        except Exception:
            pass
    for label in ("拒绝", "状态", "图形码", "lead", "满分后"):
        if lines.get(label):
            _say(label, lines[label])
    if lines.get("拒绝"):
        guard = _num(r"自家闸 (\d+) 发", lines["拒绝"])
        target = _num(r"目标侧拒绝 (\d+) 发", lines["拒绝"])
        if guard > target:
            _say("→", "自家闸 ≫ 目标侧：模型在撞我们的范围/内网线 → 松口径或补「怎么算已验证内网」")
        elif target > guard:
            _say("→", "目标侧 ≫ 自家闸：手法真被挡（403/WAF）→ 换路径/编码，别看调度")
    if lines.get("图形码"):
        seen = _num(r"出现 (\d+) 次", lines["图形码"])
        used = _num(r"用了现成工具 (\d+) 次", lines["图形码"])
        hand = _num(r"手搓线索 (\d+) 次", lines["图形码"])
        if seen and used * 2 < seen:
            _say("→", f"图形码 {seen} 次只照做 {used} 次（手搓 {hand}）：指了路没照做 → "
                       "把指路提前/写硬，不要加闸")
    if lines.get("满分后"):
        n = _num(r"仍有 \*{0,2}(\d+) 发", lines["满分后"])
        if n >= 20:
            _say("→", f"满分之后还有 {n} 发：够格翻 `PROPOSAL-FULLSCORE-GATE-2026-12-24.md` §3 的五条判据")

    # ---------------------------------------------------------------- ⑤ 机制
    _step("⑤", "提示接住了没有（机制读数）")
    mech = agg.get("mech") or {}
    if mech.get("blocked_total"):
        _say("时间盒挡回", f"{mech['blocked_total']} 次（{mech.get('blocked_by_tool') or {}}）")
        _say("→", "集中在同一个工具 = 那条路一直撞闸；分散在多个工具 = 在换工具试收尾")
    else:
        _say("时间盒挡回", "0 次（没撞到闸，属正常）")
    if mech.get("side_hint_lines") or mech.get("turn_hint_lines"):
        _say("提示注入", f"回合开头 {mech.get('turn_hint_lines', 0)} 行、"
                          f"回合中 {mech.get('side_hint_lines', 0)} 行")
        _say("→", "关键不是行数，而是「同一个 key 连刷 3 回合、动作有没有变」")
    else:
        _say("提示注入", "一条都没打（要么都没触发，要么包装器没包住那一路）")

    # ---------------------------------------------------------------- ⑥ 分数
    _step("⑥", "最后才看分数（且先分清环境账/能力账）")
    _say("合计", f"{agg.get('completed', 0)}/{agg.get('questions', 0)} 通关、"
                f"{agg.get('flags_correct', 0)}/{agg.get('flag_count', 0)} 旗、"
                f"{agg.get('awarded', 0):.0f}/{agg.get('max_score', 0)} 分")
    blocked = agg.get("env_blocked") or []
    if blocked:
        _say("环境账", f"{len(blocked)} 道属于环境受限（缺件真被绊到），能力评估先扣掉它们")
    _say("结论", BR.verdict(agg))

    print("\n（完整表：`python3 -m backend.ctfagent.bench_report --db "
          f"{db} --parent {pid}`）")
    if args.check:
        return _check(lines, pids, agg)
    return 0


# --check 的必备/可选取舍：**必备** = 任何一轮 benchmark 都一定会打的行；
# **可选** = 只有撞到才会打（"没有"本身是信息，不能当失败）。
REQUIRED = (("① 遍读数", ("遍末", "遍次")),
            ("② 本遍候选", ("本遍候选",)),
            ("③ 0 旗题读数", ("0 旗题",)),
            ("④ lead 读数", ("lead",)),
            ("⑥ 分数", ("合计",)))
OPTIONAL = ("拒绝", "状态", "图形码", "满分后")


def _check(lines: dict, pids: list[str], agg: dict) -> int:
    """严格模式的判据：缺一条必备读数 = 打点系统坏了，返回 1。"""
    print("\n## --check")
    missing = []
    for label, keys in REQUIRED:
        if label == "⑥ 分数":
            ok = bool(agg.get("questions")) or bool(agg.get("calls"))
            detail = f"{agg.get('questions', 0)} 题"
        else:
            hit = [k for k in keys if lines.get(k)]
            ok = bool(hit)
            detail = f"读到 {hit[0]}" if hit else "一条都没有"
        print(f"  {'✓' if ok else '✗'} {label}：{detail}")
        if not ok:
            missing.append(label)
    seen = [k for k in OPTIONAL if lines.get(k)]
    print(f"  · 可选读数：{'、'.join(seen) if seen else '一条都没撞到（正常）'}")
    if missing:
        print(f"\n❌ 缺 {len(missing)} 条必备读数：{'、'.join(missing)}"
              "（先确认跑的是带 §40–§53 的代码，再查这几行的 emit 有没有被吞掉）")
        return 1
    print("\n✅ 必备读数齐全（这一步只验打点系统在工作，不评价打法）")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
