#!/usr/bin/env python3
"""metrics.py — 从 tsecbench 事件 CSV 生成战役量化画像

根因(实战 run-43340):33/40 通关、16,400 分背后有两个互相矛盾的信号——
低分题人均 0.5 min(旧账/秒杀),高分题人均 21-23 min(真攻坚),而
**未通关题吞掉 267.5 min(占总时长 63%)**。没有量化就没有改造优先级,
所以把"读日志→算指标→给诊断"做成一条机械命令。

用法:
  metrics.py <events.csv>                # 完整报告(中文)
  metrics.py <events.csv> --json         # 机器可读
  metrics.py <events.csv> --top 15       # 只列最慢 N 题
  metrics.py --selftest                  # 用合成事件流自测

退出码:0=正常,1=输入不可解析,2=selftest 失败
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import sys
from collections import defaultdict
from datetime import datetime
from pathlib import Path

TS_FMTS = ("%Y/%m/%d %H:%M:%S", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S")

EV_START = "启动靶场"
EV_CLOSE = "关闭靶场"
EV_WIN = "得分成功"
EV_FAIL = "答题失败"
EV_TASK = "任务开始"


def parse_ts(s: str) -> datetime | None:
    s = (s or "").strip()
    if not s:
        return None
    for f in TS_FMTS:
        try:
            return datetime.strptime(s, f)
        except ValueError:
            continue
    return None


def load(path: Path) -> list[list[str]]:
    raw = path.read_text(encoding="utf-8-sig", errors="replace")
    rows = list(csv.reader(io.StringIO(raw)))
    if not rows:
        return []
    # 容忍表头有无
    head = rows[0]
    if any("时间" in c or "time" in c.lower() for c in head):
        rows = rows[1:]
    return [r for r in rows if len(r) >= 4]


def band(score: int) -> str:
    if score <= 300:
        return "100-300"
    if score <= 500:
        return "400-500"
    if score <= 800:
        return "600-800"
    return "900-1000"


def analyze(rows: list[list[str]], tail_ts: datetime | None = None) -> dict:
    per: dict[str, dict] = defaultdict(
        lambda: {"title": "", "score": 0, "fails": 0, "first_start": None,
                 "win_ts": None, "closed": False, "exposure": 0.0, "open_since": None}
    )
    first_ts = last_ts = None
    for r in rows:
        tm, ev, title, code = r[0], r[1], r[2], r[3]
        info = r[4] if len(r) > 4 else ""
        ts = parse_ts(tm)
        if ts:
            first_ts = first_ts or ts
            last_ts = ts
        if not code:
            continue
        d = per[code]
        if title:
            d["title"] = title
        if ev == EV_START:
            d["open_since"] = ts
            if d["first_start"] is None:
                d["first_start"] = ts
        elif ev == EV_WIN:
            d["score"] = 0
            try:
                d["score"] = int(info.split("+", 1)[1].split()[0])
            except Exception:
                pass
            d["win_ts"] = ts
        elif ev == EV_FAIL:
            d["fails"] += 1
        elif ev == EV_CLOSE:
            d["closed"] = True
            if d["open_since"] and ts:
                d["exposure"] += (ts - d["open_since"]).total_seconds()
            d["open_since"] = None

    end = tail_ts or last_ts
    for d in per.values():
        if d["open_since"] and end:
            d["exposure"] += (end - d["open_since"]).total_seconds()
            d["open_since"] = None

    solved = [c for c, d in per.items() if d["score"] > 0]
    total_score = sum(per[c]["score"] for c in solved)
    exp_solved = sum(per[c]["exposure"] for c in solved)
    unsolved = [c for c, d in per.items() if d["score"] == 0]
    exp_unsolved = sum(per[c]["exposure"] for c in unsolved)

    bands: dict[str, list] = defaultdict(lambda: [0, 0.0])
    for c in solved:
        b = band(per[c]["score"])
        bands[b][0] += 1
        bands[b][1] += per[c]["exposure"]

    items = sorted(
        ({"code": c, "title": per[c]["title"], "score": per[c]["score"],
          "minutes": round(per[c]["exposure"] / 60, 1), "fails": per[c]["fails"],
          "solved": per[c]["score"] > 0} for c in per),
        key=lambda x: -x["minutes"],
    )

    return {
        "window": {
            "first": first_ts.isoformat(sep=" ") if first_ts else None,
            "last": last_ts.isoformat(sep=" ") if last_ts else None,
            "hours": round(((last_ts - first_ts).total_seconds() / 3600), 2)
            if first_ts and last_ts else 0,
        },
        "solved": len(solved),
        "attempted": len(per),
        "total_score": total_score,
        "exposure_solved_min": round(exp_solved / 60, 1),
        "exposure_unsolved_min": round(exp_unsolved / 60, 1),
        "waste_ratio": round(exp_unsolved / (exp_solved + exp_unsolved), 3)
        if (exp_solved + exp_unsolved) else 0,
        "avg_min_solved": round(exp_solved / len(solved) / 60, 1) if solved else 0,
        "bands": {b: {"n": v[0], "minutes": round(v[1] / 60, 1),
                      "per_task": round(v[1] / v[0] / 60, 1)}
                  for b, v in sorted(bands.items())},
        "unsolved": sorted(
            ({"code": c, "title": per[c]["title"],
              "minutes": round(per[c]["exposure"] / 60, 1)}
             for c in unsolved), key=lambda x: -x["minutes"]),
        "items": items,
    }


def diagnose(m: dict) -> list[str]:
    out: list[str] = []
    if m["waste_ratio"] >= 0.35:
        out.append(
            f"⚠ 未通关题吞掉 {m['exposure_unsolved_min']} min "
            f"（占靶场总时长 {m['waste_ratio']*100:.0f}%）："
            "这是最大单项损失，优先买「及时止损」而不是「更强攻坚」。")
    fast = m["bands"].get("100-300")
    if fast and fast["per_task"] < 1.0:
        out.append(
            f"· 低分题人均 {fast['per_task']} min（{fast['n']} 题）："
            "属于旧账/秒杀，说明分数与难度不匹配，别用它评估能力。")
    hard = m["bands"].get("600-800") or m["bands"].get("900-1000")
    if hard and hard["per_task"] >= 15:
        out.append(
            f"· 高分题人均 {hard['per_task']} min：真攻坚区。"
            "缩短它的唯一办法是把「攻击家族查表」和「工具现搓」前置。")
    if m["unsolved"]:
        top = m["unsolved"][0]
        out.append(
            f"· 最贵的一题是 {top['code']}（{top['minutes']} min 未通关）："
            "复盘它属于「缺武器」还是「缺止损」——"
            "前者回填 playbook，后者用 budget 硬闸。")
    return out


def render(m: dict, top: int = 0) -> str:
    L = []
    w = m["window"]
    L.append("=" * 62)
    L.append("战役量化画像")
    L.append("=" * 62)
    L.append(f"时间窗      : {w['first']} → {w['last']}  ({w['hours']} h)")
    L.append(f"通关/尝试   : {m['solved']}/{m['attempted']}   总分 {m['total_score']}")
    L.append(f"靶场时长    : 已解 {m['exposure_solved_min']} min | "
             f"未解 {m['exposure_unsolved_min']} min "
             f"(浪费率 {m['waste_ratio']*100:.0f}%)")
    L.append(f"平均每题    : {m['avg_min_solved']} min")
    L.append("")
    L.append("分数区间 → 耗时（判断哪类题最拖时间）")
    for b, v in m["bands"].items():
        L.append(f"  {b:9s} {v['n']:2d} 题  共 {v['minutes']:6.1f} min  "
                 f"人均 {v['per_task']:5.1f} min")
    if m["unsolved"]:
        L.append("")
        L.append("未通关（纯损失）")
        for u in m["unsolved"]:
            L.append(f"  {u['code']:6s} {u['minutes']:6.1f} min  {u['title']}")
    if top:
        L.append("")
        L.append(f"最慢 {top} 题")
        for it in m["items"][:top]:
            mark = "✓" if it["solved"] else "✗"
            L.append(f"  {mark} {it['code']:6s} {it['minutes']:6.1f} min  "
                     f"{it['score']:4d} 分  失败{it['fails']}  {it['title']}")
    L.append("")
    L.append("诊断")
    for d in diagnose(m):
        L.append(f"  {d}")
    return "\n".join(L)


SELFTEST_CSV = """时间,事件类型,关联题目,题目编码,附加信息
2026/11/3 10:00:00,任务开始,,,
2026/11/3 10:00:10,启动靶场,A · 甲,a-1,container_addr: 1.1.1.1:80
2026/11/3 10:01:10,得分成功,A · 甲,a-1,+100 点
2026/11/3 10:01:12,关闭靶场,A · 甲,a-1,
2026/11/3 10:02:00,启动靶场,B · 乙,b-1,container_addr: 1.1.1.2:80
2026/11/3 10:32:00,关闭靶场,B · 乙,b-1,
"""


def selftest() -> int:
    import tempfile
    with tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False,
                                     encoding="utf-8-sig") as f:
        f.write(SELFTEST_CSV)
        p = Path(f.name)
    rows = load(p)
    assert len(rows) == 6, rows
    m = analyze(rows)
    assert m["solved"] == 1, m["solved"]
    assert m["total_score"] == 100, m["total_score"]
    assert abs(m["exposure_solved_min"] - 1.0) < 0.01, m["exposure_solved_min"]
    assert abs(m["exposure_unsolved_min"] - 30.0) < 0.01, m["exposure_unsolved_min"]
    assert abs(m["waste_ratio"] - 30 / 31) < 0.01, m["waste_ratio"]
    assert m["unsolved"][0]["code"] == "b-1"
    txt = render(m, top=5)
    assert "浪费率" in txt and "b-1" in txt
    print("[+] selftest OK")
    print(render(m, top=5))
    p.unlink(missing_ok=True)
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="tsecbench 事件 CSV → 量化画像")
    ap.add_argument("csv", nargs="?", help="事件 CSV 路径")
    ap.add_argument("--json", action="store_true", help="输出 JSON")
    ap.add_argument("--top", type=int, default=10, help="列出最慢 N 题")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        return selftest()
    if not a.csv:
        ap.error("需要 CSV 路径（或用 --selftest）")
    p = Path(a.csv)
    if not p.exists():
        print(f"[!] 找不到 {p}", file=sys.stderr)
        return 1
    rows = load(p)
    if not rows:
        print("[!] 解析不出任何事件行", file=sys.stderr)
        return 1
    m = analyze(rows)
    print(json.dumps(m, ensure_ascii=False, indent=2) if a.json
          else render(m, top=a.top))
    return 0


if __name__ == "__main__":
    sys.exit(main())
