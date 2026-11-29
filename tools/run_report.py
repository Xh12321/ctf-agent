#!/usr/bin/env python3
"""跑完一键诊断：按题目汇总「慢在哪、浪费在哪」（P46 观测用）。

## 用法

    cd /home/kali/Desktop/ctfer/bak/ctf-agent/backend
    ../.venv/bin/python ../tools/run_report.py              # 最近一个评测父项目
    ../.venv/bin/python ../tools/run_report.py p_xxxx        # 指定父项目
    ../.venv/bin/python ../tools/run_report.py p_xxxx 10     # 只看最慢 10 题

## 看什么

- **每题的时长 / 轮次 / 往返 / flag**：找尾部（>20 分钟）和 0 flag 的题；
- **浪费信号**：空转刹车命中、重复命令、连接失败、越界拦截、复盘空转；
- **启动次数**：同一题被重开几次（托管里直接吃配额）；
- **最后卡点**：每题最后 3 个动作，判断是"环境问题"还是"打法问题"。
"""
from __future__ import annotations

import json
import re
import sqlite3
import statistics as st
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
DB = REPO / "backend" / "data" / "ctfagent.db"

WASTE = {
    "空转刹车": r"空转|自造观测",
    "连接失败": r"Connection refused|timed out|不可达",
    "越界拦截": r"越界拦截|越界：",
    "复盘空转": r"hunt stopped",
    "入口重绑": r"入口重绑|图谱地址迁移",
    "意图过期": r"自动搁置（意图池治理）",
    "重复请求": r"【重复请求】",
}


def _con() -> sqlite3.Connection:
    c = sqlite3.connect(str(DB))
    c.row_factory = sqlite3.Row
    return c


def _latest_parent(c: sqlite3.Connection) -> str:
    row = c.execute(
        "SELECT id FROM projects WHERE kind='benchmark' AND parent_id IS NULL"
        " ORDER BY created_at DESC LIMIT 1").fetchone()
    return str((row or {})[0] or "")


def main(argv: list[str]) -> int:
    if not DB.is_file():
        print(f"[skip] 找不到 {DB}")
        return 1
    c = _con()
    parent = next((a for a in argv if a.startswith("p_")), "")
    if not parent:
        parent = _latest_parent(c)
    if not parent:
        print("[skip] 没有评测父项目")
        return 1
    try:
        topn = int(next((a for a in argv if a.isdigit()), "8"))
    except ValueError:
        topn = 8
    prow = c.execute("SELECT id, name, created_at FROM projects WHERE id=?", (parent,)).fetchone()
    print(f"父项目 {parent}  {prow['name'] if prow else ''}")
    kids = {r["id"]: r["name"] for r in c.execute(
        "SELECT id, name FROM projects WHERE parent_id=?", (parent,))}
    if not kids:
        print("[skip] 该父项目下没有子题")
        return 1
    ids = list(kids)
    ph = ",".join("?" * len(ids))

    flags = {r["project_id"]: r["n"] for r in c.execute(
        f"select project_id, count(*) n from flags where project_id in ({ph}) and correct=1"
        " group by project_id", ids)}
    pts = {r["project_id"]: int(r["s"] or 0) for r in c.execute(
        f"select project_id, sum(awarded) s from flags where project_id in ({ph}) and correct=1"
        " group by project_id", ids)}
    runs = defaultdict(list)
    _now = time.time()
    for r in c.execute(f"select project_id, started_at, ended_at, status from runs where project_id in ({ph})", ids):
        dur = 0.0
        if r["started_at"]:
            # 还在跑的 run 没有 ended_at：用当前时间算，现场也能看时长
            dur = max(0.0, float(r["ended_at"] or _now) - float(r["started_at"]))
        runs[r["project_id"]].append({"dur": dur, "status": r["status"]})

    ev = defaultdict(Counter)
    rt = defaultdict(int)
    waste = defaultdict(Counter)
    hints = Counter()
    cached = Counter()
    for r in c.execute(
            f"select project_id, type, payload from events where project_id in ({ph})", ids):
        pid = r["project_id"]
        ev[pid][r["type"]] += 1
        if r["type"] in ("thought", "tool"):
            rt[pid] += 1
        s = str(r["payload"] or "")
        # P49：裸 curl 命中 90s 响应缓存时，tool_result 会带 cached_http 标记
        if r["type"] == "tool_result" and "cached_http" in s:
            cached[pid] += 1
        for k, rx in ((k, v) for k, v in WASTE.items()):
            import re
            if re.search(rx, s, re.I):
                waste[pid][k] += 1
        if r["type"] == "tool" and "interactive_session" in s:
            waste[pid]["交互会话"] += 1

    # P49：HTTP 层浪费（缓存生效后，同 URL 重复应明显下降）
    http = defaultdict(lambda: {"n": 0, "n404": 0, "sig": Counter()})
    for r in c.execute(
            f"select project_id, method, url, status from http_exchanges where project_id in ({ph})", ids):
        d = http[r["project_id"]]
        d["n"] += 1
        if str(r["status"]) == "404":
            d["n404"] += 1
        d["sig"][(r["method"], re.sub(r"https?://[^/]+", "", str(r["url"] or "")))] += 1

    # P49-5：token / 成本（老轮次没有 usage 事件，显示 0 属预期）
    usage = defaultdict(lambda: {"in": 0, "out": 0, "cr": 0, "cost": 0.0, "calls": 0})
    for r in c.execute(
            f"select project_id, payload from events where project_id in ({ph}) and type='usage'", ids):
        try:
            d = json.loads(r["payload"] or "{}")
        except Exception:
            continue
        u = usage[r["project_id"]]
        u["calls"] += 1
        u["in"] += int(d.get("input") or 0)
        u["out"] += int(d.get("output") or 0)
        u["cr"] += int(d.get("cache_read") or 0)
        u["cost"] += float(d.get("cost_usd") or 0)

    rows = []
    for pid, nm in kids.items():
        total = sum(x["dur"] for x in runs.get(pid, []))
        h = http.get(pid) or {"n": 0, "n404": 0, "sig": Counter()}
        dup = sum(v - 1 for v in h["sig"].values() if v > 1)
        rows.append({
            "name": nm, "pid": pid, "min": total / 60.0,
            "starts": len(runs.get(pid, [])),
            "turns": sum(int(r["turns"] or 0) for r in c.execute(
                "select turns from runs where project_id=?", (pid,))),
            "rt": rt.get(pid, 0), "flags": flags.get(pid, 0), "pts": pts.get(pid, 0),
            "waste": dict(waste.get(pid, {})),
            "nodes": c.execute("select count(*) from nodes where project_id=?", (pid,)).fetchone()[0],
            "http": h["n"], "h404": h["n404"], "hdup": dup, "cached": cached.get(pid, 0),
            "tok_in": usage[pid]["in"], "tok_out": usage[pid]["out"],
            "tok_cr": usage[pid]["cr"], "cost": usage[pid]["cost"],
            "llm_calls": usage[pid]["calls"],
        })

    ds = [r["min"] for r in rows]
    tot_http = sum(r["http"] for r in rows)
    tot_404 = sum(r["h404"] for r in rows)
    tot_dup = sum(r["hdup"] for r in rows)
    tot_cached = sum(r["cached"] for r in rows)
    print(f"\n题数 {len(rows)} ｜ 满分未知 ｜ 已拿 flag {sum(r['flags'] for r in rows)} ｜ 得分 {sum(r['pts'] for r in rows)}")
    print(f"时长 中位 {st.median(ds):.1f} / 均值 {st.mean(ds):.1f} / max {max(ds):.1f} 分钟")
    print(f"启动次数 >1 的题：{sum(1 for r in rows if r['starts'] > 1)} 个")
    print(f"HTTP {tot_http} 次｜404 {tot_404}（{tot_404/max(tot_http,1)*100:.0f}%）"
          f"｜同URL重复 {tot_dup}（{tot_dup/max(tot_http,1)*100:.0f}%）"
          f"｜curl 缓存命中 {tot_cached} 次")
    tot_in = sum(r["tok_in"] for r in rows)
    tot_out = sum(r["tok_out"] for r in rows)
    tot_cr = sum(r["tok_cr"] for r in rows)
    tot_cost = sum(r["cost"] for r in rows)
    tot_calls = sum(r["llm_calls"] for r in rows)
    active_rows = sum(1 for r in rows if r["llm_calls"] > 0)
    if tot_in or tot_out:
        est = tot_in / 1e6 * 0.14 + tot_cr / 1e6 * 0.028 + tot_out / 1e6 * 0.28
        cost_note = f"${tot_cost:.2f}" if tot_cost > 0 else f"${est:.2f}（按 flash 报价估算，pi 未回传 cost）"
        print(f"LLM {tot_calls} 次调用｜输入 {tot_in/1e6:.2f}M（缓存读 {tot_cr/1e6:.2f}M）"
              f"｜输出 {tot_out/1e6:.2f}M｜成本 {cost_note}"
              f"｜有调用的题 {active_rows} 道，均 {tot_calls/max(active_rows,1):.0f} 次/题")
    else:
        print("LLM token：本轮无 usage 事件（P49-5 之前跑的轮次没有这层计量）")
    print("\n== 最慢 %d 题 ==" % min(topn, len(rows)))
    for r in sorted(rows, key=lambda x: -x["min"])[:topn]:
        print(f"  {r['name'][:26]:28s} {r['min']:6.1f}分 启动{r['starts']} "
              f"轮{r['turns']:3d} 往返{r['rt']:5d} 节点{r['nodes']:4d} "
              f"HTTP{r['http']:4d}/404 {r['h404']:3d}/重 {r['hdup']:3d}/缓存 {r['cached']:3d} "
              f"LLM{r['llm_calls']:4d}/{r['tok_in']/1000:.0f}k+{r['tok_out']/1000:.0f}k "
              f"flag{r['flags']} {r['pts']:5d}分")
        if r["waste"]:
            print(f"      浪费: {r['waste']}")
    print("\n== 0 flag 的题 ==")
    for r in rows:
        if r["flags"] == 0:
            print(f"  {r['name'][:26]:28s} {r['min']:.1f}分 启动{r['starts']} 轮{r['turns']} 往返{r['rt']}")

    # 最后卡点
    print("\n== 0 flag 题的最后 3 个动作 ==")
    for r in rows:
        if r["flags"] > 0:
            continue
        print(f"  --- {r['name']}")
        last = list(c.execute(
            "select type, payload from events where project_id=? and type in"
            " ('tool','tool_result','thought','log') order by ts desc limit 3", (r["pid"],)))
        for e in reversed(last):
            try:
                d = json.loads(e["payload"] or "{}")
            except Exception:
                d = {}
            msg = str(d.get("command") or d.get("message") or d.get("text") or d)[:140]
            print(f"     {e['type']:11s} {msg}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
