#!/usr/bin/env python3
"""一局八个数（`run_report`，2026-12-12）。

## 为什么

`backend/` 下原有 6 个 `analyze_*.py`，全是硬编码 `data/ctfagent.db` 的一次性脚本，
各回答一个问题、跑完靠人眼看。机制上线后「它值不值这个钱」没有一本固定账。

## 用法

    python scripts/run_report.py                       # 当前目录的 data/ctfagent.db，全部项目
    python scripts/run_report.py --db /path/to.db      # 指定库
    python scripts/run_report.py --project pace-19     # 只看一题（名字或 id）
    python scripts/run_report.py --json                # 给别的脚本用

## 八个数

1. 旗数 / 每旗秒数 / 每旗成本
2. 回合数 / 每回合 input token（指令到底多大）
3. 注入块字数（平均/最大，含各段占比）
4. 停损命中次数 + **命中后 3 回合是否换了战术**（M5 到底有没有改变行为）
5. 观察者 verdict 分布（ok 占比 100% = 收钱不干活）
6. 反驳者 solid/weak/wrong 分布
7. 空转回合占比（没有任何 node/intent 增量的回合）
8. 总调用 / 总成本 / 时长

只读，不改库。
"""
from __future__ import annotations

import argparse
import json
import re
import sqlite3
import sys
from collections import Counter, defaultdict

INJECT_RE = re.compile(r"注入块：(.+?)(?:合计=(\d+)字)")
STOP_RE = re.compile(r"停损命中：战术=(\S+) 类型=(\S+)")
OBS_RE = re.compile(r"观察者判定：(\w+)")
REF_RE = re.compile(r"反驳者：(\w+)")


def _loads(raw):
    try:
        return json.loads(raw or "{}") or {}
    except Exception:
        return {}


def _project_rows(db, want: str | None):
    rows = [dict(r) for r in db.execute(
        "SELECT id, name, status FROM projects WHERE parent_id IS NOT NULL")]
    if not rows:
        rows = [dict(r) for r in db.execute("SELECT id, name, status FROM projects")]
    if want:
        rows = [r for r in rows if want in (r.get("name"), r.get("id"))]
    return rows


def report_one(db, proj: dict) -> dict:
    pid = proj["id"]
    out: dict = {"project": proj.get("name") or pid, "status": proj.get("status")}

    # ---- 事件拉平（按 id 升序 = 时间序）
    rows = [dict(r) for r in db.execute(
        "SELECT id, type, payload, ts FROM events WHERE project_id=? ORDER BY id", (pid,))]

    flags, cost, calls, tokens = 0, 0.0, 0, []
    roles = Counter()
    inject_sizes: list[int] = []
    inject_parts: dict[str, int] = defaultdict(int)
    turns_seen = 0
    obs, ref = Counter(), Counter()
    stop_hits = 0
    stop_changed = 0
    idle_turns = 0
    node_or_intent = 0
    first_ts = last_ts = None

    # 停损命中 → 需要看命中后 ≤3 个「回合装配」内是否出现不同战术的工具调用
    pending_stop_at: int | None = None
    tactics_log: list[str] = []

    for r in rows:
        typ, d = r["type"], _loads(r.get("payload"))
        ts = float(r.get("ts") or 0)
        first_ts = first_ts or ts
        last_ts = ts
        if typ == "usage":
            calls += 1
            roles[str(d.get("role") or "?")] += 1
            try:
                tokens.append(int(d.get("input") or 0) + int(d.get("cache_read") or 0))
            except (TypeError, ValueError):
                pass
            try:
                cost += float(d.get("cost_usd") or 0)
            except (TypeError, ValueError):
                pass
        elif typ == "flag":
            # 只算被平台**接受并计分**的旗：重复提交 awarded=0，不能虚增
            try:
                awarded = float(d.get("awarded") or 0)
            except (TypeError, ValueError):
                awarded = 0.0
            if d.get("correct") and awarded > 0:
                flags += 1
        elif typ == "node" or typ == "intent":
            node_or_intent += 1
        elif typ == "log":
            msg = str(d.get("message") or "")
            m = INJECT_RE.search(msg)
            if m:
                turns_seen += 1
                try:
                    inject_sizes.append(int(m.group(2) or 0))
                except (TypeError, ValueError):
                    pass
                for part in m.group(1).split():
                    if "=" in part:
                        k, _, v = part.partition("=")
                        try:
                            inject_parts[k] += int(v or 0)
                        except (TypeError, ValueError):
                            pass
                # 空转判定：两回合之间没有任何 node/intent 增量
                if turns_seen > 1 and node_or_intent == 0:
                    idle_turns += 1
                node_or_intent = 0
            if "停损命中" in msg:
                stop_hits += 1
                pending_stop_at = turns_seen
            mo = OBS_RE.search(msg)
            if mo:
                obs[mo.group(1)] += 1
            mr = REF_RE.search(msg)
            if mr:
                ref[mr.group(1)] += 1
        elif typ == "tool":
            tool_name = str(d.get("tool") or "")
            target = str(d.get("url") or d.get("command") or "")[:80]
            if pending_stop_at is not None:
                tact = f"{tool_name}|{target.split('?')[0][:40]}"
                tactics_log.append(tact)
                if len(tactics_log) >= 3:
                    if len(set(tactics_log)) > 1:
                        stop_changed += 1
                    pending_stop_at = None
                    tactics_log = []

    duration = max(0.0, (last_ts or 0) - (first_ts or 0))
    out.update({
        "flags": flags,
        "sec_per_flag": round(duration / flags, 1) if flags else None,
        "cost_per_flag": round(cost / flags, 4) if flags else None,
        "turns": turns_seen,
        "avg_input_tokens": round(sum(tokens) / len(tokens)) if tokens else 0,
        "inject_avg": round(sum(inject_sizes) / len(inject_sizes)) if inject_sizes else 0,
        "inject_max": max(inject_sizes) if inject_sizes else 0,
        "inject_parts": dict(sorted(inject_parts.items(), key=lambda kv: -kv[1])),
        "stop_hits": stop_hits,
        "stop_followed_by_change": stop_changed,
        "observer": dict(obs),
        "refuter": dict(ref),
        "idle_turn_ratio": round(idle_turns / turns_seen, 2) if turns_seen else 0.0,
        "calls": calls,
        "cost_usd": round(cost, 4),
        "duration_sec": round(duration),
        "roles": dict(roles),
    })
    return out


def _print_human(rep: dict) -> None:
    print(f"\n=== {rep['project']} ({rep['status']}) ===")
    print(f"  旗 {rep['flags']}  每旗 {rep['sec_per_flag']}s / ${rep['cost_per_flag']}"
          f"  总 ${rep['cost_usd']} / {rep['calls']} 次调用 / {rep['duration_sec']}s")
    print(f"  回合 {rep['turns']}  每回合 input≈{rep['avg_input_tokens']} tok"
          f"  空转回合占比 {rep['idle_turn_ratio']}")
    print(f"  注入块 平均 {rep['inject_avg']} 字 / 最大 {rep['inject_max']} 字")
    if rep["inject_parts"]:
        print("     分项：" + " ".join(f"{k}={v}" for k, v in rep["inject_parts"].items()))
    print(f"  停损命中 {rep['stop_hits']} 次，其中命中后 3 个动作内换战术 {rep['stop_followed_by_change']} 次")
    print(f"  观察者 {rep['observer'] or '—'}")
    print(f"  反驳者 {rep['refuter'] or '—'}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="一局八个数")
    ap.add_argument("--db", default="data/ctfagent.db")
    ap.add_argument("--project", default=None, help="题名或项目 id（可选）")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)

    try:
        db = sqlite3.connect(f"file:{args.db}?mode=ro", uri=True)
        db.row_factory = sqlite3.Row
    except Exception as e:
        print(f"打不开数据库 {args.db}: {e}", file=sys.stderr)
        return 2
    try:
        projs = _project_rows(db, args.project)
    except Exception as e:
        print(f"读 projects 失败: {e}", file=sys.stderr)
        return 2
    if not projs:
        print("没有匹配的项目", file=sys.stderr)
        return 1

    # 只报"跑过"的题（有事件的），避免 30 行空表把结论淹掉
    reports = []
    for p in projs:
        rep = report_one(db, p)
        if rep["calls"] or rep["turns"] or rep["flags"]:
            reports.append(rep)
    if not reports:
        print("这些项目都没有事件（还没开打？）", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(reports, ensure_ascii=False, indent=2))
    else:
        for rep in reports:
            _print_human(rep)
        if len(reports) > 1:
            tot_flags = sum(r["flags"] for r in reports)
            tot_cost = sum(r["cost_usd"] for r in reports)
            print(f"\n合计：旗 {tot_flags} / ${tot_cost:.4f}"
                  + (f" / 每旗 ${tot_cost / tot_flags:.4f}" if tot_flags else ""))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
