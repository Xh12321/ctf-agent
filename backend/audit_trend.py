#!/usr/bin/env python3
"""各评测轮次的效率指标（只读）。

solved 只认平台确认的正确 flag 进度，绝不使用 run.goal_reached。
"""
import json
import re
import sqlite3
from collections import Counter


def _row_value(row, key, default=None):
    try:
        return row[key]
    except (KeyError, IndexError, TypeError):
        return default


def _json_object(raw):
    if isinstance(raw, dict):
        return raw
    try:
        value = json.loads(raw or "{}")
    except Exception:
        return {}
    return value if isinstance(value, dict) else {}


def flag_progress_solved(correct_flag_count, flag_count=None):
    """正确旗数达到明确 flag_count；未明确时至少需要一面正确旗。"""
    try:
        got = max(0, int(correct_flag_count or 0))
    except (TypeError, ValueError):
        got = 0
    try:
        needed = int(flag_count or 0)
    except (TypeError, ValueError):
        needed = 0
    if needed <= 0:
        needed = 1
    return got >= needed


def subproject_solved(project, correct_flag_rows):
    """按平台进度判定；平台未返回计数时才用已接受 flags 行兜底。

    `correct_flag_rows` 只能来自 flags.correct=1，不能传 runs 或 goal 节点。
    """
    cfg = _json_object(_row_value(project, "config", {}))
    benchmark = cfg.get("benchmark") or {}
    if not isinstance(benchmark, dict):
        benchmark = {}
    if benchmark.get("correct_flag_count") is not None:
        got = benchmark.get("correct_flag_count")
    else:
        idxs = {
            _row_value(row, "flag_index")
            for row in correct_flag_rows
            if _row_value(row, "flag_index") is not None
        }
        got = len(idxs) if idxs else len(correct_flag_rows)
    return flag_progress_solved(got, cfg.get("flag_count"))


def cmd_of(p):
    try:
        d = json.loads(p or "{}")
    except Exception:
        return ""
    return str(d.get("command") or d.get("cmd") or d.get("name") or "")


def main():
    c = sqlite3.connect("file:data/ctfagent.db?mode=ro", uri=True)
    c.row_factory = sqlite3.Row
    q = lambda s, a=(): c.execute(s, a).fetchall()
    try:
        rows = q("select id, name, created_at from projects where kind='benchmark' order by created_at")
        print(f"{'轮次':26s} {'子题':>3s} {'解出':>3s} {'墙钟h':>6s} {'工具':>5s} {'重复%':>5s} {'HTTP':>5s} {'404%':>5s} {'同URL%':>6s} {'意图':>5s} {'open%':>5s}")
        for r in rows:
            pid = r["id"]
            kids = q("select id, config from projects where parent_id=?", (pid,))
            solved = 0
            wall = 0.0
            tools = dup = hx = h404 = hdup = ints = iopen = 0
            for k in kids:
                kid = k["id"]
                runs = q("select started_at, ended_at from runs where project_id=?", (kid,))
                accepted = q(
                    "select flag_index from flags where project_id=? and correct=1",
                    (kid,),
                )
                solved += int(subproject_solved(k, accepted))
                wall += sum(((x["ended_at"] or 0) - x["started_at"]) / 3600 for x in runs if x["ended_at"])
                cmds = [cmd_of(x["payload"]) for x in q("select payload from events where project_id=? and type='tool'", (kid,))]
                cmds = [x for x in cmds if x]
                cnt = Counter(cmds)
                tools += len(cmds)
                dup += sum(v - 1 for v in cnt.values() if v > 1)
                hrows = q("select method, url, status from http_exchanges where project_id=?", (kid,))
                hx += len(hrows)
                h404 += sum(1 for x in hrows if str(x["status"]) == "404")
                hdup += sum(v - 1 for v in Counter((x["method"], re.sub(r"https?://[^/]+", "", str(x["url"] or ""))) for x in hrows).values() if v > 1)
                ir = q("select status from intents where project_id=?", (kid,))
                ints += len(ir)
                iopen += sum(1 for x in ir if x["status"] == "open")
            print(f"{r['name'][:26]:26s} {len(kids):3d} {solved:3d} {wall:6.1f} {tools:5d} "
                  f"{dup/max(tools,1)*100:5.0f} {hx:5d} {h404/max(hx,1)*100:5.0f} {hdup/max(hx,1)*100:6.0f} "
                  f"{ints:5d} {iopen/max(ints,1)*100:5.0f}")
    finally:
        c.close()


if __name__ == "__main__":
    main()
