#!/usr/bin/env python3
"""各评测轮次的效率指标（只读）。"""
import json
import re
import sqlite3
from collections import Counter

c = sqlite3.connect("file:data/ctfagent.db?mode=ro", uri=True)
c.row_factory = sqlite3.Row
q = lambda s, a=(): c.execute(s, a).fetchall()

def cmd_of(p):
    try:
        d = json.loads(p or "{}")
    except Exception:
        return ""
    return str(d.get("command") or d.get("cmd") or d.get("name") or "")

rows = q("select id, name, created_at from projects where kind='benchmark' order by created_at")
print(f"{'轮次':26s} {'子题':>3s} {'解出':>3s} {'墙钟h':>6s} {'工具':>5s} {'重复%':>5s} {'HTTP':>5s} {'404%':>5s} {'同URL%':>6s} {'意图':>5s} {'open%':>5s}")
for r in rows:
    pid = r["id"]
    kids = [x["id"] for x in q("select id from projects where parent_id=?", (pid,))]
    solved = 0
    wall = 0.0
    tools = dup = hx = h404 = hdup = ints = iopen = 0
    for k in kids:
        runs = q("select goal_reached, started_at, ended_at from runs where project_id=?", (k,))
        solved += 1 if any(x["goal_reached"] for x in runs) else 0
        wall += sum(((x["ended_at"] or 0) - x["started_at"]) / 3600 for x in runs if x["ended_at"])
        cmds = [cmd_of(x["payload"]) for x in q("select payload from events where project_id=? and type='tool'", (k,))]
        cmds = [x for x in cmds if x]
        cnt = Counter(cmds)
        tools += len(cmds)
        dup += sum(v - 1 for v in cnt.values() if v > 1)
        hrows = q("select method, url, status from http_exchanges where project_id=?", (k,))
        hx += len(hrows)
        h404 += sum(1 for x in hrows if str(x["status"]) == "404")
        hdup += sum(v - 1 for v in Counter((x["method"], re.sub(r"https?://[^/]+", "", str(x["url"] or ""))) for x in hrows).values() if v > 1)
        ir = q("select status from intents where project_id=?", (k,))
        ints += len(ir)
        iopen += sum(1 for x in ir if x["status"] == "open")
    print(f"{r['name'][:26]:26s} {len(kids):3d} {solved:3d} {wall:6.1f} {tools:5d} "
          f"{dup/max(tools,1)*100:5.0f} {hx:5d} {h404/max(hx,1)*100:5.0f} {hdup/max(hx,1)*100:6.0f} "
          f"{ints:5d} {iopen/max(ints,1)*100:5.0f}")
