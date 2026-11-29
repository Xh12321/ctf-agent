#!/usr/bin/env python3
"""最近两轮实测浪费对照（只读）。"""
import json
import re
import sqlite3
from collections import Counter, defaultdict

c = sqlite3.connect("file:data/ctfagent.db?mode=ro", uri=True)
c.row_factory = sqlite3.Row
q = lambda s, a=(): c.execute(s, a).fetchall()

def rounds():
    for r in q("select id,name from projects where kind='benchmark' order by created_at desc limit 2"):
        yield r["id"], r["name"]

def cmd_of(payload):
    try:
        d = json.loads(payload or "{}")
    except Exception:
        return ""
    return str(d.get("command") or d.get("cmd") or d.get("name") or "")

for pid, name in rounds():
    kids = [r["id"] for r in q("select id from projects where parent_id=?", (pid,))]
    print("=" * 78)
    print(f"轮次 {pid}  {name}  子题 {len(kids)}")
    print("=" * 78)
    tot_tool = 0
    dup_tool = 0
    per = []
    for k in kids:
        tools = q("select payload from events where project_id=? and type='tool'", (k,))
        cmds = [cmd_of(r["payload"]) for r in tools]
        cmds = [x for x in cmds if x]
        cnt = Counter(cmds)
        d = sum(v - 1 for v in cnt.values() if v > 1)
        tot_tool += len(cmds)
        dup_tool += d
        hx = q("select url,status,method from http_exchanges where project_id=?", (k,))
        n404 = sum(1 for r in hx if str(r["status"]) == "404")
        sig = Counter((r["method"], re.sub(r"https?://[^/]+", "", str(r["url"] or ""))) for r in hx)
        hdup = sum(v - 1 for v in sig.values() if v > 1)
        ints = q("select status from intents where project_id=?", (k,))
        rs = q("select type,count(*) n from events where project_id=? and type in ('finding_review','finding') group by type", (k,))
        rev = {r["type"]: r["n"] for r in rs}
        fl = q("select count(*) from flags where project_id=?", (k,))[0][0]
        per.append(dict(id=k, tools=len(cmds), duptool=d, hx=len(hx), h404=n404, hdup=hdup,
                        intents=len(ints), intents_open=sum(1 for r in ints if r["status"] == "open"),
                        rev=rev.get("finding_review", 0), find=rev.get("finding", 0), flags=fl))
    print(f"回合工具调用 {tot_tool}，其中完全重复 {dup_tool}（{dup_tool/max(tot_tool,1)*100:.0f}%）")
    thx = sum(p["hx"] for p in per); h404 = sum(p["h404"] for p in per); hdup = sum(p["hdup"] for p in per)
    print(f"HTTP 交换 {thx}，404 {h404}（{h404/max(thx,1)*100:.0f}%），同 URL 重复 {hdup}（{hdup/max(thx,1)*100:.0f}%）")
    ti = sum(p["intents"] for p in per); tio = sum(p["intents_open"] for p in per)
    print(f"意图 {ti}，open {tio}（{tio/max(ti,1)*100:.0f}% 从未被消化）")
    print(f"finding {sum(p['find'] for p in per)}，复核 {sum(p['rev'] for p in per)}")
    print(f"flag {sum(p['flags'] for p in per)}")
    worst = sorted(per, key=lambda p: -p["duptool"])[:5]
    print("重复工具调用最多的题：")
    for p in worst:
        print(f"  {p['id']} tools={p['tools']:4d} dup={p['duptool']:4d} ({p['duptool']/max(p['tools'],1)*100:.0f}%)"
              f" hx={p['hx']:4d} 404={p['h404']:4d} intents={p['intents']:3d} flags={p['flags']}")
