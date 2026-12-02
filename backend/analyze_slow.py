"""慢题解剖 + 工人产出 + 工具覆盖（只读）。"""
import json
import re
import sqlite3
import statistics as st
from collections import Counter, defaultdict

c = sqlite3.connect("data/ctfagent.db")
c.row_factory = sqlite3.Row


def q(sql, args=()):
    return c.execute(sql, args).fetchall()


nm = {r["id"]: r["name"] for r in q("select id,name from projects")}
SLOW = ["bctf2026-25", "b-02", "g-02", "bctf2026-21", "bctf2026-23", "b-01",
        "e3-04", "a-18", "c-02"]

print("=" * 80)
print("① 慢题解剖：时间花在哪")
print("=" * 80)
print(f"{'题':16s} {'回合':>4s} {'HTTP':>5s} {'404':>4s} {'重复':>4s} {'thought':>8s} "
      f"{'tool':>5s} {'意图':>5s} {'节点':>4s} {'flag':>4s}")
for name in SLOW:
    r = q("select id from projects where name=?", (name,))
    if not r:
        continue
    pid = r[0]["id"]
    hx = q("select method,url,request_body,status from http_exchanges where project_id=?", (pid,))
    req = [(x["method"], x["url"], x["request_body"] or "") for x in hx]
    dup = sum(v - 1 for v in Counter(req).values() if v > 1)
    n404 = sum(1 for x in hx if int(x["status"] or 0) == 404)
    ev = Counter(x["type"] for x in q("select type from events where project_id=?", (pid,)))
    ints = q("select count(*) n from intents where project_id=?", (pid,))[0]["n"]
    nds = q("select count(*) n from nodes where project_id=?", (pid,))[0]["n"]
    got = q("select count(*) n from flags where project_id=? and correct=1", (pid,))[0]["n"]
    runs = q("select turns from runs where project_id=?", (pid,))
    turns = max([int(x["turns"] or 0) for x in runs] or [0])
    print(f"{name:16s} {turns:4d} {len(hx):5d} {n404:4d} {dup:4d} {ev['thought']:8d} "
          f"{ev['tool']:5d} {ints:5d} {nds:4d} {got:4d}")

print()
print("=" * 80)
print("② 工人产出：各 role 的工具调用量（找搭便车的角色）")
print("=" * 80)
roles = Counter()
tool_names = Counter()
for r in q("select payload from events where type='tool'"):
    try:
        d = json.loads(r["payload"] or "{}")
    except Exception:
        continue
    role = str(d.get("role") or d.get("agent") or d.get("owner") or "")
    roles[role or "(未标)"] += 1
    t = str(d.get("tool") or d.get("name") or "")
    if t:
        tool_names[t] += 1
print(f"  role 分布: {roles.most_common(12)}")
print(f"  工具 top20: {tool_names.most_common(20)}")
print(f"  不同工具数: {len(tool_names)}")

print()
print("=" * 80)
print("③ 404 盲猜：最贵的错误路径")
print("=" * 80)
url404 = Counter()
for r in q("select url from http_exchanges where status=404"):
    u = re.sub(r"https?://[^/]+", "", str(r["url"] or ""))
    url404[u] += 1
print(f"  404 总数 {sum(url404.values())}，不同路径 {len(url404)}")
for u, n in url404.most_common(15):
    print(f"    {n:3d}x  {u[:96]}")

print()
print("=" * 80)
print("④ 回合数分布 + run 结果")
print("=" * 80)
print(f"  runs.status: {Counter(r['status'] for r in q('select status from runs')).most_common()}")
tg = [int(r["turns"] or 0) for r in q("select turns from runs")]
print(f"  turns 分布: {Counter(tg).most_common()}")
print(f"  goal_reached: {Counter(str(r['goal_reached']) for r in q('select goal_reached from runs')).most_common()}")

print()
print("=" * 80)
print("⑤ thought 体量（prompt 累积成本）")
print("=" * 80)
sz = [len(r["payload"] or "") for r in q("select payload from events where type='thought'")]
if sz:
    print(f"  thought {len(sz)} 条，总字符 {sum(sz)/1e6:.1f}M，"
          f"中位 {st.median(sz):.0f}，p90 {sorted(sz)[int(len(sz)*0.9)]}，max {max(sz)}")
    print(f"  粗估 token（4 字符/token）≈ {sum(sz)/4/1e6:.2f}M")
