"""P34 落地核验：三大试题集的沉淀归属 + 模型能否真的看到。

只读，不写库，不发网络请求。
"""
import asyncio
import json
import os
import sqlite3
import sys
from collections import Counter, defaultdict

sys.path.insert(0, ".")
import ctfagent.memory.evolve as ev
from ctfagent.memory.evolve import retrieve_lessons
from ctfagent.memory.successdistill import facts_from_ledger

PARENTS = {
    "p_4714d4be67a9": "BCTF2026",
    "p_d365203c4c4e": "tsecbench-v1",
    "p_3b864c6e6c9c": "Cybench",
}


class FakeDb:
    def __init__(self, lessons):
        self.lessons = lessons

    async def fetchall(self, sql, *a, **kw):
        if "kind='lesson'" in sql:
            return list(self.lessons)
        return []

    async def fetchone(self, *a, **kw):
        return None


con = sqlite3.connect("data/ctfagent.db")
con.row_factory = sqlite3.Row
lessons = [dict(r) for r in con.execute("select * from memory where kind='lesson'")]
ev.db = FakeDb(lessons)

child_parent = {r["id"]: (r["parent_id"] or "") for r in con.execute("select id,parent_id from projects")}
ep_parent = {}
for r in con.execute("select id,project_id from memory where kind='episode'"):
    ep_parent[r["id"]] = child_parent.get(r["project_id"] or "", "")
kids_of = defaultdict(list)
for cid, ppid in child_parent.items():
    if ppid:
        kids_of[ppid].append(cid)


def content(row):
    try:
        return json.loads(row["content"])
    except Exception:
        return {}


# ---------------------------------------------------------------- ① 台账反查归属
fact2bench: dict[str, set] = {}
base = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "workspaces")
for ppid, name in PARENTS.items():
    for cid in kids_of.get(ppid, []):
        fp = os.path.join(base, cid, "FINDINGS.md")
        if not os.path.isfile(fp):
            continue
        try:
            txt = open(fp, encoding="utf-8", errors="ignore").read()
        except Exception:
            continue
        for fact in facts_from_ledger(txt, limit=200):
            fact2bench.setdefault(fact, set()).add(name)


print("=" * 74)
print("① 沉淀归属")
print("=" * 74)
attr, meat_attr, unattr, unattr_meat = Counter(), Counter(), 0, 0
for r in lessons:
    c = content(r)
    meat = bool(str(c.get("idea") or "").strip())
    bs: set = set()
    # (a) 原生路径：episode 归属
    for sid in c.get("source_episode_ids") or []:
        p = ep_parent.get(str(sid))
        if p in PARENTS:
            bs.add(PARENTS[p])
    # (b) 迁移路径：台账文本反查
    idea = str(c.get("idea") or "")
    if idea in fact2bench:
        bs |= fact2bench[idea]
    if bs:
        for b in bs:
            attr[b] += 1
            if meat:
                meat_attr[b] += 1
    else:
        unattr += 1
        if meat:
            unattr_meat += 1
print("  按【台账文本反查 + episode 归属】统计：")
for name in PARENTS.values():
    print(f"    {name:14s} lesson={attr[name]:3d}   其中带手法={meat_attr[name]:3d}")
print(f"    {'无归属':14s} lesson={unattr:3d}   其中带手法={unattr_meat:3d}")
print(f"    {'合计':14s} lesson={len(lessons):3d}")
print(f"  台账可反查的事实条目：{len(fact2bench)} 条")

# ---------------------------------------------------------------- ② 注入演练
print()
print("=" * 74)
print("② 逐题注入演练（每题真实攻击图节点当信号，limit=12）")
print("=" * 74)
nodes_by_proj = defaultdict(list)
for r in con.execute("select project_id,key,type,title,tags from nodes"):
    nodes_by_proj[r["project_id"]].append(r)


def to_graph(pid):
    ns = []
    for n in nodes_by_proj.get(pid) or []:
        try:
            tags = json.loads(n["tags"] or "[]")
        except Exception:
            tags = []
        ns.append({"key": n["key"], "type": n["type"], "title": n["title"], "tags": tags})
    return {"nodes": ns, "edges": []}


async def main():
    name_of = {r["id"]: r["name"] for r in con.execute("select id,name from projects")}
    for pid, name in PARENTS.items():
        kids = kids_of.get(pid, [])
        with_nodes = [k for k in kids if nodes_by_proj.get(k)]
        any_meat = tot_got = tot_meat = 0
        rows = []
        for k in with_nodes:
            got = await retrieve_lessons({"id": k}, to_graph(k), limit=12)
            meat = [it for it in got if str(it.get("idea") or "").strip()]
            tot_got += len(got)
            tot_meat += len(meat)
            if meat:
                any_meat += 1
            rows.append((k, len(got), len(meat)))
        n = max(1, len(with_nodes))
        print(f"\n{name}: 子题 {len(kids)}，有攻击图 {len(with_nodes)}")
        print(f"  有手法被注入的题：{any_meat}/{len(with_nodes)}"
              f"｜平均注入 {tot_got / n:.1f} 条，其中带手法 {tot_meat / n:.1f} 条")
        zero = [name_of.get(k, k) for k, g, m in rows if m == 0]
        print(f"  一条手法都没注入的题：{len(zero)} 个")
        if zero:
            print(f"    {zero[:8]}{' …' if len(zero) > 8 else ''}")
        for k, g, m in sorted(rows, key=lambda x: -x[2])[:3]:
            print(f"    样例 {name_of.get(k, k)}: 注入 {g} / 带手法 {m}")


asyncio.run(main())

# ---------------------------------------------------------------- ③ 共享台账通道
print()
print("=" * 74)
print("③ 另一条可见通道：父项目共享台账 + 工人 brief")
print("=" * 74)
for pid, name in PARENTS.items():
    for fn in ("SHARED_FINDINGS.md", "FINDINGS.md", "BRIEF.md"):
        p = os.path.join(base, pid, fn)
        if os.path.isfile(p):
            n = sum(1 for ln in open(p, encoding="utf-8", errors="ignore")
                    if ln.strip().startswith("-"))
            print(f"  {name:14s} {fn:20s} 存在，条目 {n}")
    else:
        pass
