"""抽 3 道题，打印模型开局真实能看到的经验（lesson 注入 + 共享台账注入）。"""
import asyncio
import json
import os
import sqlite3
import sys

sys.path.insert(0, ".")
import ctfagent.memory.evolve as ev
from ctfagent.memory.evolve import retrieve_lessons
from ctfagent.memory.sharedledger import format_shared_block

BASE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "workspaces")


class FakeDb:
    def __init__(self, lessons):
        self.lessons = lessons

    async def fetchall(self, sql, *a, **kw):
        return list(self.lessons) if "kind='lesson'" in sql else []

    async def fetchone(self, *a, **kw):
        return None


con = sqlite3.connect("data/ctfagent.db")
con.row_factory = sqlite3.Row
lessons = [dict(r) for r in con.execute("select * from memory where kind='lesson'")]
ev.db = FakeDb(lessons)


def graph(pid):
    ns = []
    for n in con.execute("select key,type,title,tags from nodes where project_id=?", (pid,)):
        try:
            tags = json.loads(n["tags"] or "[]")
        except Exception:
            tags = []
        ns.append({"key": n["key"], "type": n["type"], "title": n["title"], "tags": tags})
    return {"nodes": ns, "edges": []}


async def show(name):
    r = con.execute("select * from projects where name=?", (name,)).fetchone()
    if not r:
        print(f"[{name}] 不存在")
        return
    pid = r["id"]
    parent = r["parent_id"] or ""
    print("=" * 74)
    print(f"{name}  (id={pid}, parent={parent})")
    print("=" * 74)
    cfg = {}
    try:
        cfg = json.loads(r["config"] or "{}")
    except Exception:
        pass
    print("— A. lesson 注入（会被写进 worker/lead 的剧本块）")
    got = await retrieve_lessons({"id": pid}, graph(pid), limit=12)
    if not got:
        print("  （无）")
    for it in got[:5]:
        meat = str(it.get("idea") or "").strip()
        print("  " + ("★ " + meat[:88] if meat else "· " + str(it.get("rule") or "")[:88]))
    print(f"  （共 {len(got)} 条，其中带手法 {sum(1 for it in got if str(it.get('idea') or '').strip())} 条）")
    print("— B. 父项目共享台账注入（按题面 focus 取 top-N）")
    focus = " ".join(str(x) for x in (
        r["name"], cfg.get("ctf_category") or "", r["target"] or "",
    ) if str(x or "").strip())
    blk = format_shared_block(os.path.join(BASE, parent), focus=focus) if parent else ""
    if not blk:
        print("  （无）")
    for ln in blk.splitlines()[:8]:
        print("  " + ln[:100])
    print()


async def main():
    for nm in ("e1-01", "g-01", "bctf2026-08"):
        await show(nm)


asyncio.run(main())
