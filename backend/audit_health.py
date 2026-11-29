#!/usr/bin/env python3
"""体检：代码/数据两面的结构性浪费（只读）。"""
import json
import os
import re
import sqlite3
import statistics as st
import hashlib
from collections import Counter, defaultdict

DB = "data/ctfagent.db"
c = sqlite3.connect(f"file:{DB}?mode=ro", uri=True)
c.row_factory = sqlite3.Row
q = lambda s, a=(): c.execute(s, a).fetchall()

def h(title):
    print("\n" + "=" * 78)
    print(title)
    print("=" * 78)

def mb(n):
    return f"{n/1048576:.1f}M"

h("A. 体量")
for p, label in [("data/ctfagent.db", "DB"), ("data/ctfagent.db-wal", "DB-wal"),
                 ("data/logs", "logs"), ("data/workspaces", "workspaces")]:
    try:
        if os.path.isdir(p):
            tot = sum(os.path.getsize(os.path.join(r, f)) for r, _, fs in os.walk(p) for f in fs)
        else:
            tot = os.path.getsize(p)
        print(f"  {label:12s} {mb(tot):>10s}")
    except OSError as e:
        print(f"  {label}: {e}")

print(f"  projects={q('select count(*) from projects')[0][0]}"
      f" events={q('select count(*) from events')[0][0]}"
      f" memory={q('select count(*) from memory')[0][0]}")

h("B. events 体积构成（payload 全量文本）")
rows = q("select type, count(*) n, sum(length(payload)) b from events group by type order by b desc")
tot = sum(r["b"] or 0 for r in rows)
for r in rows[:12]:
    print(f"  {r['type']:15s} n={r['n']:7d} {mb(r['b'] or 0):>8s}  avg={(r['b'] or 0)//max(r['n'],1):6d}B")
print(f"  {'TOTAL':15s} n={sum(r['n'] for r in rows):7d} {mb(tot):>8s}")

h("C. events 项目分布 top")
for r in q("select project_id, count(*) n, sum(length(payload)) b from events group by project_id order by b desc limit 10"):
    print(f"  {r['project_id']:18s} n={r['n']:6d} {mb(r['b'] or 0):>8s}")

h("D. thought vs tool_result 重复（同一 payload 前缀出现次数）")
import hashlib as hl
seen = Counter()
for r in q("select type, payload from events where type in ('thought','text','tool_result')"):
    p = (r["payload"] or "")[:400]
    if p:
        seen[(r["type"], hl.md5(p.encode()).hexdigest())] += 1
dup = [(k, v) for k, v in seen.items() if v > 1]
print(f"  完全相同前缀(400B)的组 {len(dup)}，重复条数 {sum(v-1 for _, v in dup)}")

h("E. http_exchanges 体积/去重")
r = q("select count(*) n, sum(length(request_body)) rb, sum(length(response_body)) sb, sum(length(request_headers)+length(response_headers)) hb from http_exchanges")[0]
print(f"  条数 {r['n']}  request_body {mb(r['rb'] or 0)} response_body {mb(r['sb'] or 0)} headers {mb(r['hb'] or 0)}")
sig = Counter()
for r in q("select project_id, method, url, substr(request_body,1,160) body from http_exchanges"):
    u = re.sub(r"https?://[^/]+", "", str(r["url"] or ""))
    sig[(r["project_id"], r["method"], u, r["body"] or "")] += 1
dups = [v for v in sig.values() if v > 1]
print(f"  重复组 {len(dups)} 组，多余 {sum(v-1 for v in dups)} 次")
print(f"  其中同 URL 同方法但多次（含时间差>90s 不走缓存）:")
byu = Counter()
for r in q("select project_id, method, url from http_exchanges"):
    byu[(r["project_id"], r["method"], re.sub(r"https?://[^/]+", "", str(r["url"] or "")))] += 1
u_dup = [(k, v) for k, v in byu.items() if v > 1]
print(f"  同题同URL重复 {len(u_dup)} 个 URL，多余 {sum(v-1 for _, v in u_dup)} 次")
for (pid, m, u), v in sorted(u_dup, key=lambda kv: -kv[1])[:8]:
    print(f"    {v:3d}x {m:6s} {u[:64]}")
sts = Counter(r["status"] for r in q("select status from http_exchanges"))
print(f"  状态分布 top: {sts.most_common(8)}")

h("F. intents 生成 vs 消化")
it = q("select status, count(*) n from intents group by status")
print(f"  {[(r['status'], r['n']) for r in it]}")
print(f"  总数 {q('select count(*) from intents')[0][0]}")
st_ = q("select project_id, strategy_key, count(*) n from intents group by project_id, strategy_key having n>1 order by n desc limit 10")
print("  同题同 strategy 重复生成 top:")
for r in st_:
    print(f"    {r['n']:3d}x {r['project_id']} {str(r['strategy_key'])[:50]}")
nokey = q("select count(*) from intents where coalesce(from_keys,'')=''")[0][0]
zero = q("select count(*) from intents where coalesce(est_success,0)=0")[0][0]
nev = q("select count(*) from events where type='intent'")[0][0]
print(f"  无来源键 {nokey}")
print(f"  est_success 为空/0 {zero}")
print(f"  intent 事件 {nev} 条")

h("G. memory（lesson/episode）")
mr = q("select kind, count(*) n, sum(length(content)) b from memory group by kind") if "kind" in [d[1] for d in c.execute("pragma table_info(memory)")] else []
print(f"  {[(r['kind'], r['n'], mb(r['b'] or 0)) for r in mr]}")
empty = q("select count(*) from memory where coalesce(content,'')=''")[0][0]
print(f"  空内容 {empty}")

h("H. projects 分类与垃圾")
print(f"  kind: {[(r['kind'], r['n']) for r in q('select kind,count(*) n from projects group by kind')]}")
gpref = q("select count(*) from projects where name like 'g-%'")[0][0]
print(f"  名字前缀 g-*: {gpref} 个")
print(f"  从未有 run: {q('select count(*) from projects p where not exists(select 1 from runs r where r.project_id=p.id)')[0][0]}")
print(f"  无任何事件: {q('select count(*) from projects p where not exists(select 1 from events e where e.project_id=p.id)')[0][0]}")
print(f"  无 workspace 目录的 project 行: ", end="")
ids = [r["id"] for r in q("select id from projects")]
missing = [i for i in ids if not os.path.isdir(f"data/workspaces/{i}")]
print(f"{len(missing)}/{len(ids)}")
print(f"  有 workspace 目录但无 project 行: ", end="")
dirs = set(os.listdir("data/workspaces")) if os.path.isdir("data/workspaces") else set()
orphan = [d for d in dirs if d.startswith("p_") and d not in set(ids)]
print(f"{len(orphan)}")
if orphan[:5]:
    print("    " + ", ".join(orphan[:5]))

h("I. runs 真实评测（bctf2026 前缀）")
nb = q("select count(*) from projects where kind='benchmark'")[0][0]
print(f"  benchmark 父项目 {nb}")
for r in q("""select parent.id pid, parent.name, count(r.id) n,
              round(sum(coalesce(r.ended_at,strftime('%s','now'))-r.started_at)/60.0,0) mins,
              sum(r.goal_reached) solved
       from projects parent join projects p on p.parent_id=parent.id
       join runs r on r.project_id=p.id
       where parent.kind='benchmark' group by parent.id order by parent.created_at desc limit 6"""):
    print(f"  {r['pid']} runs={r['n']:3d} solved={r['solved']:3d} wall={r['mins']}min")

h("J. workspace 大文件跨题重复（>=8MB，按 md5）")
big = []
for root, _, fs in os.walk("data/workspaces"):
    for f in fs:
        p = os.path.join(root, f)
        try:
            s = os.path.getsize(p)
        except OSError:
            continue
        if s >= 8 * 1048576:
            big.append((s, p))
big.sort(reverse=True)
print(f"  >=8MB 文件 {len(big)} 个，合计 {mb(sum(s for s, _ in big))}")
hsh = defaultdict(list)
for s, p in big:
    try:
        with open(p, "rb") as fh:
            hsh[hl.md5(fh.read()).hexdigest()].append((s, p))
    except OSError:
        pass
waste = [(v, k) for k, v in hsh.items() if len(v) > 1]
waste.sort(key=lambda kv: -kv[0][0][0] * (len(kv[0]) - 1))
print(f"  跨题/题内重复组 {len(waste)}，可回收 {mb(sum(s*(len(g)-1) for g in (w[0] for w in waste) for s, _ in g))}")
for g, k in waste[:6]:
    print(f"    {g[0][0]//1048576:4d}M x{len(g)}  {g[0][1]}")
    for s, p in g[1:3]:
        print(f"          dup: {p}")

h("K. 日志")
for f in ["data/logs/backend.log", "data/logs/backend.err.log", "data/logs/frontend.err.log"]:
    if os.path.exists(f):
        print(f"  {f}: {mb(os.path.getsize(f))}")
print("  (无 logrotate 迹象，frontend.log 为 0 但 err 1.6M)")
