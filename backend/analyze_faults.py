"""故障事件聚类（只读）：Pi 启动失败 / 超时 / 用户手动停 / 复核空转。"""
import json
import re
import sqlite3
from collections import Counter, defaultdict

c = sqlite3.connect("data/ctfagent.db")
c.row_factory = sqlite3.Row
q = lambda s, a=(): c.execute(s, a).fetchall()
nm = {r["id"]: r["name"] for r in q("select id,name from projects")}

print("=" * 80)
print("① 故障消息聚类（log/status/error 事件）")
print("=" * 80)
pat = [
    ("Pi 启动失败", r"Pi 启动失败"),
    ("扩展加载失败", r"Failed to load extension"),
    ("超时", r"超时|timed out|Timeout"),
    ("连接被拒/不可达", r"Connection refused|不可达|502|上游未起"),
    ("硬停", r"硬停"),
    ("图空转", r"图空转"),
    ("停滞", r"停滞"),
    ("用户手动停", r"user_stop"),
    ("模型切换", r"升级模型|换模型|escalat"),
    ("复核次数上限", r"已试 \d+ 次仍未写回"),
    ("上下文超限", r"context|token 超|too long"),
]
hits = Counter()
proj_of = defaultdict(set)
for r in q("select project_id,type,payload from events where type in ('log','status','steer','supervisor')"):
    s = str(r["payload"] or "")
    for tag, rx in pat:
        if re.search(rx, s, re.I):
            hits[tag] += 1
            proj_of[tag].add(r["project_id"])
for tag, _ in pat:
    print(f"  {tag:14s} 事件 {hits[tag]:5d}   涉及题 {len(proj_of[tag]):3d}")

print()
print("=" * 80)
print("② Pi 启动失败 / 扩展加载失败 的原文")
print("=" * 80)
seen = set()
for r in q("select project_id,payload from events where payload like '%Failed to load extension%' limit 200"):
    s = str(r["payload"] or "")
    key = s[:120]
    if key in seen:
        continue
    seen.add(key)
    print(f"  [{nm.get(r['project_id'], r['project_id'])}] {s[:300]}")
    if len(seen) > 8:
        break

print()
print("=" * 80)
print("③ run 结束方式")
print("=" * 80)
print(f"  runs.status: {Counter(r['status'] for r in q('select status from runs')).most_common()}")
st = Counter()
for r in q("select payload from events where type='status'"):
    try:
        d = json.loads(r["payload"] or "{}")
    except Exception:
        continue
    s = str(d.get("status") or "")
    if s:
        st[s] += 1
print(f"  status 事件: {st.most_common(12)}")

print()
print("=" * 80)
print("④ 复核空转（同一 finding 反复评级）")
print("=" * 80)
cnt = Counter()
for r in q("select project_id,payload from events where type='finding_review'"):
    try:
        d = json.loads(r["payload"] or "{}")
    except Exception:
        d = {}
    key = str(d.get("finding_id") or d.get("id") or "")
    if key:
        cnt[(r["project_id"], key)] += 1
worst = cnt.most_common(8)
print("  同一条 finding 的复核事件最多：")
for (pid, fid), n in worst:
    print(f"    {nm.get(pid, pid):16s} {fid:22s} {n:3d} 次")
