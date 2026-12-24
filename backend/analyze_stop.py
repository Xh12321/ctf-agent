"""0-flag 题的停因分布（只读）。"""
import json
import sqlite3
from collections import Counter

c = sqlite3.connect("data/ctfagent.db")
c.row_factory = sqlite3.Row
q = lambda s, a=(): c.execute(s, a).fetchall()
nm = {r["id"]: r["name"] for r in q("select id,name from projects")}

zero = [r["project_id"] for r in q("""
    select p.id as project_id from projects p
    where exists(select 1 from runs r where r.project_id=p.id)
      and not exists(select 1 from flags f where f.project_id=p.id and f.correct=1)
""")]
print(f"0-flag 题（无任何平台已接受 flag）{len(zero)} 个")

print()
print("=" * 80)
print("① 停因：status / log 事件里的收口语")
print("=" * 80)
reasons = Counter()
for pid in zero:
    for r in q("select type,payload from events where project_id=? and type in "
               "('status','log','supervisor') order by ts desc limit 400", (pid,)):
        try:
            d = json.loads(r["payload"] or "{}")
        except Exception:
            continue
        msg = str(d.get("message") or d.get("summary") or d.get("reason") or "")
        if not msg:
            continue
        for kw, tag in (
            ("硬停", "硬停(hard stop)"), ("hard", "硬停(hard stop)"),
            ("收口", "回合收口"), ("图空转", "图空转"), ("idle", "图空转"),
            ("不可达", "不可达/通道"), ("refused", "不可达/通道"), ("连接", "不可达/通道"),
            ("放弃", "放弃"), ("超时", "超时"), ("停滞", "停滞"),
            ("失败", "失败"), ("完成", "完成"),
        ):
            if kw in msg:
                reasons[tag] += 1
                reasons[tag + " | " + msg[:60]] += 0
                break
print(f"  关键词命中: {[(k, v) for k, v in reasons.most_common(12)]}")

print()
print("=" * 80)
print("② 每题最后 3 条 log/supervisor 消息（看它停在哪）")
print("=" * 80)
for pid in zero[:10]:
    print(f"\n  [{nm.get(pid, pid)}]")
    rows = q("select type,payload from events where project_id=? and type in "
             "('log','supervisor','status') order by ts desc limit 3", (pid,))
    for r in rows:
        try:
            d = json.loads(r["payload"] or "{}")
        except Exception:
            d = {}
        msg = str(d.get("message") or d.get("summary") or d.get("reason") or d)[:150]
        print(f"    {r['type']:10s} {msg}")
