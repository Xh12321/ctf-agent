"""用事件时间戳重算真实时长与往返密度（只读）。"""
import json
import sqlite3
import statistics as st
from collections import Counter

c = sqlite3.connect("data/ctfagent.db")
c.row_factory = sqlite3.Row
q = lambda s, a=(): c.execute(s, a).fetchall()
nm = {r["id"]: r["name"] for r in q("select id,name from projects")}

span = {}
cnt = {}
for r in q("select project_id, ts, type from events"):
    pid = r["project_id"]
    ts = float(r["ts"] or 0)
    lo, hi = span.get(pid, (ts, ts))
    span[pid] = (min(lo, ts), max(hi, ts))
    cnt.setdefault(pid, Counter())[r["type"]] += 1

print("=" * 80)
print("① 事件时间跨度（真实墙钟）与密度")
print("=" * 80)
rows = []
for pid, (lo, hi) in span.items():
    dur = hi - lo
    if dur <= 0:
        continue
    e = cnt[pid]
    rts = e["thought"] + e["tool"]
    rows.append((nm.get(pid, pid), dur, rts, e["thought"], e["tool"], e["http_exchanges"] if "http_exchanges" in e else 0))
durs = [r[1] for r in rows]
print(f"  样本 {len(rows)} 题，墙钟中位 {st.median(durs)/60:.1f} 分钟，"
      f"均值 {st.mean(durs)/60:.1f}，max {max(durs)/60:.1f}")
rates = [r[2] / (r[1] / 60) for r in rows if r[2] > 0]
print(f"  事件密度中位 {st.median(rates):.0f} 事件/分钟，p10 {sorted(rates)[int(len(rates)*0.1)]:.0f}，"
      f"p90 {sorted(rates)[int(len(rates)*0.9)]:.0f}")
print(f"  （若 ~60/分钟，说明 thought 事件是流式分片，不是一次 LLM 往返）")
print("  最长 6 题：")
for r in sorted(rows, key=lambda x: -x[1])[:6]:
    print(f"    {r[0]:16s} {r[1]/60:6.1f} 分钟  thought {r[3]:5d}  tool {r[4]:4d}  "
          f"{r[2]/(r[1]/60):5.0f} 事件/分")

print()
print("=" * 80)
print("② 采样事件 payload 结构")
print("=" * 80)
for t in ("thought", "tool", "tool_result"):
    r = q("select payload from events where type=? limit 1", (t,))
    if r:
        s = str(r[0]["payload"] or "")
        print(f"  {t}: {s[:220]}")

print()
print("=" * 80)
print("③ 同一秒内的事件数（判断是否流式分片）")
print("=" * 80)
for t in ("thought", "tool"):
    ts = [float(r["ts"] or 0) for r in q("select ts from events where type=? limit 20000", (t,))]
    if len(ts) < 10:
        continue
    bucket = Counter(int(x) for x in ts)
    multi = sum(v for v in bucket.values() if v > 1)
    print(f"  {t}: {len(ts)} 条，落在 {len(bucket)} 个整秒里，"
          f"同秒多条占 {multi/len(ts):.0%}，单秒最多 {max(bucket.values())} 条")
