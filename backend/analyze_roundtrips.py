"""每题维度汇总：往返次数 / 时长 / 结果，找速度与浪费的主因（只读）。"""
import sqlite3
import statistics as st
from collections import Counter

c = sqlite3.connect("data/ctfagent.db")
c.row_factory = sqlite3.Row
q = lambda s, a=(): c.execute(s, a).fetchall()

nm = {r["id"]: r["name"] for r in q("select id,name from projects")}
dur = {}
for r in q("select project_id,turns,started_at,ended_at from runs where ended_at is not null"):
    d = float(r["ended_at"]) - float(r["started_at"])
    if d > 0:
        # 所有尝试都消耗真实时间，不能只保留最长 run。
        dur[r["project_id"]] = dur.get(r["project_id"], 0) + d

ev = {}
for r in q("select project_id,type,count(*) n from events group by project_id,type"):
    ev.setdefault(r["project_id"], Counter())[r["type"]] = r["n"]
hx = {r["project_id"]: r["n"] for r in q("select project_id,count(*) n from http_exchanges group by project_id")}
fl = {r["project_id"]: r["n"] for r in q("select project_id,count(*) n from flags where correct=1 group by project_id")}


def med(xs):
    return st.median(xs) if xs else 0


print("=" * 80)
print("① 每题活动事件 / 真实 LLM 调用（usage）/ 累计时长")
print("=" * 80)
rows = []
for pid, d in dur.items():
    e = ev.get(pid) or Counter()
    rows.append({
        "pid": pid, "name": nm.get(pid, pid), "dur": d,
        "thought": e["thought"], "tool": e["tool"], "rt": e["thought"] + e["tool"],
        # usage 才对应 Pi assistant message_end 的真实模型调用；旧数据没有时显示 0，
        # 不用 thought 流式分片冒充 LLM 往返。
        "llm": e["usage"],
        "http": hx.get(pid, 0), "flag": fl.get(pid, 0),
    })
print(f"  样本 {len(rows)} 题")
for k in ("thought", "tool", "rt", "llm", "http"):
    xs = [r[k] for r in rows]
    print(f"  {k:8s} 中位 {med(xs):6.0f}  均值 {st.mean(xs):6.1f}  p90 {sorted(xs)[int(len(xs)*0.9)]:5d}  max {max(xs)}")
print(f"  时长中位 {med([r['dur'] for r in rows])/60:.1f} 分钟")
# 活动事件速率，不是 LLM 往返速率。
rate = [r["rt"] / (r["dur"] / 60) for r in rows if r["dur"] > 30 and r["rt"] > 0]
if rate:
    print(f"  活动事件速率中位 {med(rate):.0f} 次/分钟（thought/tool 事件，不等于模型调用）")

print()
print("=" * 80)
print("② 失分题（0 flag）的时间成本")
print("=" * 80)
zero = [r for r in rows if r["flag"] == 0]
ok = [r for r in rows if r["flag"] > 0]
print(f"  0 flag {len(zero)} 题，总耗时 {sum(r['dur'] for r in zero)/60:.0f} 分钟，"
      f"中位 {med([r['dur'] for r in zero])/60:.1f}")
print(f"  有 flag {len(ok)} 题，总耗时 {sum(r['dur'] for r in ok)/60:.0f} 分钟，"
      f"中位 {med([r['dur'] for r in ok])/60:.1f}")
print("  0 flag 里耗时 top10:")
for r in sorted(zero, key=lambda x: -x["dur"])[:10]:
    print(f"    {r['name']:16s} {r['dur']/60:5.1f} 分钟  活动 {r['rt']:5d}  http {r['http']:4d}")

print()
print("=" * 80)
print("③ 有 flag 的题里，活动事件超标（效率差）的")
print("=" * 80)
eff = [r for r in rows if r["flag"] > 0]
for r in sorted(eff, key=lambda x: -(x["rt"] / max(1, x["flag"])))[:10]:
    print(f"    {r['name']:16s} {r['dur']/60:5.1f} 分钟  flag {r['flag']:2d}  "
          f"活动 {r['rt']:5d}  每 flag 活动 {r['rt']/max(1,r['flag']):5.0f}")
