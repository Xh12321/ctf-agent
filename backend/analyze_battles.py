"""ctf-agent 全量战况分析（只读）。输出用于找提升点。"""
import json
import sqlite3
import statistics as st
from collections import Counter, defaultdict

c = sqlite3.connect("data/ctfagent.db")
c.row_factory = sqlite3.Row


def q(sql, args=()):
    return c.execute(sql, args).fetchall()


print("=" * 78)
print("① 每题累计耗时 / 回合数（所有 run 求和）")
print("=" * 78)
rows = q("""
select p.id, p.name, p.parent_id, r.turns, r.started_at, r.ended_at, r.status
from runs r join projects p on p.id = r.project_id
where r.ended_at is not null and r.started_at is not null
""")
per = {}
for r in rows:
    d = float(r["ended_at"]) - float(r["started_at"])
    if d <= 0:
        continue
    per.setdefault(r["id"], []).append((d, int(r["turns"] or 0), r["status"]))
# 重试/让槽都消耗真实时间，不能只取最长 run 而隐去其它尝试的成本。
# 状态仅用于展示，取最长 run 的状态；时长与回合始终累计所有 run。
per = {
    k: (sum(x[0] for x in v), sum(x[1] for x in v), max(v)[2])
    for k, v in per.items()
}
durs = [v[0] for v in per.values()]
turns = [v[1] for v in per.values()]
if durs:
    print(f"  样本 {len(durs)} 题")
    print(f"  时长 min/中位/均值/max = {min(durs)/60:.1f} / {st.median(durs)/60:.1f} / "
          f"{st.mean(durs)/60:.1f} / {max(durs)/60:.1f} 分钟")
    print(f"  回合 min/中位/均值/max = {min(turns)} / {int(st.median(turns))} / "
          f"{st.mean(turns):.1f} / {max(turns)}")
    print(f"  单回合中位耗时 = {st.median([d / max(1, t) for d, t in zip(durs, turns)])/60:.2f} 分钟")
    slow = sorted(per.items(), key=lambda kv: -kv[1][0])[:8]
    nm = {r["id"]: r["name"] for r in q("select id,name from projects")}
    print("  最慢 8 题：")
    for pid, (d, t, s) in slow:
        print(f"    {nm.get(pid,pid):16s} {d/60:6.1f} 分钟  回合 {t:3d}   {s}")

print()
print("=" * 78)
print("② 攻击图密度（决定 lesson 能否注入、模型是否有结构感）")
print("=" * 78)
buckets = Counter()
thin = []
nm = {r["id"]: r["name"] for r in q("select id,name from projects")}
for r in q("select project_id, count(*) n from nodes group by project_id"):
    n = r["n"]
    b = "0" if n == 0 else "1-2" if n <= 2 else "3-5" if n <= 5 else "6-10" if n <= 10 else "11-20" if n <= 20 else "20+"
    buckets[b] += 1
    if n <= 3:
        thin.append((nm.get(r["project_id"], r["project_id"]), n))
for b in ("0", "1-2", "3-5", "6-10", "11-20", "20+"):
    print(f"  节点数 {b:6s}: {buckets[b]:3d} 题")
print(f"  ≤3 节点的题：{len(thin)} 个  {[x[0] for x in thin[:10]]}")

print()
print("=" * 78)
print("③ HTTP 行为：重复率 / 状态码 / 方法")
print("=" * 78)
ex = q("select project_id, method, url, status, request_body, response_body from http_exchanges")
print(f"  总请求 {len(ex)}")
pairs = Counter()
byq = defaultdict(list)
for r in ex:
    sig = (r["method"], r["url"], r["request_body"] or "")
    byq[r["project_id"]].append(sig)
dupe = 0
for pid, lst in byq.items():
    cnt = Counter(lst)
    dupe += sum(v - 1 for v in cnt.values() if v > 1)
print(f"  重复(方法+URL+请求体相同) {dupe} = {dupe/max(1,len(ex)):.0%}")
stt = Counter(int(r["status"] or 0) for r in ex)
print(f"  状态码分布: {[(k, v) for k, v in stt.most_common(10)]}")
print(f"  4xx 占比 {sum(v for k,v in stt.items() if 400<=k<500)/max(1,len(ex)):.0%}"
      f"   5xx {sum(v for k,v in stt.items() if 500<=k<600)/max(1,len(ex)):.0%}")
print(f"  方法: {Counter(r['method'] for r in ex).most_common()}")

print()
print("=" * 78)
print("④ 意图（hypothesis）效率")
print("=" * 78)
it = q("select status, strategy_key, attempt_count, est_success from intents")
print(f"  总意图 {len(it)}")
print(f"  状态: {Counter(r['status'] for r in it).most_common()}")
att = [int(r["attempt_count"] or 0) for r in it]
print(f"  attempt_count 合计 {sum(att)}，均值 {st.mean(att):.2f}，max {max(att)}，"
      f"≥5 次的意图 {sum(1 for a in att if a>=5)} 个")
tac = Counter((r["strategy_key"] or "").split("::")[-1] for r in it)
print(f"  tactic top10: {tac.most_common(10)}")
fail = Counter((r["strategy_key"] or "").split("::")[-1] for r in it if r["status"] == "disproved")
print(f"  被否证 top10: {fail.most_common(10)}")

print()
print("=" * 78)
print("⑤ 事件构成（找空转/报错）")
print("=" * 78)
ev = Counter(r["type"] for r in q("select type from events"))
print(f"  事件总数 {sum(ev.values())}，类型: {ev.most_common(15)}")

print()
print("=" * 78)
print("⑥ findings 验证链路")
print("=" * 78)
f = q("select verification_status, secondary_verified, redteam_rating, disposition from findings")
print(f"  findings {len(f)}")
print(f"  verification_status: {Counter(r['verification_status'] for r in f).most_common()}")
print(f"  secondary_verified: {Counter(str(r['secondary_verified']) for r in f).most_common()}")
print(f"  redteam_rating: {Counter(r['redteam_rating'] for r in f).most_common(6)}")

print()
print("=" * 78)
print("⑦ flags / 答题结果")
print("=" * 78)
fl = q("select project_id, correct, submitted, awarded from flags")
print(f"  flags {len(fl)}  正确 {sum(1 for r in fl if r['correct'])}  "
      f"已提交 {sum(1 for r in fl if r['submitted'])}  得分 {sum(int(r['awarded'] or 0) for r in fl)}")
