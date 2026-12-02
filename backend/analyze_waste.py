"""重复请求 / 固定探针 / 二次验证成本（只读）。"""
import json
import re
import sqlite3
from collections import Counter, defaultdict

c = sqlite3.connect("data/ctfagent.db")
c.row_factory = sqlite3.Row
q = lambda s, a=(): c.execute(s, a).fetchall()

print("=" * 80)
print("① 重复请求 top（方法+URL+请求体完全相同）")
print("=" * 80)
sig = Counter()
rows = q("select project_id, method, url, request_body from http_exchanges")
for r in rows:
    sig[(r["project_id"], r["method"], re.sub(r"https?://[^/]+", "", str(r["url"] or "")),
         (r["request_body"] or "")[:120])] += 1
dups = [(k, v) for k, v in sig.items() if v > 1]
dups.sort(key=lambda kv: -kv[1])
print(f"  重复组 {len(dups)} 组，多余请求 {sum(v-1 for _, v in dups)} 次")
for (pid, m, u, body), v in dups[:12]:
    print(f"    {v:3d}x {m:6s} {u[:70]:70s} body={body[:30]!r}")

print()
print("=" * 80)
print("② 固定探针：同一路径被多少台不同主机试过")
print("=" * 80)
host_path = defaultdict(set)
path_cnt = Counter()
for r in q("select url, status from http_exchanges"):
    u = str(r["url"] or "")
    m = re.match(r"https?://([^/:]+)(:\d+)?(/.*)?", u)
    if not m:
        continue
    host, path = m.group(1), (m.group(3) or "/")
    path_cnt[(path, int(r["status"] or 0))] += 1
    host_path[path].add(host)
print(f"{'路径':34s} {'请求次数':>6s} {'主机数':>5s}  状态分布")
for path, hosts in sorted(host_path.items(), key=lambda kv: -len(kv[1]))[:12]:
    sts = Counter()
    for (p, s), n in path_cnt.items():
        if p == path:
            sts[s] += n
    print(f"{path[:34]:34s} {sum(sts.values()):6d} {len(hosts):5d}  {dict(sts.most_common(3))}")

print()
print("=" * 80)
print("③ 二次验证成本 vs 产出")
print("=" * 80)
ev = Counter(r["project_id"] for r in q("select project_id from events where type='finding_review'"))
print(f"  finding_review 事件 {sum(ev.values())} 条，涉及 {len(ev)} 题，"
      f"单题最多 {max(ev.values()) if ev else 0}")
f = q("select id from findings")
sv = q("select secondary_verified, count(*) n from findings group by secondary_verified")
print(f"  findings {len(f)}，secondary_verified 分布 {[(r['secondary_verified'], r['n']) for r in sv]}")
rt = q("select redteam_rating, count(*) n from findings group by redteam_rating")
print(f"  redteam_rating 分布 {[(r['redteam_rating'], r['n']) for r in rt]}")

print()
print("=" * 80)
print("④ 意图池：生成 vs 消化")
print("=" * 80)
it = q("select status, from_keys, strategy_key, est_success from intents")
print(f"  open {sum(1 for r in it if r['status']=='open')} / 总 {len(it)}")
es = [float(r["est_success"] or 0) for r in it]
import statistics as st
print(f"  est_success 中位 {st.median(es):.2f}，>0.5 的 {sum(1 for x in es if x>0.5)} 条")
print(f"  没有任何来源键的意图 {sum(1 for r in it if not (r['from_keys'] or '').strip())}")
