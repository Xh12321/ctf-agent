#!/usr/bin/env python3
"""workspace 体积构成与可回收（只读）。"""
import hashlib
import os
from collections import defaultdict

WS = "data/workspaces"
tot = 0
by_dir = defaultdict(int)
sizes = []
for root, dirs, fs in os.walk(WS):
    for f in fs:
        p = os.path.join(root, f)
        try:
            s = os.path.getsize(p)
        except OSError:
            continue
        tot += s
        rel = os.path.relpath(p, WS)
        parts = rel.split(os.sep)
        key = parts[1] if len(parts) > 1 else "(root)"
        by_dir[key] += s
        sizes.append((s, p))

print(f"★ workspaces 合计 {tot/1048576:.0f}M，文件 {len(sizes)} 个，目录 {len(os.listdir(WS))}")
print("★ 按一级子目录：")
for k, v in sorted(by_dir.items(), key=lambda kv: -kv[1])[:10]:
    print(f"   {k:14s} {v/1048576:8.1f}M")

big = [(s, p) for s, p in sizes if s >= 4 * 1048576]
print(f"\n★ >=4MB 文件 {len(big)} 个，{sum(s for s, _ in big)/1048576:.0f}M")
h = defaultdict(list)
for s, p in big:
    try:
        with open(p, "rb") as fh:
            h[hashlib.md5(fh.read()).hexdigest()].append((s, p))
    except OSError:
        pass
groups = [(v) for v in h.values() if len(v) > 1]
reclaim = sum(v[0][0] * (len(v) - 1) for v in groups)
print(f"★ 重复内容组 {len(groups)} 组，可回收 {reclaim/1048576:.0f}M "
      f"（占 {reclaim/max(tot,1)*100:.0f}%）")
for v in sorted(groups, key=lambda v: -v[0][0] * (len(v) - 1))[:8]:
    print(f"   {v[0][0]/1048576:6.0f}M x{len(v)} {v[0][1]}")
    for s, p in v[1:3]:
        print(f"        {p}")

# .http_trace / logs 体积
trace = sum(s for s, p in sizes if p.endswith(".http_trace.jsonl"))
print(f"\n★ .http_trace.jsonl 合计 {trace/1048576:.1f}M")
