#!/usr/bin/env python3
"""生成托管镜像用的「知识种子库」：只带跨场经验，不带历史战况。

## 为什么要种子库

P34~P40 的全部沉淀都在 `backend/data/ctfagent.db` 的 `memory` 表里
（lesson / episode）。而 `.dockerignore` 排除了 `backend/data`，镜像里本来没有它 ——
直接打包会丢掉 786 条 lesson、526 条战役原子（原子在 tools/ 里，能带走）。

但整库 110MB 里绝大部分是历史题目数据（projects/runs/events/nodes/http_exchanges），
打包进去会让托管容器一启动就去续跑旧项目，必须清掉。

## 做什么

1. `VACUUM INTO` 复制一份（保留完整 schema）；
2. 清空所有「战况」表，只留 `memory`（跨场经验）与 `schema_kv`（版本）；
3. 输出到 `deploy/hosted-seed/ctfagent.db`。

用法：python3 tools/make_hosted_seed.py [--src backend/data/ctfagent.db]
"""
from __future__ import annotations

import os
import sqlite3
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
SRC = REPO / "backend" / "data" / "ctfagent.db"
OUT = REPO / "deploy" / "hosted-seed" / "ctfagent.db"

# 只保留「跨场经验」；其余都是历史战况
KEEP = {"memory", "schema_kv", "sqlite_sequence"}


def main(argv: list[str]) -> int:
    src = SRC
    for i, a in enumerate(argv):
        if a == "--src" and i + 1 < len(argv):
            src = Path(argv[i + 1])
    if not src.is_file():
        print(f"[skip] 找不到源库 {src}")
        return 1
    OUT.parent.mkdir(parents=True, exist_ok=True)
    tmp = OUT.with_suffix(".tmp")
    for p in (OUT, tmp):
        try:
            p.unlink()
        except OSError:
            pass
    conn = sqlite3.connect(str(src))
    try:
        conn.execute("VACUUM INTO ?", (str(tmp),))
    finally:
        conn.close()
    seed = sqlite3.connect(str(tmp))
    try:
        rows = seed.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        tables = [r[0] for r in rows if not str(r[0]).startswith("sqlite_")]
        cleared = []
        for t in tables:
            if t in KEEP:
                continue
            try:
                seed.execute(f"DELETE FROM {t}")
                cleared.append(t)
            except sqlite3.Error as e:
                print(f"  [warn] 清空 {t} 失败：{e}")
        seed.commit()
        try:
            seed.execute("VACUUM")
        except sqlite3.Error:
            pass
        lessons = seed.execute("SELECT COUNT(*) FROM memory WHERE kind='lesson'").fetchone()[0]
        eps = seed.execute("SELECT COUNT(*) FROM memory WHERE kind='episode'").fetchone()[0]
        projects = seed.execute("SELECT COUNT(*) FROM projects").fetchone()[0]
    finally:
        seed.close()
    os.replace(tmp, OUT)
    size_mb = OUT.stat().st_size / 1024 / 1024
    print(f"[seed] {OUT}  {size_mb:.1f} MB")
    print(f"[seed] lesson {lessons} 条、episode {eps} 条、projects {projects} 个（应为 0）")
    print(f"[seed] 已清空战况表 {len(cleared)} 张：{', '.join(cleared[:12])}…")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
