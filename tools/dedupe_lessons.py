#!/usr/bin/env python3
"""lesson 语义去重（P38，一次性迁移）。

## 背景

P34 把 `lesson_key` 从「链指纹」改成「手法指纹」后，粒度对了，但指纹按**字面**
计算 —— 图谱标题里的 `（idor）`/`（vuln）`/`（info_disclosure）` 分类后缀会让
同一手法落成多条。XBOW 那轮实测：168 条带手法的 lesson 里 **12 组 26 条**属此类。

`fact_key` 已加归一化（剥括号后缀 + 去标点）。本脚本把**存量**按新指纹重算、
同组合并，只保留一条。

## 做什么

1. 只处理 `idea` 非空的 lesson（骨架 lesson 的 key 是链/战术，语义不同，不动）；
2. 每个重算 `new_key = fact_key(idea)`；
3. 同 key 合并：wins 求和（封顶 50）、fails 求和、uses 取大、
   when/techniques 取并集、source_episode_ids 取并集（保留最近 12 个）；
4. 幸存者 = wins 最高者（并列取创建最早）。

## 用法

    cd backend && ../.venv/bin/python ../tools/dedupe_lessons.py          # 干跑
    cd backend && ../.venv/bin/python ../tools/dedupe_lessons.py --apply  # 落库
"""
from __future__ import annotations

import json
import sqlite3
import sys
from collections import defaultdict
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
BACKEND = REPO / "backend"
DB = BACKEND / "data" / "ctfagent.db"

sys.path.insert(0, str(BACKEND))

from ctfagent.memory.successdistill import fact_key  # noqa: E402

_MAX_WINS = 50
_MAX_EPISODES = 12


def _dumps(obj) -> str:
    return json.dumps(obj, ensure_ascii=False)


def _loads(raw) -> dict:
    try:
        d = json.loads(raw or "{}")
    except Exception:
        return {}
    return d if isinstance(d, dict) else {}


def _merge_into(base: dict, other: dict) -> dict:
    out = dict(base)
    out["wins"] = min(_MAX_WINS, int(base.get("wins") or 0) + int(other.get("wins") or 0))
    out["fails"] = int(base.get("fails") or 0) + int(other.get("fails") or 0)
    out["uses"] = max(int(base.get("uses") or 0), int(other.get("uses") or 0))
    for k in ("when", "techniques", "cues"):
        merged = list(base.get(k) or [])
        for x in other.get(k) or []:
            if x not in merged:
                merged.append(x)
        out[k] = merged[:8]
    eps = list(base.get("source_episode_ids") or [])
    for x in other.get("source_episode_ids") or []:
        if x and x not in eps:
            eps.append(x)
    out["source_episode_ids"] = eps[-_MAX_EPISODES:]
    # 文本字段：保留内容更长的那个（信息更全）
    for k in ("idea", "method", "rule", "route", "chain"):
        a, b = str(base.get(k) or ""), str(other.get(k) or "")
        out[k] = a if len(a) >= len(b) else b
    return out


def main(argv: list[str]) -> int:
    apply = "--apply" in argv
    if not DB.is_file():
        print(f"[skip] 找不到 {DB}")
        return 1
    conn = sqlite3.connect(str(DB))
    conn.row_factory = sqlite3.Row
    try:
        rows = [dict(r) for r in conn.execute(
            "SELECT id, content, tags FROM memory WHERE kind='lesson'"
        )]
        groups: dict[str, list[dict]] = defaultdict(list)
        skipped = 0
        for r in rows:
            c = _loads(r["content"])
            idea = str(c.get("idea") or "").strip()
            if not idea:
                skipped += 1
                continue
            k = fact_key(idea)
            if not k:
                skipped += 1
                continue
            groups[k].append({"row": r, "content": c, "key": k})

        dup_groups = {k: v for k, v in groups.items() if len(v) > 1}
        merge_rows = sum(len(v) for v in dup_groups.values())
        print(f"lesson 总数 {len(rows)}｜带手法可分组的 {len(rows) - skipped}｜"
              f"骨架/无手法跳过 {skipped}")
        print(f"重复组 {len(dup_groups)} 组，涉及 {merge_rows} 条"
              f"（合并后剩 {len(dup_groups)} 条，净减 {merge_rows - len(dup_groups)}）")

        # 只是 key 变了（组内唯一）也要更新，保证下次同手法能命中
        rename = 0
        for k, items in groups.items():
            if len(items) == 1:
                cur = str(items[0]["content"].get("lesson_key") or "")
                if cur != k:
                    rename += 1
        print(f"另需改写指纹（组内唯一但 key 变了）的 {rename} 条")
        if not apply:
            print("\n[干跑] 未写库。样本：")
            for k, items in list(dup_groups.items())[:3]:
                print(f"  key {k}: {len(items)} 条")
                for it in items[:4]:
                    print(f"    - wins={it['content'].get('wins')} "
                          f"{str(it['content'].get('idea'))[:78]}")
            print("\n加 --apply 落库。")
            return 0

        deleted = updated = 0
        for k, items in groups.items():
            # 稳定排序：wins 高的当幸存者，并列时保留扫描顺序更早的那条
            items.sort(key=lambda it: -int(it["content"].get("wins") or 0))
            base = items[0]
            merged = base["content"]
            for other in items[1:]:
                merged = _merge_into(merged, other["content"])
            merged["lesson_key"] = k
            tags = json.dumps(
                [f"lesson_key:{k}"]
                + [f"when:{w}" for w in (merged.get("when") or [])[:6]],
                ensure_ascii=False,
            )
            conn.execute(
                "UPDATE memory SET content=?, tags=? WHERE id=?",
                (_dumps(merged), tags, base["row"]["id"]),
            )
            updated += 1
            for other in items[1:]:
                conn.execute("DELETE FROM memory WHERE id=?", (other["row"]["id"],))
                deleted += 1
        conn.commit()
        total = conn.execute("SELECT COUNT(*) FROM memory WHERE kind='lesson'").fetchone()[0]
        print(f"\n[落库] 改写 {updated} 条，删除重复 {deleted} 条，lesson 总数现在 {total}")
        empty = 0
        for r in conn.execute("SELECT content FROM memory WHERE kind='lesson'"):
            c = _loads(r["content"])
            if not str(c.get("idea") or "").strip():
                empty += 1
        print(f"[落库] 其中骨架（idea 空）{empty} 条，带手法 {total - empty} 条")
        return 0
    finally:
        conn.close()


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
