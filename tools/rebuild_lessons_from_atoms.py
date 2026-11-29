#!/usr/bin/env python3
"""从 campaign_atoms.json 重建 lesson（P34 迁移，一次性）。

## 背景

P34 修好了 `successdistill.build_success_lesson` 的粒度缺陷（`lesson_key`
退化成 chain，196 条手法塌进 1 条 lesson，`wins=2656`）。但**已入库的数据
不会自动修复** —— 被覆盖掉的 195 条 idea 已经从 memory 表里消失。

好在 `tools/deskb_data/campaign_atoms.json` 里存着同一批 `facts` 的另一份
副本（P31-1(A) 的回流路径），所以可以**不重跑任何一场比赛**，直接用它反推
出 196 条独立 lesson。

## 做什么

1. 逐个 atom → `build_success_lesson(facts=[atom], chain="")` → `scrub_lesson`；
2. 按 `lesson_key`（= `fact_key(atom)`）去重，已存在的跳过（幂等）；
3. 新建行写入 `memory`（kind=lesson, outcome=playbook）；
4. **去污染**：把 `wins > 50` 的历史 lesson 重置为 `wins=1/uses=1`，
   置信度按 P34 新口径重算（那条 2656 就是 key 退化留下的）。

## 用法

    cd backend && ../.venv/bin/python ../tools/rebuild_lessons_from_atoms.py          # 干跑
    cd backend && ../.venv/bin/python ../tools/rebuild_lessons_from_atoms.py --apply  # 落库

干跑只打印统计与前 3 条样本，不写库。
"""
from __future__ import annotations

import json
import sqlite3
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
BACKEND = REPO / "backend"
ATOMS = REPO / "tools" / "deskb_data" / "campaign_atoms.json"
DB = BACKEND / "data" / "ctfagent.db"

sys.path.insert(0, str(BACKEND))

from ctfagent.memory.successdistill import build_success_lesson, fact_key  # noqa: E402
from ctfagent.memory.methodology import scrub_lesson  # noqa: E402

try:  # 置信度口径跟主代码保持一致，取不到就退化成 P34 算出来的 0.53
    from ctfagent.memory.evolve import _confidence  # noqa: E402
except Exception:  # pragma: no cover
    def _confidence(wins: int, fails: int, uses: int) -> float:  # type: ignore
        return 0.53

WINS_POLLUTED = 50   # 正常 lesson 的 wins 是个位数；超过即视为 key 退化的污染


def load_atoms() -> list[str]:
    raw = json.loads(ATOMS.read_text(encoding="utf-8"))
    rows = raw.get("atoms") if isinstance(raw, dict) else raw
    out: list[str] = []
    for a in rows or []:
        text = str((a or {}).get("atom") if isinstance(a, dict) else a).strip()
        if text:
            out.append(text)
    return out


def build_rows(atoms: list[str]) -> tuple[list[dict], dict]:
    stat = {"atoms": len(atoms), "too_short": 0, "scrub_dropped": 0, "dup": 0}
    seen: set[str] = set()
    rows: list[dict] = []
    for atom in atoms:
        if len(atom) < 12:
            stat["too_short"] += 1
            continue
        draft = build_success_lesson(facts=[atom], chain="")
        s = scrub_lesson(draft) if draft else None
        if not s or not s.get("idea"):
            stat["scrub_dropped"] += 1
            continue
        key = str(s.get("lesson_key") or "").strip()
        if not key:
            stat["scrub_dropped"] += 1
            continue
        if key in seen:
            stat["dup"] += 1
            continue
        seen.add(key)
        rows.append(s)
    stat["usable"] = len(rows)
    return rows, stat


def existing_keys(conn: sqlite3.Connection) -> set[str]:
    out: set[str] = set()
    for (tags,) in conn.execute("SELECT tags FROM memory WHERE kind='lesson'"):
        try:
            for t in json.loads(tags or "[]"):
                t = str(t)
                if t.startswith("lesson_key:"):
                    out.add(t.split(":", 1)[1])
        except Exception:
            continue
    return out


def depollute(conn: sqlite3.Connection, *, apply: bool) -> list[dict]:
    """wins 异常高的历史 lesson 重置（key 退化留下的计数垃圾）。

    同时把它的 `lesson_key` 从「链指纹」改成「手法指纹」—— 否则它永远
    停在退化 key 上，后续同类手法还会往它身上累加。
    """
    fixed: list[dict] = []
    for mid, content, tags in list(conn.execute(
        "SELECT id, content, tags FROM memory WHERE kind='lesson'"
    )):
        try:
            c = json.loads(content or "{}")
        except Exception:
            continue
        if not isinstance(c, dict):
            continue
        wins = int(c.get("wins") or 0)
        if wins <= WINS_POLLUTED:
            continue
        idea = str(c.get("idea") or "").strip()
        new_key = fact_key(idea) or str(c.get("lesson_key") or "")
        fixed.append({"id": mid, "wins": wins, "idea": idea[:60],
                      "old_key": str(c.get("lesson_key") or ""), "new_key": new_key})
        if not apply:
            continue
        c["wins"] = 1
        c["fails"] = int(c.get("fails") or 0)
        c["uses"] = max(1, int(c.get("uses") or 1))
        c["confidence"] = _confidence(1, c["fails"], c["uses"])
        if new_key:
            c["lesson_key"] = new_key
        tags = json.dumps(
            ([f"lesson_key:{new_key}"] if new_key else [])
            + [f"when:{w}" for w in (c.get("when") or [])[:6]],
            ensure_ascii=False,
        )
        conn.execute(
            "UPDATE memory SET content=?, tags=? WHERE id=?",
            (json.dumps(c, ensure_ascii=False), tags, mid),
        )
    return fixed


def refresh_row(conn: sqlite3.Connection, row: dict) -> bool:
    """已入库的手法：用 P34 重新算出的 when/rule 刷新（保留 wins/uses）。

    P34 第一版迁移时 `build_success_lesson` 还没产出 `when`，那批行躺着一个
    空的 when，strict 打分永远 0 分。这里补上。
    """
    key = str(row.get("lesson_key") or "")
    if not key:
        return False
    got = conn.execute(
        "SELECT id, content FROM memory WHERE kind='lesson' AND tags LIKE ? LIMIT 1",
        (f"%lesson_key:{key}%",),
    ).fetchone()
    if not got:
        return False
    mid, content = got
    try:
        c = json.loads(content or "{}")
    except Exception:
        c = {}
    if not isinstance(c, dict):
        c = {}
    before = list(c.get("when") or [])
    after = list(row.get("when") or [])
    if before == after:
        return False
    c["when"] = after
    if row.get("rule"):
        c["rule"] = row["rule"]
    c["idea"] = c.get("idea") or row.get("idea") or ""
    c["method"] = c.get("method") or row.get("method") or ""
    c["target_fp"] = row.get("target_fp") or c.get("target_fp") or "*"
    tags = json.dumps(
        [f"lesson_key:{key}"] + [f"when:{w}" for w in after[:6]],
        ensure_ascii=False,
    )
    conn.execute(
        "UPDATE memory SET content=?, tags=? WHERE id=?",
        (json.dumps(c, ensure_ascii=False), tags, mid),
    )
    return True


def main(argv: list[str]) -> int:
    apply = "--apply" in argv
    if not ATOMS.is_file():
        print(f"[skip] 找不到 {ATOMS}")
        return 1
    if not DB.is_file():
        print(f"[skip] 找不到 {DB}")
        return 1
    rows, stat = build_rows(load_atoms())
    print(f"atoms={stat['atoms']} 可用={stat['usable']} "
          f"太短={stat['too_short']} scrub丢弃={stat['scrub_dropped']} 重复={stat['dup']}")

    conn = sqlite3.connect(str(DB))
    try:
        polluted = depollute(conn, apply=apply)
        if polluted:
            print(f"去污染 wins>{WINS_POLLUTED}: {len(polluted)} 条")
            for p in polluted[:5]:
                print(f"  - {p['id']} wins={p['wins']} key {p['old_key']} → {p['new_key']}")
                print(f"    idea={p['idea']!r}")
        else:
            print("去污染：无")

        have = existing_keys(conn)
        fresh = [r for r in rows if r.get("lesson_key") not in have]
        stale = [r for r in rows if r.get("lesson_key") in have]
        print(f"已入库={len(stale)} 待插入={len(fresh)}（已入库的会刷新 when 信号）")

        if not apply:
            print("\n[干跑] 未写库。样本：")
            for r in fresh[:3]:
                print(f"  key={r.get('lesson_key')} idea={str(r.get('idea'))[:70]!r}")
                print(f"      rule={str(r.get('rule'))[:100]!r}")
            print("\n加 --apply 落库。")
            return 0

        now = time.time()
        inserted = 0
        refreshed = 0
        for r in stale:
            try:
                if refresh_row(conn, r):
                    refreshed += 1
            except Exception as e:
                print(f"  [warn] 刷新失败 {r.get('lesson_key')}: {e}")
        for r in fresh:
            key = r["lesson_key"]
            mid = "m_" + key
            while conn.execute("SELECT 1 FROM memory WHERE id=?", (mid,)).fetchone():
                mid += "x"
            tags = json.dumps([f"lesson_key:{key}"], ensure_ascii=False)
            conn.execute(
                "INSERT INTO memory(id, project_id, target_fp, version, kind, tags,"
                " content, outcome, created_at) VALUES(?,?,?,?,?,?,?,?,?)",
                (mid, None, r.get("target_fp") or "*", 1, "lesson", tags,
                 json.dumps(r, ensure_ascii=False), "playbook", now),
            )
            inserted += 1
        conn.commit()
        print(f"\n[落库] 新插入 {inserted} 条，刷新 when {refreshed} 条，去污染 {len(polluted)} 条。")
        total = conn.execute("SELECT COUNT(*) FROM memory WHERE kind='lesson'").fetchone()[0]
        print(f"[落库] lesson 总数现在 {total}")
        return 0
    finally:
        conn.close()


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
