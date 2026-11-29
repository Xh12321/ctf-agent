#!/usr/bin/env python3
"""把「平台提示 / 人工 steer」从历史事件里捞出来补进知识库（P40-2 补救）。

## 背景

P40-2 之前，`request_hint` 拿到的提示只活在当轮上下文里，既不落台账也不进知识库。
BCTF2026 那轮 5 道题用了平台提示（各扣 10%），但这些「判据型知识」全丢了。

好在模型当时往往把提示原文**抄进了思考**（如 bctf2026-35：
`【平台提示已买到…】提示原文：签名会被服务端模板引擎渲染…`），可以从 events 里捞回来。

## 做什么

1. 扫每个子项目的 thought/text，按 `提示原文：…` / `hint said …` 抽正文；
2. 写一条 `- [ENV] hint: …` 到该题工作区 `FINDINGS.md`（幂等）；
3. 直接生成 hint lesson（`origin=hint`，`when`=该题图信号）落 `memory` 表（幂等）。

## 用法

    cd backend && ../.venv/bin/python ../tools/backfill_hints.py          # 干跑
    cd backend && ../.venv/bin/python ../tools/backfill_hints.py --apply  # 落库
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
BACKEND = REPO / "backend"
DB = BACKEND / "data" / "ctfagent.db"
WS = BACKEND / "data" / "workspaces"

sys.path.insert(0, str(BACKEND))

from ctfagent.memory.methodology import graph_methodology_signals, scrub_lesson  # noqa: E402
from ctfagent.memory.successdistill import build_hint_lesson  # noqa: E402

# 提示原文的几种写法
_PATTERNS = [
    re.compile(r"提示原文[:：]\s*(?P<t>.{20,900}?)(?:\n\n|三条执行令|$)", re.S),
    re.compile(r"平台提示[^\n]{0,40}[:：]\s*(?P<t>.{20,900}?)(?:\n\n|$)", re.S),
    re.compile(r"hint\s+(?:said|says|text)[:：]\s*(?P<t>.{20,900}?)(?:\n\n|$)", re.S | re.I),
]


def _clean_hint(t: str) -> str:
    s = " ".join(str(t or "").split())
    s = re.sub(r"^[【\[].{0,30}[】\]]\s*", "", s)
    return s.strip()[:600]


def extract_hint(texts: list[str]) -> str:
    for t in texts:
        for rx in _PATTERNS:
            m = rx.search(t or "")
            if not m:
                continue
            got = _clean_hint(m.group("t"))
            if len(got) >= 20:
                return got
    return ""


def graph_signals(conn: sqlite3.Connection, pid: str) -> list[str]:
    try:
        rows = [dict(r) for r in conn.execute(
            "SELECT key,type,title,tags,detail FROM nodes WHERE project_id=?", (pid,))]
        nodes = []
        for r in rows:
            try:
                tags = json.loads(r.get("tags") or "[]")
            except Exception:
                tags = []
            nodes.append({"key": r.get("key"), "type": r.get("type"),
                          "title": r.get("title"), "tags": tags,
                          "detail": r.get("detail")})
        return sorted(graph_methodology_signals({"nodes": nodes}))[:8]
    except Exception:
        return []


def append_env_line(pid: str, hint: str) -> bool:
    p = WS / pid / "FINDINGS.md"
    line = f"- [ENV] hint: {hint}"
    try:
        old = p.read_text(encoding="utf-8") if p.is_file() else ""
    except OSError:
        old = ""
    if line[:120] in old:
        return False
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        with open(p, "a", encoding="utf-8") as f:
            if old and not old.endswith("\n"):
                f.write("\n")
            f.write(line + "\n")
        return True
    except OSError:
        return False


def main(argv: list[str]) -> int:
    apply = "--apply" in argv
    parent = ""
    for a in argv:
        if a.startswith("p_"):
            parent = a
    if not DB.is_file():
        print(f"[skip] 找不到 {DB}")
        return 1
    conn = sqlite3.connect(str(DB))
    conn.row_factory = sqlite3.Row
    try:
        if not parent:
            row = conn.execute(
                "SELECT parent_id FROM projects WHERE name LIKE 'bctf2026-%' AND parent_id IS NOT NULL"
                " ORDER BY created_at DESC LIMIT 1").fetchone()
            parent = str((row or {})[0] or "") if row else ""
        if not parent:
            print("[skip] 找不到父项目")
            return 1
        kids = {r["id"]: r["name"] for r in conn.execute(
            "SELECT id,name FROM projects WHERE parent_id=?", (parent,))}
        print(f"父项目 {parent}，子项目 {len(kids)}")
        total_ws = total_lesson = 0
        for pid, nm in sorted(kids.items(), key=lambda kv: kv[1]):
            texts = [str(r["payload"] or "") for r in conn.execute(
                "SELECT payload FROM events WHERE project_id=? AND type IN ('thought','text')"
                " ORDER BY ts", (pid,))]
            hint = extract_hint(texts)
            if not hint:
                continue
            sig = graph_signals(conn, pid)
            d = build_hint_lesson("hint", hint, when=sig)
            s = scrub_lesson(d) if d else None
            if not s:
                print(f"  {nm}: 抽到提示但 lesson 清洗失败 → 跳过")
                continue
            total_ws += 1
            total_lesson += 1
            print(f"  {nm}: hint {len(hint)} 字 | when={s.get('when')[:4]}")
            print(f"      {hint[:110]}")
            if not apply:
                continue
            append_env_line(pid, hint)
            key = str(s.get("lesson_key") or "")
            mid = "m_" + key
            exists = conn.execute(
                "SELECT id FROM memory WHERE kind='lesson' AND tags LIKE ?",
                (f"%lesson_key:{key}%",)).fetchone()
            tags = json.dumps(
                [f"lesson_key:{key}"] + [f"when:{w}" for w in (s.get("when") or [])[:6]],
                ensure_ascii=False)
            if exists:
                conn.execute(
                    "UPDATE memory SET content=?, tags=?, version=version+1 WHERE id=?",
                    (json.dumps(s, ensure_ascii=False), tags, exists[0]))
            else:
                while conn.execute("SELECT 1 FROM memory WHERE id=?", (mid,)).fetchone():
                    mid += "x"
                conn.execute(
                    "INSERT INTO memory(id, project_id, target_fp, version, kind, tags, content,"
                    " outcome, created_at) VALUES(?,?,?,?,?,?,?,?,?)",
                    (mid, None, s.get("target_fp") or "*", 1, "lesson", tags,
                     json.dumps(s, ensure_ascii=False), "playbook", time.time()))
        if apply:
            conn.commit()
            n = conn.execute("SELECT COUNT(*) FROM memory WHERE kind='lesson'").fetchone()[0]
            print(f"\n[落库] 补 {total_lesson} 条 hint lesson，lesson 总数现在 {n}")
        else:
            print(f"\n[干跑] 可补 {total_lesson} 条 hint lesson；加 --apply 落库")
        return 0
    finally:
        conn.close()


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
