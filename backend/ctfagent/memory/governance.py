"""lesson 生命周期治理（P45-1，借鉴 Ratchet 的"图书管理员"）。

## 为什么需要

SkillsBench 的实测结论（Ratchet 2026 引用）：**LLM 自写技能库 +0.0pp，人写 +16.2pp**，
瓶颈不在"写得差"，而在**没有退役、没有容量上限**——论文称之为 library drift：
技能库无限增长会让检索质量静默退化，最坏情况甚至跌破"不用技能"的基线。

我们的现场：786 条 lesson 只进不出；P38 那次一次性去重就发现 27 组近似重复。
更关键的是**反馈环缺了一半**：`evolve_after_run` 里 `del project_id, won`，
只有"通关局"会给 lesson 加分，**失败局不给扣分** —— 于是一条被反复注入、
反复没用的 lesson 永远保持高 wins。

## 三件事

1. `lesson_evidence`：每局结束记录「哪些 lesson 被注入 + 该局成败」；
2. `curate()`：按贡献分 `(成功-失败)/试用` 退役（试用 ≥3 且贡献 ≤ −τ）；
3. 活跃上限：超过 cap 时挤掉贡献最低/最老且毫无证据的（**proven 的 wins≥3 受保护**）。

退役只是打标（`status=retired` + tags 加 `retired`），不删数据：
`retrieve_lessons` 会过滤掉它们，但证据仍可查、可平反。
"""
from __future__ import annotations

import json
import time
from typing import Any

from ..db import db, now

_TABLE = "lesson_evidence"
_DEFAULT_TAU = 0.0      # 贡献分 ≤ -tau 才退役；0 表示"净负"才退
_DEFAULT_MIN_TRIALS = 3  # 至少被注入 3 次才允许按贡献退役
_DEFAULT_CAP = 600       # 活跃上限（实测 786 条里 186 条是最弱的骨架/单胜，先按 600 收口）
_PROVEN_WINS = 3         # wins≥3 视为已证，不参与容量淘汰


def _loads(raw: Any) -> dict:
    if isinstance(raw, dict):
        return raw
    try:
        d = json.loads(raw or "{}")
    except Exception:
        return {}
    return d if isinstance(d, dict) else {}


def _dumps(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False)


async def ensure_schema() -> None:
    try:
        await db.execute(
            f"""CREATE TABLE IF NOT EXISTS {_TABLE}(
                id          TEXT PRIMARY KEY,
                lesson_id   TEXT NOT NULL,
                project_id  TEXT,
                run_id      TEXT,
                outcome     TEXT NOT NULL,      -- success | fail
                created_at  REAL NOT NULL
            )"""
        )
        await db.execute(
            f"CREATE INDEX IF NOT EXISTS idx_lesson_ev ON {_TABLE}(lesson_id)")
        await db.execute(
            f"CREATE INDEX IF NOT EXISTS idx_lesson_ev_at ON {_TABLE}(created_at)")
    except Exception:
        pass


async def record_evidence(
    lesson_ids: list[str], *, project_id: str | None = None,
    run_id: str | None = None, success: bool,
) -> int:
    """记录一局的「注入 → 结果」。失败局同样记录（这正是原来缺的一半）。"""
    ids = [str(x) for x in (lesson_ids or []) if x]
    if not ids:
        return 0
    await ensure_schema()
    ts = now()
    outcome = "success" if success else "fail"
    n = 0
    for lid in dict.fromkeys(ids):          # 去重保序
        try:
            await db.execute(
                f"INSERT INTO {_TABLE}(id, lesson_id, project_id, run_id, outcome, created_at)"
                " VALUES(?,?,?,?,?,?)",
                (f"le_{int(ts*1000)}_{lobase(lid)}", lid, project_id, run_id, outcome, ts),
            )
            n += 1
        except Exception:
            continue
    return n


def lobase(lid: str) -> str:
    return str(lid).replace("m_", "")[-10:]


async def lesson_stats() -> dict[str, dict]:
    await ensure_schema()
    try:
        rows = await db.fetchall(
            f"SELECT lesson_id, COUNT(*) AS trials,"
            f" SUM(CASE WHEN outcome='success' THEN 1 ELSE 0 END) AS succ"
            f" FROM {_TABLE} GROUP BY lesson_id"
        )
    except Exception:
        return {}
    out: dict[str, dict] = {}
    for r in rows or []:
        lid = str(r.get("lesson_id") or "")
        if not lid:
            continue
        trials = int(r.get("trials") or 0)
        succ = int(r.get("succ") or 0)
        out[lid] = {
            "trials": trials,
            "success": succ,
            "fail": trials - succ,
            "contribution": (succ - (trials - succ)) / trials if trials else 0.0,
        }
    return out


async def _active_lessons() -> list[dict]:
    try:
        rows = await db.fetchall("SELECT id, content, tags, created_at FROM memory WHERE kind='lesson'")
    except Exception:
        return []
    out = []
    for r in rows or []:
        content = _loads(r.get("content"))
        if str(content.get("status") or "").lower() == "retired":
            continue
        tags = str(r.get("tags") or "")
        if '"retired"' in tags:
            continue
        out.append({
            "id": str(r.get("id") or ""),
            "content": content,
            "created_at": float(r.get("created_at") or 0),
            "wins": int(content.get("wins") or 0),
            "fails": int(content.get("fails") or 0),
            "origin": str(content.get("origin") or ""),
        })
    return out


async def _retire(row: dict, reason: str) -> bool:
    content = dict(row["content"])
    content["status"] = "retired"
    content["retired_reason"] = reason[:160]
    content["retired_at"] = time.strftime("%Y-%m-%d %H:%M", time.localtime())
    try:
        tags_row = await db.fetchone("SELECT tags FROM memory WHERE id=?", (row["id"],))
        tags = []
        try:
            tags = json.loads((tags_row or {}).get("tags") or "[]")
        except Exception:
            tags = []
        if not isinstance(tags, list):
            tags = []
        if "retired" not in tags:
            tags.append("retired")
        await db.execute(
            "UPDATE memory SET content=?, tags=?, version=version+1 WHERE id=?",
            (_dumps(content), _dumps(tags), row["id"]),
        )
        return True
    except Exception:
        return False


async def curate(
    *, apply: bool = False, min_trials: int = _DEFAULT_MIN_TRIALS,
    tau: float = _DEFAULT_TAU, cap: int = _DEFAULT_CAP,
) -> dict:
    """按贡献分退役 + 容量控制。返回统计与候选清单（apply=False 时只算不写）。"""
    stats = await lesson_stats()
    active = await _active_lessons()
    by_contrib: list[tuple[float, int, float, dict]] = []
    for row in active:
        st = stats.get(row["id"]) or {}
        trials = int(st.get("trials") or 0)
        contrib = float(st.get("contribution") or 0.0)
        by_contrib.append((contrib, trials, row["created_at"], row))

    to_retire: list[tuple[dict, str]] = []
    # 1) 负贡献退役（有足够试用次数）
    for contrib, trials, _ts, row in by_contrib:
        if trials >= min_trials and contrib <= -tau:
            to_retire.append((row, f"负贡献：{trials} 次注入，净失败（贡献 {contrib:+.2f}）"))

    retired_ids = {r["id"] for r, _ in to_retire}
    remaining = [x for x in by_contrib if x[3]["id"] not in retired_ids]
    # 2) 容量控制：挤掉"最没证据 + 最老"的，proven（wins≥3）受保护
    overflow = len(remaining) - int(cap)
    if overflow > 0:
        def evict_key(item):
            contrib, trials, ts, row = item
            protected = 1 if row["wins"] >= _PROVEN_WINS else 0
            return (protected, trials, contrib, ts)   # 先挤未证、未试、低贡献、老的
        for item in sorted(remaining, key=evict_key)[:overflow]:
            row = item[3]
            if row["wins"] >= _PROVEN_WINS:
                continue
            to_retire.append((row, f"容量控制：活跃数超上限 {cap}，该条仅有 {row['wins']} 胜"))
            retired_ids.add(row["id"])

    applied = 0
    if apply:
        for row, reason in to_retire:
            if await _retire(row, reason):
                applied += 1

    return {
        "active_before": len(active),
        "retire_candidates": len(to_retire),
        "retired": applied,
        "cap": cap,
        "min_trials": min_trials,
        "tau": tau,
        "evidence_lessons": len(stats),
        "samples": [
            {"id": r["id"], "wins": r["wins"], "fails": r["fails"],
             "reason": reason,
             "idea": str(r["content"].get("idea") or r["content"].get("rule") or "")[:80]}
            for r, reason in to_retire[:12]
        ],
    }


async def maybe_curate(*, cap: int = _DEFAULT_CAP, margin: float = 1.15) -> dict | None:
    """活跃数超过 cap×margin 时才跑一次（避免每局都全表扫描）。"""
    try:
        active = await _active_lessons()
    except Exception:
        return None
    if len(active) <= int(cap * margin):
        return None
    return await curate(apply=True, cap=cap)


def is_retired(content: dict | str) -> bool:
    d = _loads(content)
    return str(d.get("status") or "").lower() == "retired" or "retired" in (d.get("tags") or [])
