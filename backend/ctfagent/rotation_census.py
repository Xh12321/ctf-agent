"""会话轮换的代价核算：一次"重开会话"到底多付了多少钱。

## 为什么要算这个

首跑 6 题里有 **20 次轮换**（`session_rotation` 事件）。轮换的机制是好的——上下文快满了
就换一个干净会话，靠分层 handoff 续命；但它的账面上有一笔隐性支出：

1. 新会话要把 19–27KB 系统提示重新发一遍（缓存前缀作废，全部算**未命中输入**）；
2. handoff 文本要重读一遍；
3. 首 token 延迟变长（缓存未命中时 TTFT 明显更差）。

这笔税值不值，取决于"轮换省下的上下文"和"重付的提示"哪个大。以前没人算过，所以本模块
把 `session_rotation` 和它前后的 `usage` 事件对齐，输出：

- 每次轮换前后各 3 次调用的**缓存命中率**（缓存有没有接住）；
- 轮换后第一次调用的**未命中输入峰值**（相对轮换前均值多付了多少 token）；
- 合计：全轮多付的输入 token、以及它占全部输入的比例。

## 口径

- 命中率 = `cache_read / (input + cache_read)`；`input` 按 provider 回来的"未命中部分"理解
  （DeepSeek 的 `prompt_cache_hit_tokens` 走 `cache_read`）。若 usage 里根本没有缓存字段，
  本模块直接说"没采集到"，绝不用 0 冒充"缓存没生效"。
- 只按 `role` 对齐：轮换是按角色发生的，别的角色的调用不该混进来。
- 窗口取轮换前后各 3 次；不足 3 次就用现有的（并在明细里标 `n=`）。
"""
from __future__ import annotations

import argparse
import json
import sqlite3
import statistics
import sys
from pathlib import Path
from typing import Any

WINDOW = 3


def _loads(raw: Any) -> dict:
    if isinstance(raw, dict):
        return raw
    try:
        data = json.loads(raw or "{}")
    except (TypeError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _num(value: Any) -> int:
    try:
        return max(0, int(float(value or 0)))
    except (TypeError, ValueError):
        return 0


def _ratio(usages: list[dict]) -> float:
    hit = sum(_num(u.get("cache_read")) for u in usages)
    miss = sum(_num(u.get("input")) for u in usages)
    total = hit + miss
    return (hit / total) if total else 0.0


def _has_cache_field(usages: list[dict]) -> bool:
    """provider 到底回没回缓存字段 —— 没回就不能拿 0 当"缓存没生效"。"""
    return any(bool(u.get("has_cache")) for u in usages)


def _rows(conn: sqlite3.Connection, project_id: str | None) -> list[tuple]:
    sql = "SELECT project_id, ts, type, payload FROM events WHERE type IN ('usage','session_rotation')"
    args: tuple = ()
    if project_id:
        sql += " AND project_id=?"
        args = (project_id,)
    sql += " ORDER BY ts, id"
    return conn.execute(sql, args).fetchall()


def census(rows: list[tuple], *, window: int = WINDOW) -> dict:
    """纯函数：喂 (project_id, ts, type, payload) 行，返回按项目/角色分组的核算结果。"""
    by_project: dict[str, dict[str, dict]] = {}
    for project_id, ts, typ, payload in rows:
        p = _loads(payload)
        role = str(p.get("role") or "").strip() or "unknown"
        bucket = by_project.setdefault(str(project_id or ""), {})
        entry = bucket.setdefault(role, {"usage": [], "rotations": []})
        if typ == "usage":
            entry["usage"].append({
                "ts": float(ts or 0),
                "input": _num(p.get("input")),
                "cache_read": _num(p.get("cache_read")),
                "output": _num(p.get("output")),
                "has_cache": "cache_read" in p,
            })
        elif typ == "session_rotation":
            entry["rotations"].append({
                "ts": float(ts or 0),
                "reason": str(p.get("reason") or ""),
                "handoff_chars": _num(p.get("handoff_chars")),
                "last_context_tokens": _num(p.get("last_context_tokens")),
            })

    projects: list[dict] = []
    for project_id, roles in sorted(by_project.items()):
        role_reports: list[dict] = []
        for role, entry in sorted(roles.items()):
            usages = sorted(entry["usage"], key=lambda u: u["ts"])
            rotations = sorted(entry["rotations"], key=lambda r: r["ts"])
            if not rotations:
                continue
            details: list[dict] = []
            for rot in rotations:
                before = [u for u in usages if u["ts"] < rot["ts"]][-window:]
                after = [u for u in usages if u["ts"] >= rot["ts"]][:window]
                before_inputs = [u["input"] for u in before]
                # 没有"轮换前"的基线就不猜：宁可记 0，也不把首次调用整段算成冷启动税
                cold_extra = 0
                if after and before_inputs:
                    baseline = statistics.fmean(before_inputs)
                    cold_extra = max(0, int(after[0]["input"] - baseline))
                details.append({
                    "ts": rot["ts"],
                    "reason": rot["reason"],
                    "handoff_chars": rot["handoff_chars"],
                    "last_context_tokens": rot["last_context_tokens"],
                    "before_n": len(before),
                    "after_n": len(after),
                    "ratio_before": round(_ratio(before), 3) if before else None,
                    "ratio_after": round(_ratio(after), 3) if after else None,
                    "cold_extra_input": cold_extra,
                    "first_after_input": after[0]["input"] if after else 0,
                })
            role_reports.append({
                "role": role,
                "rotations": len(rotations),
                "calls": len(usages),
                "cache_seen": _has_cache_field(usages),
                "ratio_before": round(_ratio([u for u in usages]), 3) if usages else None,
                "cold_extra_total": sum(d["cold_extra_input"] for d in details),
                "handoff_chars_total": sum(d["handoff_chars"] for d in details),
                "details": details,
            })
        if not role_reports:
            continue
        input_total = sum(_num(u["input"]) for r in roles.values() for u in r["usage"])
        cold_total = sum(r["cold_extra_total"] for r in role_reports)
        projects.append({
            "project_id": project_id,
            "roles": role_reports,
            "rotations": sum(r["rotations"] for r in role_reports),
            "cold_extra_total": cold_total,
            "input_tokens_total": input_total,
            "cold_share": round(cold_total / input_total, 3) if input_total else 0.0,
            "cache_seen": any(r["cache_seen"] for r in role_reports),
        })
    return {
        "projects": projects,
        "rotations": sum(p["rotations"] for p in projects),
        "cold_extra_total": sum(p["cold_extra_total"] for p in projects),
        "input_tokens_total": sum(p["input_tokens_total"] for p in projects),
        "cache_seen": any(p["cache_seen"] for p in projects),
    }


def verdict(data: dict) -> str:
    """一句话：轮换这笔税要不要管。"""
    if not data.get("rotations"):
        return "没有轮换记录 —— 要么上下文没撑满，要么这一轮没采到 session_rotation。"
    if not data.get("cache_seen"):
        return ("有轮换，但 usage 里没有缓存字段（provider 没回 cache_read）——"
                "先让 usage 采集带上缓存，再谈轮换贵不贵。")
    total = data.get("input_tokens_total") or 0
    cold = data.get("cold_extra_total") or 0
    share = (cold / total) if total else 0.0
    if share >= 0.05:
        return (f"轮换冷启动多付 {cold:,} 输入 tok（占全部输入 {share:.0%}）——"
                "值得先压轮换次数/缩小系统提示，再谈别的提速。")
    return (f"轮换冷启动只多付 {cold:,} 输入 tok（占 {share:.1%}）——"
            "这笔税不大，速度瓶颈在调用次数而不是重开会话。")


def render(data: dict) -> str:
    lines = ["# 会话轮换代价核算", ""]
    if not data.get("projects"):
        lines.append(verdict(data))
        return "\n".join(lines)
    for proj in data["projects"]:
        lines.append(f"## {proj['project_id']}")
        lines.append("")
        lines.append("| 角色 | 轮换 | 调用 | 命中率 | 冷启动多付 tok | handoff 字符 |")
        lines.append("|---|---:|---:|---:|---:|---:|")
        for r in proj["roles"]:
            ratio = "—" if r["ratio_before"] is None else f"{r['ratio_before'] * 100:.0f}%"
            lines.append(
                f"| {r['role']} | {r['rotations']} | {r['calls']} | {ratio} | "
                f"{r['cold_extra_total']:,} | {r['handoff_chars_total']:,} |"
            )
        lines.append("")
        for r in proj["roles"]:
            for d in r["details"]:
                before = "—" if d["ratio_before"] is None else f"{d['ratio_before'] * 100:.0f}%"
                after = "—" if d["ratio_after"] is None else f"{d['ratio_after'] * 100:.0f}%"
                lines.append(
                    f"- {r['role']} · {d['reason'] or '?'} · 命中 {before} → {after}"
                    f"（前后各 n={d['before_n']}/{d['after_n']}）· 首次未命中 {d['first_after_input']:,} tok"
                    f" · 多付 {d['cold_extra_input']:,} · handoff {d['handoff_chars']:,} 字"
                )
        lines.append(
            f"- 合计：轮换 {proj['rotations']} 次，冷启动多付 {proj['cold_extra_total']:,} 输入 tok，"
            f"占本树输入 {proj['cold_share']:.1%}"
        )
        lines.append("")
    lines.append(f"**结论**：{verdict(data)}")
    return "\n".join(lines)


def collect(db_path: str | Path, project_id: str | None = None) -> dict:
    path = Path(db_path)
    if not path.exists():
        raise FileNotFoundError(f"找不到数据库：{path}")
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        return census(_rows(conn, project_id))
    finally:
        conn.close()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="会话轮换代价核算：轮换到底多付了多少输入 token")
    ap.add_argument("--db", default="backend/data/ctfagent.db", help="ctfagent.db 路径")
    ap.add_argument("--project", default="", help="只算某个项目（默认全部）")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)

    data = collect(args.db, args.project or None)
    if args.json:
        print(json.dumps(data, ensure_ascii=False, indent=2))
    else:
        print(render(data))
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
