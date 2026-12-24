#!/usr/bin/env python3
"""Compare two local verify databases without printing flags or credentials."""
from __future__ import annotations

import argparse
import json
import sqlite3
from pathlib import Path


def _one(project_id: str, row: sqlite3.Row) -> dict:
    return {"project_id": project_id, **dict(row)}


def metrics(data_dir: str) -> dict:
    db_path = Path(data_dir) / "ctfagent.db"
    c = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    c.row_factory = sqlite3.Row
    runs = c.execute(
        "SELECT project_id,status,goal_reached,turns,started_at,ended_at FROM runs"
    ).fetchall()
    accepted = {
        r["project_id"]: r["n"]
        for r in c.execute("SELECT project_id,count(*) n FROM flags WHERE correct=1 GROUP BY project_id")
    }
    usage = {"calls": 0, "input": 0, "output": 0, "total": 0, "cost_usd": 0.0}
    roles = {}
    for row in c.execute("SELECT project_id,payload FROM events WHERE type='usage'"):
        p = json.loads(row["payload"])
        usage["calls"] += 1
        for k in ("input", "output", "total"):
            usage[k] += int(p.get(k) or 0)
        usage["cost_usd"] += float(p.get("cost_usd") or 0)
        role = str(p.get("role") or "")
        roles[role] = roles.get(role, 0) + 1
    research = {}
    for row in c.execute("SELECT payload FROM events WHERE type='research'"):
        p = json.loads(row["payload"])
        key = str(p.get("status") or "")
        research[key] = research.get(key, 0) + 1
    methods = 0
    method_verified = 0
    for ws in Path(data_dir).glob("workspaces/*/methods.json"):
        try:
            cards = json.loads(ws.read_text(encoding="utf-8"))
        except Exception:
            continue
        methods += len(cards)
        method_verified += sum(1 for card in cards if card.get("verified"))
    solved_projects = set(accepted)
    solved_runs = [r for r in runs if r["project_id"] in solved_projects]
    durations = [float(r["ended_at"] or 0) - float(r["started_at"] or 0) for r in solved_runs]
    false_goals = c.execute(
        """SELECT count(*) n FROM runs r WHERE r.goal_reached=1
           AND NOT EXISTS(SELECT 1 FROM flags f WHERE f.project_id=r.project_id AND f.correct=1)"""
    ).fetchone()["n"]
    delegates = c.execute(
        "SELECT count(*) n FROM events WHERE type='log' AND payload LIKE '%本回合指派已启动%'"
    ).fetchone()["n"]
    return {
        "runs": len(runs),
        "solved_projects": len(solved_projects),
        "accepted_flags": sum(accepted.values()),
        "solve_rate": round(len(solved_projects) / max(1, len({r["project_id"] for r in runs})), 4),
        "median_solve_seconds": sorted(durations)[len(durations) // 2] if durations else None,
        "usage": usage,
        "role_calls": roles,
        "research_events": research,
        "methods": methods,
        "method_verified": method_verified,
        "delegate_started": delegates,
        "false_goals": false_goals,
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("baseline")
    ap.add_argument("candidate")
    args = ap.parse_args()
    out = {"baseline": metrics(args.baseline), "candidate": metrics(args.candidate)}
    b, c = out["baseline"], out["candidate"]
    out["delta"] = {
        "accepted_flags": c["accepted_flags"] - b["accepted_flags"],
        "cost_usd": round(c["usage"]["cost_usd"] - b["usage"]["cost_usd"], 6),
        "calls": c["usage"]["calls"] - b["usage"]["calls"],
        "research_completed": c["research_events"].get("completed", 0)
        - b["research_events"].get("completed", 0),
        "methods": c["methods"] - b["methods"],
    }
    print(json.dumps(out, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
