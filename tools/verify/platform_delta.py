#!/usr/bin/env python3
"""Compare platform snapshots without treating retained flags as new work."""
from __future__ import annotations

import argparse
import json
import sqlite3
from pathlib import Path


def compare(before: list[dict], after: list[dict]) -> dict:
    b = {str(x.get("unique_code") or ""): x for x in before if isinstance(x, dict)}
    a = {str(x.get("unique_code") or ""): x for x in after if isinstance(x, dict)}
    rows = []
    for code in sorted(set(b) | set(a)):
        old, new = b.get(code, {}), a.get(code, {})
        before_n = max(0, int(old.get("correct_flag_count") or 0))
        after_n = max(0, int(new.get("correct_flag_count") or 0))
        delta = max(0, after_n - before_n)
        newly_completed = bool(new.get("is_completed")) and not bool(old.get("is_completed"))
        if delta or newly_completed:
            rows.append({
                "unique_code": code,
                "before_flags": before_n,
                "after_flags": after_n,
                "new_flags": delta,
                "newly_completed": newly_completed,
                "new_full_score": int(new.get("total_score") or 0) if newly_completed else 0,
            })
    return {
        "new_flags": sum(r["new_flags"] for r in rows),
        "newly_completed": sum(1 for r in rows if r["newly_completed"]),
        "new_full_score": sum(r["new_full_score"] for r in rows),
        "rows": rows,
    }


def local_awarded(data_dir: str | None) -> float:
    if not data_dir:
        return 0.0
    db_path = Path(data_dir) / "ctfagent.db"
    if not db_path.is_file():
        return 0.0
    c = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    return float(c.execute("SELECT coalesce(sum(awarded),0) FROM flags WHERE correct=1").fetchone()[0] or 0)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("before")
    ap.add_argument("after")
    ap.add_argument("--data-dir", default="")
    args = ap.parse_args()
    result = compare(
        json.loads(Path(args.before).read_text(encoding="utf-8")),
        json.loads(Path(args.after).read_text(encoding="utf-8")),
    )
    result["local_accepted_awarded"] = local_awarded(args.data_dir)
    # No flag values are printed by this tool.
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
