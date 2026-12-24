from __future__ import annotations

import sqlite3
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools" / "verify"))
import platform_delta as P  # noqa: E402


def test_platform_delta_counts_only_new_progress():
    before = [
        {"unique_code": "a", "correct_flag_count": 1, "is_completed": False, "total_score": 500},
        {"unique_code": "b", "correct_flag_count": 0, "is_completed": False, "total_score": 300},
        {"unique_code": "c", "correct_flag_count": 1, "is_completed": True, "total_score": 100},
    ]
    after = [
        {"unique_code": "a", "correct_flag_count": 2, "is_completed": True, "total_score": 500},
        {"unique_code": "b", "correct_flag_count": 1, "is_completed": False, "total_score": 300},
        {"unique_code": "c", "correct_flag_count": 1, "is_completed": True, "total_score": 100},
    ]
    result = P.compare(before, after)
    assert result["new_flags"] == 2
    assert result["newly_completed"] == 1
    assert result["new_full_score"] == 500
    assert P.compare(after, after)["new_flags"] == 0


def test_local_awarded_uses_only_accepted_flags(tmp_path):
    db = tmp_path / "ctfagent.db"
    c = sqlite3.connect(db)
    c.execute("CREATE TABLE flags(correct INTEGER, awarded REAL)")
    c.executemany("INSERT INTO flags VALUES(?,?)", [(1, 400.0), (1, 200.0), (0, 0.0)])
    c.commit()
    c.close()
    assert P.local_awarded(str(tmp_path)) == 600.0
    assert P.local_awarded(str(tmp_path / "missing")) == 0.0
