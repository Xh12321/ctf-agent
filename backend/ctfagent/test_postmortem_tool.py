"""`tools/run_postmortem.py`：按 §1.5 顺序出读数与分支（只读）。"""
from __future__ import annotations

import importlib.util
import json
import sqlite3
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent.test_bench_report import SCHEMA, T0  # noqa: E402


def _tool():
    spec = importlib.util.spec_from_file_location("run_postmortem", REPO / "tools/run_postmortem.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _db(tmp_path, logs, tools=()):
    path = tmp_path / "ctf.db"
    conn = sqlite3.connect(path)
    conn.executescript(SCHEMA)
    conn.execute("INSERT INTO projects VALUES ('parent','评测','benchmark',NULL,NULL,NULL,'{}','idle',NULL,?,?)",
                 (T0, T0))
    cfg = json.dumps({"benchmark": {"unique_code": "q1", "difficulty": "easy", "total_score": 250,
                                   "flag_count": 1, "correct_flag_count": 1,
                                   "is_completed": True, "container_status": "stopped"}})
    conn.execute("INSERT INTO projects VALUES ('p1','q1','single','10.0.0.1:80',NULL,NULL,?,'idle','parent',?,?)",
                 (cfg, T0, T0))
    ts = T0 + 10
    for msg in logs:
        conn.execute("INSERT INTO events(project_id,run_id,ts,type,payload) VALUES ('p1','r1',?,'log',?)",
                     (ts, json.dumps({"message": msg}, ensure_ascii=False)))
        ts += 1
    for tool, role in tools:
        conn.execute("INSERT INTO events(project_id,run_id,ts,type,payload) VALUES ('p1','r1',?,'tool',?)",
                     (ts, json.dumps({"tool": tool, "role": role})))
        ts += 1
    conn.commit()
    conn.close()
    return path


def test_no_second_pass_branch_stops_at_step_one(tmp_path, capsys):
    path = _db(tmp_path, [
        "🛈 遍末读数：0 旗 1 道（进行中 1、已收场 0）；runtime_cap 0 道",
        "🛈 遍次读数：0 旗 1 道（第 1 遍 1）；被挡 0 道",
    ])
    tool = _tool()
    assert tool.main(["--db", str(path), "--parent", "parent"]) == 0
    out = capsys.readouterr().out
    assert "① 这轮到底跑满过没有" in out
    assert "第二遍从未存在" in out           # 前提性故障要在分数之前说出来
    assert out.index("① 这轮到底") < out.index("⑥ 最后才看分数")


def test_deny_and_post_score_branches(tmp_path, capsys):
    path = _db(tmp_path, [
        "🛈 拒绝读数：自家闸 8 发（越界 8、待确认 0）；目标侧拒绝 0 发（401/403 0、限流 0）",
        "本题满分，立即收工并释放靶场槽位，切换下一题。",
    ], tools=[("payload_probe", "lead")] * 25)
    tool = _tool()
    assert tool.main(["--db", str(path), "--parent", "parent"]) == 0
    out = capsys.readouterr().out
    assert "自家闸 ≫ 目标侧" in out
    assert "满分之后还有 25 发" in out
    assert "PROPOSAL-FULLSCORE-GATE" in out


def test_missing_db_is_clean_error(tmp_path, capsys):
    tool = _tool()
    assert tool.main(["--db", str(tmp_path / "nope.db")]) == 2
    assert "找不到数据库" in capsys.readouterr().out


def _full_logs():
    return [
        "🛈 遍末读数：0 旗 1 道（进行中 1、已收场 0）；runtime_cap 0 道",
        "🛈 遍次读数：0 旗 1 道（第 1 遍 1）；被挡 0 道",
        "🛈 本遍候选：1 道（0 旗 1 道、本遍预算用 <30% 0 道、从没跑过 1 道）",
        "🛈 0 旗题读数：1 道（跑过 ≥2 遍 0 道、本遍拿到回合 0 道、预算用 <30% 0 道）",
        "🛈 lead 读数：lead 调用 7 发（同参重复 4 发、≈50%）",
    ]


def test_check_mode_passes_with_required_readings(tmp_path, capsys):
    path = _db(tmp_path, _full_logs())
    tool = _tool()
    assert tool.main(["--db", str(path), "--parent", "parent", "--check"]) == 0
    out = capsys.readouterr().out
    assert "✅ 必备读数齐全" in out
    assert "可选读数：一条都没撞到（正常）" in out


def test_check_mode_fails_when_lead_reading_missing(tmp_path, capsys):
    logs = [m for m in _full_logs() if "lead 读数" not in m]
    path = _db(tmp_path, logs)
    tool = _tool()
    assert tool.main(["--db", str(path), "--parent", "parent", "--check"]) == 1
    out = capsys.readouterr().out
    assert "✗ ④ lead 读数" in out
    assert "缺少 1 条必备读数" in out or "缺 1 条必备读数" in out
