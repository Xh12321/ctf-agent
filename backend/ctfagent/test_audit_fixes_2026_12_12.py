"""审计核验后的 4 项修复（2026-12-12）。

对应核验报告 `AUDIT-VERIFY-2026-12-12.md`：

| # | 修复 | 位置 |
|---|---|---|
| 1 | `need_sec` 改用"最小有用回合"180s（不再用回合闸全长 420s） | `config.turn_min_useful_sec` + `loop` |
| 2 | M3/M5 阈值统一为 `stop_threshold=3`，M3 有内容时不再重复注入 M5 文本 | `config` + `store` + `stoploss` + `loop` |
| 4 | 车道总量闸 `benchmark_max_lanes=3`（平台实测并发上限） | `config` + `benchmark` |
| 6 | M4 判据跨回合：缓冲 40 / 窗口 24 | `tools` + `loop` |

（`need_sec` 与阈值统一的细粒度断言分别在 `test_turn_cap_and_long_wall.py`、
`test_mechanisms_m3_m5.py` 里，这里只锁"配置默认值 + 接线 + 报告脚本"。）
"""
from __future__ import annotations

import json
import sqlite3
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent.config import settings  # noqa: E402


# ---------------------------------------------------------------- 1) 时间预算

def test_turn_min_useful_sec_default():
    assert int(settings.turn_min_useful_sec) == 180
    assert int(settings.turn_min_useful_sec) < int(settings.turn_must_close_sec)


def test_loop_uses_min_useful_not_cap():
    src = (REPO / "backend/ctfagent/engine/loop.py").read_text(encoding="utf-8")
    seg = src[src.index("_turn_cap = float(getattr(settings"):][:900]
    assert "pass_has_room_for_turn(" in seg
    assert "turn_min_useful_sec" in seg, "need_sec 又变回回合闸全长了"
    assert "_turn_cap < float(runtime_hard or 0)" in seg, "丢了「回合闸 < 本遍预算」守卫"


# ---------------------------------------------------------------- 2) 阈值统一

def test_stop_threshold_single_source():
    assert int(settings.stop_threshold) == 3
    store = (REPO / "backend/ctfagent/graph/store.py").read_text(encoding="utf-8")
    stop = (REPO / "backend/ctfagent/agents/stoploss.py").read_text(encoding="utf-8")
    assert "stop_threshold" in store and "stop_threshold" in stop
    assert 'v["count"] >= 2' not in store, "M3 还留着写死的旧阈值"


# ---------------------------------------------------------------- 4) 车道总量

def test_lane_total_cap_config_and_wiring():
    assert int(settings.benchmark_max_lanes) == 3
    src = (REPO / "backend/ctfagent/benchmark.py").read_text(encoding="utf-8")
    i = src.index("lane_scene_cap")
    seg = src[i:i + 1400]
    assert "benchmark_max_lanes" in seg, "车道总量闸没接进 limit 计算"
    assert "limit = min(limit, _lane_total_cap)" in seg


# ---------------------------------------------------------------- 6) M4 跨回合

def test_observer_trace_window_is_cross_turn():
    from backend.ctfagent.agents.tools import _OBSERVER_TRACE_WINDOW, _RECENT_TRACE_MAX
    assert _RECENT_TRACE_MAX >= 24, "缓冲太短，一遍 3~4 回合长不出打转"
    assert _OBSERVER_TRACE_WINDOW == 24
    src = (REPO / "backend/ctfagent/engine/loop.py").read_text(encoding="utf-8")
    assert "_OBSERVER_TRACE_WINDOW" in src


# ---------------------------------------------------------------- 报告脚本

def test_run_report_script_exists_and_smoke(tmp_path):
    script = REPO / "scripts/run_report.py"
    assert script.is_file()
    db = tmp_path / "t.db"
    conn = sqlite3.connect(str(db))
    conn.executescript(
        "CREATE TABLE projects(id TEXT PRIMARY KEY, name TEXT, status TEXT, parent_id TEXT);"
        "CREATE TABLE events(id INTEGER PRIMARY KEY AUTOINCREMENT, project_id TEXT,"
        " run_id TEXT, type TEXT, payload TEXT, ts REAL);"
    )
    conn.execute("INSERT INTO projects VALUES('p1','pace-x','running','par')")
    rows = [
        ("log", {"message": "注入块：ckpt=100 seed=50 合计=150字"}),
        ("log", {"message": "停损命中：战术=web_inject 类型=denied 命中次数=1"}),
        ("log", {"message": "观察者判定：loop — 换入口"}),
        ("log", {"message": "反驳者：weak — 没回显"}),
        ("flag", {"value": "flag{a}", "correct": True, "awarded": 450}),
        ("flag", {"value": "flag{a}", "correct": True, "awarded": 0}),   # 重复不计
        ("usage", {"role": "lead", "input": 1000, "cost_usd": 0.01}),
    ]
    for i, (t, d) in enumerate(rows):
        conn.execute("INSERT INTO events(project_id,type,payload,ts) VALUES(?,?,?,?)",
                     ("p1", t, json.dumps(d), 1000 + i))
    conn.commit()
    conn.close()

    out = subprocess.run(
        [sys.executable, str(script), "--db", str(db), "--json"],
        capture_output=True, text=True, timeout=60,
    )
    assert out.returncode == 0, out.stderr
    data = json.loads(out.stdout)[0]
    assert data["flags"] == 1, "重复旗被算进去了"
    assert data["inject_avg"] == 150 and data["inject_max"] == 150
    assert data["stop_hits"] == 1
    assert data["observer"] == {"loop": 1}
    assert data["refuter"] == {"weak": 1}
    assert data["cost_usd"] == 0.01
