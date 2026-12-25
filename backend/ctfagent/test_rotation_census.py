"""轮换代价核算：把"重开会话"从一句话变成两个数字。

首跑 6 题 20 次轮换，谁也没算过这笔税。这个模块的价值全在口径：
- 只按角色对齐（轮换是按角色发生的）；
- 命中率 = cache_read / (input + cache_read)；
- 没有缓存字段时**不许**用 0 冒充"缓存没生效"。
"""
from __future__ import annotations

import sqlite3
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from backend.ctfagent import rotation_census as RC  # noqa: E402

SCHEMA = """
CREATE TABLE events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id TEXT, run_id TEXT, ts REAL, type TEXT, payload TEXT
);
"""


def _usage(role: str, *, inp: int, cache: int, ts: float) -> tuple:
    return ({"role": role, "input": inp, "cache_read": cache, "output": 100}, ts, "usage")


def _rotation(role: str, *, ts: float, reason: str = "token_budget",
              handoff: int = 900) -> tuple:
    return ({"role": role, "reason": reason, "handoff_chars": handoff,
             "last_context_tokens": 250_000}, ts, "session_rotation")


def _rows(items, project_id: str = "p1") -> list[tuple]:
    out = []
    for payload, ts, typ in items:
        out.append((project_id, ts, typ, payload))
    return out


def _census(items, **kw):
    rows = []
    for project_id, ts, typ, payload in _rows(items):
        rows.append((project_id, ts, typ, payload))
    return RC.census(rows, **kw)


def test_no_rotation_says_so_plainly():
    data = _census([_usage("lead", inp=1000, cache=0, ts=1.0)])
    assert data["rotations"] == 0
    assert "没有轮换记录" in RC.verdict(data)


def test_rotation_without_cache_field_refuses_to_judge():
    # 老库/老 provider 的 usage 可能压根没有 cache_read 这个键
    plain = lambda inp, ts: ({"role": "lead", "input": inp, "output": 100}, ts, "usage")  # noqa: E731
    data = _census([
        plain(500, 1.0),
        _rotation("lead", ts=2.0),
        plain(900, 3.0),
    ])
    assert data["rotations"] == 1
    assert data["cache_seen"] is False
    assert "没有缓存字段" in RC.verdict(data)


def test_cold_start_tax_is_measured_before_and_after():
    # 轮换前：输入很小、命中很高（提示被缓存吃掉了）
    before = [_usage("lead", inp=200, cache=5000, ts=1.0 + i) for i in range(3)]
    after = [_usage("lead", inp=5200, cache=300, ts=10.0 + i) for i in range(3)]
    data = _census([*before, _rotation("lead", ts=5.0), *after])
    role = data["projects"][0]["roles"][0]
    assert role["calls"] == 6 and role["rotations"] == 1
    assert role["cold_extra_total"] == 5200 - 200          # 首调 5200 减去轮换前均值 200
    detail = role["details"][0]
    assert detail["ratio_before"] == round(15000 / 15600, 3)
    assert detail["ratio_after"] < detail["ratio_before"]
    assert "冷启动" in RC.verdict(data) or "这笔税不大" in RC.verdict(data)


def test_window_is_three_calls_each_side():
    before = [_usage("lead", inp=100, cache=100, ts=float(i)) for i in range(10)]
    after = [_usage("lead", inp=900, cache=100, ts=100.0 + i) for i in range(10)]
    data = _census([*before, _rotation("lead", ts=50.0), *after])
    detail = data["projects"][0]["roles"][0]["details"][0]
    assert detail["before_n"] == RC.WINDOW and detail["after_n"] == RC.WINDOW


def test_roles_do_not_mix():
    """轮换是按角色发生的：lead 的调用不能算到 web-exploit 的窗口里。"""
    items = [
        _usage("lead", inp=9000, cache=1000, ts=1.0),
        _rotation("web-exploit", ts=2.0),
        _usage("web-exploit", inp=800, cache=7200, ts=3.0),
    ]
    data = _census(items)
    by_role = {r["role"]: r for r in data["projects"][0]["roles"]}
    assert by_role["web-exploit"]["details"][0]["before_n"] == 0
    assert by_role["web-exploit"]["cold_extra_total"] == 0


def test_render_has_the_numbers_and_a_verdict():
    items = [_usage("lead", inp=200, cache=5000, ts=1.0 + i) for i in range(3)]
    items += [_rotation("lead", ts=5.0)]
    items += [_usage("lead", inp=9000, cache=0, ts=9.0 + i) for i in range(3)]
    data = _census(items)
    text = RC.render(data)
    assert "会话轮换代价核算" in text
    assert "| 角色 | 轮换 | 调用 | 命中率 |" in text
    assert "合计" in text and "**结论**" in text


def test_collect_reads_the_real_db_shape(tmp_path):
    path = tmp_path / "rot.db"
    conn = sqlite3.connect(path)
    conn.executescript(SCHEMA)
    rows = _rows([
        _usage("lead", inp=200, cache=5000, ts=1.0),
        _usage("lead", inp=200, cache=5000, ts=2.0),
        _rotation("lead", ts=3.0, reason="round_budget"),
        _usage("lead", inp=6000, cache=0, ts=4.0),
    ])
    conn.executemany(
        "INSERT INTO events(project_id, ts, type, payload) VALUES (?,?,?,?)",
        [(pid, ts, typ, RC.json.dumps(payload)) for pid, ts, typ, payload in rows],
    )
    conn.commit()
    conn.close()

    data = RC.collect(path, "p1")
    assert data["rotations"] == 1
    detail = data["projects"][0]["roles"][0]["details"][0]
    assert detail["reason"] == "round_budget"
    assert detail["cold_extra_input"] == 6000 - 200
    assert RC.collect(path)["rotations"] == 1        # 不给项目就是全库
