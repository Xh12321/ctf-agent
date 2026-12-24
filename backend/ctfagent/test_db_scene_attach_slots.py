"""DB 性能参数、旧库升级与 scene/attach 分槽的聚焦回归。

这里的 3+3 用 fake manager 验证 autopilot 的派工入口；真实 run loop 要同时执行
6 道，还需 RunManager 的 CTF 执行信号量采用同一组分槽上限（集成点：scheduler.py）。
"""
from __future__ import annotations

import asyncio
import json
import sqlite3
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent import benchmark as bm  # noqa: E402
from backend.ctfagent import db as db_mod  # noqa: E402


def _run(coro):
    return asyncio.run(coro)


def test_db_pragmas_and_events_ts_desc_index(tmp_path):
    async def scenario():
        database = db_mod.Database(str(tmp_path / "pragmas.db"))
        await database.connect()
        try:
            assert (await database.fetchone("PRAGMA journal_mode"))["journal_mode"].lower() == "wal"
            assert (await database.fetchone("PRAGMA synchronous"))["synchronous"] == 1  # NORMAL
            assert (await database.fetchone("PRAGMA busy_timeout"))["timeout"] == 5000
            assert (await database.fetchone("PRAGMA cache_size"))["cache_size"] == -64000
            assert (await database.fetchone("PRAGMA temp_store"))["temp_store"] == 2  # MEMORY
            columns = await database.fetchall("PRAGMA index_xinfo(idx_events_project_ts)")
            ts_column = next(row for row in columns if row.get("name") == "ts")
            assert ts_column["desc"] == 1
            index_sql = await database.fetchone(
                "SELECT sql FROM sqlite_master WHERE type='index' AND name='idx_events_project_ts'"
            )
            assert "events(project_id, ts DESC)" in index_sql["sql"]
        finally:
            await database.close()

    _run(scenario())


def test_events_are_committed_immediately_without_batching(tmp_path, monkeypatch):
    from backend.ctfagent import events as events_mod

    path = tmp_path / "events.db"

    async def scenario():
        database = db_mod.Database(str(path))
        await database.connect()
        monkeypatch.setattr(events_mod, "db", database)
        try:
            await events_mod.emit("p-events", "log", {"message": "must survive"})
            # 独立连接在 emit 返回后、Database 关闭前即可读到，证明没有批量延迟。
            reader = sqlite3.connect(str(path))
            try:
                row = reader.execute(
                    "SELECT project_id, type, payload FROM events"
                ).fetchone()
            finally:
                reader.close()
            assert row[0:2] == ("p-events", "log")
            assert json.loads(row[2]) == {"message": "must survive"}
        finally:
            await database.close()

    _run(scenario())


def test_old_database_migrates_adds_index_and_preserves_events(tmp_path):
    path = tmp_path / "old.db"
    old = sqlite3.connect(str(path))
    try:
        old.execute(
            """CREATE TABLE events (
                   id INTEGER PRIMARY KEY AUTOINCREMENT,
                   project_id TEXT NOT NULL,
                   run_id TEXT,
                   ts REAL NOT NULL,
                   type TEXT NOT NULL,
                   payload TEXT
               )"""
        )
        old.executemany(
            "INSERT INTO events(project_id, run_id, ts, type, payload) VALUES(?,?,?,?,?)",
            [("p-old", None, 1.0, "log", "{}"), ("p-old", None, 2.0, "status", "{}")],
        )
        old.commit()
    finally:
        old.close()

    async def scenario():
        database = db_mod.Database(str(path))
        await database.connect()
        try:
            rows = await database.fetchall(
                "SELECT ts FROM events WHERE project_id=? ORDER BY ts DESC", ("p-old",)
            )
            assert [row["ts"] for row in rows] == [2.0, 1.0]
            index_sql = await database.fetchone(
                "SELECT sql FROM sqlite_master WHERE name='idx_events_project_ts'"
            )
            assert index_sql is not None and "ts DESC" in index_sql["sql"]
        finally:
            await database.close()

    _run(scenario())


class _FakeManager:
    def __init__(self, running=()):
        self.running_ids = set(running)
        self.started: list[str] = []
        self.stopped: list[str] = []

    def is_running(self, project_id):
        return project_id in self.running_ids

    def is_queued(self, project_id):
        return False

    def start(self, project_id, *, hard_restart=False):
        assert hard_restart is False
        self.started.append(project_id)
        return object()

    async def stop(self, project_id):
        self.stopped.append(project_id)
        self.running_ids.discard(project_id)
        return True


def _sub(project_id: str, unique_code: str, *, no_scene: bool = False) -> dict:
    cfg = {
        "benchmark": {"unique_code": unique_code, "attempts": 0},
        "flag_count": 1,
    }
    if no_scene:
        cfg["no_scene"] = True
    return {
        "id": project_id,
        "kind": "single",
        "parent_id": "lane-parent",
        "status": "idle",
        "config": json.dumps(cfg, ensure_ascii=False),
    }


def _install_autopilot_fakes(monkeypatch, subs):
    from backend.ctfagent import projects as projects_mod
    from backend.ctfagent.engine import scheduler as scheduler_mod

    parent = {
        "id": "lane-parent",
        "kind": "benchmark",
        "status": "idle",
        "config": {"autopilot": True, "challenges": []},
    }
    manager = _FakeManager(s["id"] for s in subs if s.get("status") == "running")

    async def get_project(project_id):
        return parent if project_id == parent["id"] else None

    async def update_status(project_id, status):
        return None

    async def update_config(project_id, cfg):
        return None

    async def ensure_alive():
        return False

    async def fetchall(sql, params=()):
        assert "FROM projects" in sql
        return subs

    async def orphans(parent_id):
        return {"closed": 0}

    async def completed(items):
        return set()

    async def progress(items):
        return {s["id"]: 0 for s in items}

    async def attempts(ids, **kwargs):
        return {project_id: 0 for project_id in ids}

    monkeypatch.setattr(scheduler_mod, "manager", manager)
    monkeypatch.setattr(projects_mod, "get_project", get_project)
    monkeypatch.setattr(projects_mod, "update_status", update_status)
    monkeypatch.setattr(projects_mod, "update_config", update_config)
    monkeypatch.setattr(bm.db, "ensure_alive", ensure_alive)
    monkeypatch.setattr(bm.db, "fetchall", fetchall)
    monkeypatch.setattr(bm, "reconcile_orphan_containers", orphans)
    monkeypatch.setattr(bm, "_completed_sub_ids", completed)
    monkeypatch.setattr(bm, "_flag_progress_map", progress)
    monkeypatch.setattr(bm, "real_attempt_counts", attempts)
    monkeypatch.setattr(bm.settings, "benchmark_scene_slots", 3)
    monkeypatch.setattr(bm.settings, "benchmark_attach_slots", 3)
    # 即使旧总闸配置仍为 1，也不得限制独立附件车道。
    monkeypatch.setattr(bm.settings, "benchmark_total_slots", 1)
    monkeypatch.setattr(bm.settings, "benchmark_focus_codes", "")
    return manager


def test_scene3_plus_attach3_are_dispatched_and_fourth_scene_is_blocked(monkeypatch):
    subs = [_sub(f"s{i}", f"scene-{i}") for i in range(1, 5)]
    subs += [_sub(f"a{i}", f"attach-{i}", no_scene=True) for i in range(1, 4)]
    manager = _install_autopilot_fakes(monkeypatch, subs)

    result = _run(bm.autopilot_tick("lane-parent"))

    assert manager.started == ["s1", "s2", "s3", "a1", "a2", "a3"]
    assert "s4" not in manager.started
    assert result["started"] == 6
    assert result["remaining"] == 1


def test_fourth_scene_cannot_start_when_scene_lane_is_full(monkeypatch):
    subs = [_sub(f"s{i}", f"scene-{i}") for i in range(1, 4)]
    for sub in subs:
        sub["status"] = "running"
    subs.append(_sub("s4", "scene-4"))
    manager = _install_autopilot_fakes(monkeypatch, subs)

    result = _run(bm.autopilot_tick("lane-parent"))

    assert manager.started == []
    assert result["started"] == 0
    assert "s4" not in manager.started


def test_completed_submission_wakes_autopilot_without_15_second_poll(monkeypatch):
    """真实完成路径应调度 tick；0.5 秒超时明确排除 15 秒轮询补槽。"""

    async def scenario():
        project = {
            "id": "wake-sub",
            "parent_id": "wake-parent",
            "config": {"benchmark": {"unique_code": "wake-1"}, "flag_count": 1},
        }

        class Client:
            async def list_challenges(self):
                return [{
                    "unique_code": "wake-1",
                    "correct_flag_count": 1,
                    "total_flag_count": 1,
                    "is_completed": True,
                }]

        async def client_for_sub(_project):
            return Client(), "wake-1"

        async def get_project(project_id):
            return project if project_id == project["id"] else None

        async def update_config(project_id, cfg):
            return None

        calls = []
        woke = asyncio.Event()

        async def fake_tick(parent_id):
            calls.append(parent_id)
            woke.set()
            return {"started": 1}

        from backend.ctfagent import projects as projects_mod

        monkeypatch.setattr(bm, "_client_for_sub", client_for_sub)
        monkeypatch.setattr(projects_mod, "get_project", get_project)
        monkeypatch.setattr(projects_mod, "update_config", update_config)
        monkeypatch.setattr(bm, "autopilot_tick", fake_tick)
        monkeypatch.setattr(bm.settings, "benchmark_autopilot_interval_sec", 15)
        real_request = bm.request_autopilot_wake
        tasks = []

        def capture_request(parent_id):
            task = real_request(parent_id)
            if task is not None:
                tasks.append(task)
            return task

        monkeypatch.setattr(bm, "request_autopilot_wake", capture_request)
        started = time.monotonic()
        result = await bm.refresh_submission_progress(project)
        assert result["is_completed"] is True
        await asyncio.wait_for(woke.wait(), timeout=0.5)
        assert tasks, "完成路径必须创建即时 wake task"
        await asyncio.wait_for(tasks[0], timeout=0.5)
        assert time.monotonic() - started < 0.5
        assert calls == ["wake-parent"]

    _run(scenario())


def test_submit_with_all_flags_requests_parent_wake(monkeypatch):
    async def scenario():
        class Client:
            async def submit(self, unique_code, flag):
                return {
                    "correct": True,
                    "correct_flag_count": 2,
                    "total_flag_count": 2,
                    "is_completed": False,
                }

        async def client_for_sub(_project):
            return Client(), "multi-1"

        async def update_config(project_id, cfg):
            return None

        from backend.ctfagent import projects as projects_mod

        wakes = []
        monkeypatch.setattr(bm, "_client_for_sub", client_for_sub)
        monkeypatch.setattr(projects_mod, "update_config", update_config)
        monkeypatch.setattr(
            bm, "request_autopilot_wake", lambda parent_id: wakes.append(parent_id)
        )
        project = {
            "id": "multi-sub",
            "parent_id": "multi-parent",
            "config": {"benchmark": {"unique_code": "multi-1"}, "flag_count": 2},
        }
        await bm.submit_flag(project, "flag{second}")
        assert wakes == ["multi-parent"]

    _run(scenario())


def test_benchmark_source_has_no_replacement_characters():
    source = (REPO / "backend/ctfagent/benchmark.py").read_text(encoding="utf-8")
    assert "\ufffd" not in source
