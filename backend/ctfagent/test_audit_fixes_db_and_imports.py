"""审计复核修复：三个 import + DB 并发 + record_flag 不抛（2026-12-10）。

对应外部审计的两份报告：

- 《审阅报告》P0-1：`payload_probe` 100% 抛 `NameError: settings`；`http_request`
  的「探索 20 轮提醒」被 `try/except: pass` 吞掉；
- 《审阅报告》P1-1/P1-2：`loop.py` / `store.py` 裸用 `json` / `re` → antispin 变瞎、
  `set_node_channel` 永远写不进去 —— **而且这两个函数的兄弟
  `_unsubmitted_flag_note` / `_flag_candidate_note` 也一起死了**（报告没点名），
  它们是「flag 已出现但没交」的催交护栏；
- 《运行时问题》R1/R2：并发 `ensure_alive()` 会建两条连接、`close()` 与在飞查询
  无屏障、`record_flag()` 无 try。

本文件锁死修复后的行为，防止再退回去。
"""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))


# ---------------------------------------------------------------- 1) 三个 import

def test_tools_has_module_level_settings():
    import backend.ctfagent.agents.tools as T
    assert hasattr(T, "settings"), "tools.py 又丢了顶层 settings 导入（payload_probe 会 NameError）"


def test_loop_has_module_level_json_and_re():
    import backend.ctfagent.engine.loop as L
    assert hasattr(L, "json"), "loop.py 又丢了顶层 json 导入（空转检测会瞎）"
    assert hasattr(L, "re"), "loop.py 又丢了顶层 re 导入（flag 催交提示会死）"


def test_store_has_module_level_json():
    import backend.ctfagent.graph.store as S
    assert hasattr(S, "json"), "store.py 又丢了顶层 json 导入（set_node_channel 永远写不进）"


def test_payload_probe_no_longer_raises_nameerror():
    """P0-1 原样复现：调一次 payload_probe，不许再是 NameError。"""
    import os
    import tempfile

    from backend.ctfagent.agents.context import AgentContext
    from backend.ctfagent.agents.tools import build_ctfagent_tools
    from backend.ctfagent.exec.guard import Guard
    from backend.ctfagent.scope import Scope

    ws = tempfile.mkdtemp()
    sc = Scope(targets=["10.0.0.5"], mode="strict")
    ctx = AgentContext(
        project_id="p_probe", workspace_dir=ws,
        loot_dir=os.path.join(ws, "loot"), scope=sc, guard=Guard(sc),
    )
    tools = {getattr(t, "_ctfagent_name", None): t for t in build_ctfagent_tools(ctx, role="lead")}
    assert "payload_probe" in tools

    async def run():
        try:
            return await tools["payload_probe"]({"url": "http://10.0.0.5/", "payloads": ["a"] * 20})
        except NameError as e:      # 就是审计复现的那个异常
            pytest.fail(f"payload_probe 又 NameError 了：{e}")

    out = asyncio.run(run())
    assert out is not None


def test_set_node_channel_now_persists(monkeypatch):
    """P1-2：以前 json 未定义 → 永远 return False；现在必须能写进去。"""
    import backend.ctfagent.graph.store as S

    writes = []

    class FakeDb:
        async def fetchone(self, sql, params=()):
            return {"detail": '{"proof": "x"}'}

        async def execute(self, sql, params=()):
            writes.append(params)
            return None

    monkeypatch.setattr(S, "db", FakeDb())
    monkeypatch.setattr(S, "invalidate_graph_cache", lambda *_a, **_k: None)
    ok = asyncio.run(S.set_node_channel("p1", "svc:80/http", {"transport": "ssrf"}))
    assert ok is True, "set_node_channel 仍然写不进去"
    assert writes and "channel" in writes[0][0]


# ---------------------------------------------------------------- 2) DB 并发

def _tmp_db():
    import tempfile
    from backend.ctfagent.db import Database
    return Database(tempfile.mkdtemp() + "/t.db")


def test_concurrent_connect_creates_one_connection(monkeypatch):
    """R1 原样复现：并发 connect 只许建一条，且不许抛 OperationalError。"""
    import backend.ctfagent.db as dbmod

    made = {"n": 0}
    orig = dbmod.aiosqlite.connect

    async def slow(p, *a, **k):
        made["n"] += 1
        await asyncio.sleep(0.05)
        return await orig(p, *a, **k)

    monkeypatch.setattr(dbmod.aiosqlite, "connect", slow)
    d = _tmp_db()

    async def run():
        return await asyncio.gather(d.connect(), d.connect(), d.connect(),
                                    return_exceptions=True)

    res = asyncio.run(run())
    errs = [r for r in res if isinstance(r, BaseException)]
    assert made["n"] == 1, f"并发建了 {made['n']} 条连接（应 1 条）"
    assert not errs, f"并发 connect 抛了异常：{errs}"


def test_connect_failure_leaves_no_half_connection(monkeypatch):
    """R1 的后果之一：失败后不许留下「能 SELECT 1 但没建表」的残缺连接。"""
    import backend.ctfagent.db as dbmod

    d = _tmp_db()
    calls = {"n": 0}
    orig_exec = dbmod.aiosqlite.Connection.execute

    async def boom(self, sql, *a, **k):
        if "journal_mode=WAL" in str(sql) and calls["n"] == 0:
            calls["n"] += 1
            raise RuntimeError("database is locked")
        return await orig_exec(self, sql, *a, **k)

    monkeypatch.setattr(dbmod.aiosqlite.Connection, "execute", boom)

    async def run():
        with pytest.raises(RuntimeError):
            await d.connect()
        return d._conn

    assert asyncio.run(run()) is None, "建连失败后 self._conn 仍有引用（半初始化连接）"


def test_ensure_alive_is_atomic_under_concurrency(monkeypatch):
    """R1：两个并发 ensure_alive 判定失效时，也只许重建一条。"""
    import backend.ctfagent.db as dbmod

    made = {"n": 0}
    orig = dbmod.aiosqlite.connect

    async def counting(p, *a, **k):
        made["n"] += 1
        await asyncio.sleep(0.02)
        return await orig(p, *a, **k)

    monkeypatch.setattr(dbmod.aiosqlite, "connect", counting)
    d = _tmp_db()

    async def run():
        await d.connect()
        # 人为把连接标记为「有问题的」→ 走重建分支
        bad = d._conn
        d._conn = None
        await bad.close()
        return await asyncio.gather(d.ensure_alive(), d.ensure_alive(),
                                    return_exceptions=True)

    res = asyncio.run(run())
    assert not [r for r in res if isinstance(r, BaseException)], res
    assert made["n"] == 2, f"期望首次 1 次 + 重建 1 次 = 2，实际 {made['n']}"


def test_close_is_serialized_and_idempotent():
    d = _tmp_db()

    async def run():
        await d.connect()
        await asyncio.gather(d.close(), d.close(), return_exceptions=True)
        return d._conn

    assert asyncio.run(run()) is None


def test_schema_migrate_uses_passed_conn():
    """_migrate_schema 现在接受外部 conn，避免建连过程中提前挂 self._conn。"""
    import inspect
    import backend.ctfagent.db as dbmod
    sig = inspect.signature(dbmod.Database._migrate_schema)
    assert "conn" in sig.parameters, "_migrate_schema 没有 conn 参数"


# ---------------------------------------------------------------- 3) record_flag

def test_record_flag_swallows_db_failure(monkeypatch):
    """R2：写库失败不许把异常抛给 report_flag（会导致重复提交）。"""
    import backend.ctfagent.benchmark as bmk
    import backend.ctfagent.db as dbmod

    async def boom(*a, **k):
        raise RuntimeError("no space left on device")

    monkeypatch.setattr(dbmod.db, "execute", boom, raising=False)
    emitted = []

    async def fake_emit(pid, typ, payload, **kw):
        emitted.append(payload)
        return None

    import backend.ctfagent.events as ev
    monkeypatch.setattr(ev, "emit", fake_emit)

    fid = asyncio.run(bmk.record_flag(
        "p1", "pace-01", "flag{x}", submitted=True, correct=True,
        awarded=100.0, flag_index=0,
    ))
    assert fid, "record_flag 失败时也要返回 id（调用方契约）"
    assert emitted and emitted[0].get("level") == "warn", "落库失败没有留下 warn 事件"
    assert "不要重复提交" in str(emitted[0].get("message"))


def test_record_flag_still_writes_on_success(monkeypatch):
    import backend.ctfagent.benchmark as bmk
    import backend.ctfagent.db as dbmod

    rows = []

    async def ok(sql, params=()):
        rows.append(params)

    monkeypatch.setattr(dbmod.db, "execute", ok, raising=False)
    fid = asyncio.run(bmk.record_flag(
        "p1", "pace-01", "flag{y}", submitted=True, correct=True,
        awarded=250.0, flag_index=0,
    ))
    assert fid
    assert rows and rows[0][0] == fid
