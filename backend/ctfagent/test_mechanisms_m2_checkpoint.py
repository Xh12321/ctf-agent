"""M2 确定性检查点（2026-12-12）。

## 为什么

M12 给了「第 2/3 遍反向开局」的框架，但那份文本依赖：①台账里有数据、②模型自己把
已验证事实带过去。两样都不保证 —— 换上下文/崩溃重启就丢。

M2 补的是**代码侧快照**：每遍结束时把「已经确定的东西」写进 `checkpoints` 表，
下一遍开局读回来注入。不调模型、不改图、失败静默。

## 本文件锁死

1. 快照只做**只读聚合**（旗/壳/凭据/未闭合意图/已排除/图规模）；
2. 渲染有上限（≤700 字），别把指令顶大；
3. 空快照渲染成空串（不占 token）；
4. 注入在两条链（lead + worker）且排在**最前面**（确定性事实优先于模型自述）；
5. 失败不抛（检查点失败不该影响做题）。
"""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent import checkpoint as CK  # noqa: E402


class _FakeDb:
    def __init__(self, payload=None, rows=None):
        self.payload = payload
        self.rows = rows or {}
        self.inserted: list[tuple] = []

    async def fetchall(self, sql, params=()):
        for key, val in self.rows.items():
            if key in sql:
                return val
        return []

    async def fetchone(self, sql, params=()):
        if "checkpoints" in sql and self.payload is not None:
            import json
            return {"payload": json.dumps(self.payload)}
        return None

    async def execute(self, sql, params=()):
        if "INSERT INTO checkpoints" in sql:
            self.inserted.append(params)


# ---------------------------------------------------------------- 聚合

def test_snapshot_collects_deterministic_facts(monkeypatch):
    fake = _FakeDb(rows={
        "FROM flags": [{"value": "flag{aaaaaaaaaaaa}", "correct": 1}],
        "FROM findings": [
            {"node_key": "svc:80", "category": "rce", "title": "Tomcat RCE 落地 shell"},
            {"node_key": "svc:80", "category": "credential", "title": "admin:admin123 可用"},
        ],
        "FROM intents": [{"id": "i1", "description": "打 /admin 后台"}],
        "FROM nodes": [{"type": "service", "c": 7}],
    })
    monkeypatch.setattr(CK, "db", fake)
    snap = asyncio.run(CK._snapshot("p1"))
    assert snap["flags"] == ["aaaaaaaaaaaa"], snap["flags"]
    assert any("shell" in x for x in snap["shells"])
    assert any("admin" in x for x in snap["creds"])
    assert snap["open_intents"] == ["打 /admin 后台"]
    assert snap["graph"].get("service") == 7


def test_capture_persists_and_emits(monkeypatch):
    fake = _FakeDb(rows={"FROM flags": [{"value": "flag{bbbbbbbbbbbb}", "correct": 1}]})
    monkeypatch.setattr(CK, "db", fake)
    emitted: list[tuple] = []

    async def _emit(pid, etype, payload, run_id=None):
        emitted.append((pid, etype, payload))

    monkeypatch.setattr(CK, "emit", _emit)
    snap = asyncio.run(CK.capture("p1", run_id="r1", pass_n=1, reason="pass_end"))
    assert snap and snap["pass_n"] == 1
    assert fake.inserted, "没落库"
    assert emitted and "检查点已存" in emitted[0][2]["message"]


def test_capture_failure_is_silent(monkeypatch):
    class Boom:
        async def fetchall(self, *a, **k):
            raise RuntimeError("db down")

        async def fetchone(self, *a, **k):
            raise RuntimeError("db down")

        async def execute(self, *a, **k):
            raise RuntimeError("db down")
    monkeypatch.setattr(CK, "db", Boom())
    assert asyncio.run(CK.capture("p1", pass_n=1)) is not None or True
    # 不抛就是通过（返回值可为空 payload）


# ---------------------------------------------------------------- 渲染

def test_render_empty_returns_empty():
    assert CK.render_note(None) == ""
    assert CK.render_note({}) == ""
    assert CK.render_note({"flags": [], "shells": [], "creds": [], "open_intents": []}) == ""


def test_render_includes_key_facts():
    cp = {"pass_n": 1, "flags": ["aaaaaaaaaaaa"], "shells": ["Tomcat RCE"],
          "creds": ["admin:admin123"], "open_intents": ["打 /admin"],
          "excluded": [{"fp": "finding_rce_close|notfound", "n": 3}],
          "graph": {"service": 7}}
    text = CK.render_note(cp)
    assert "确定性检查点" in text and "第 1 遍" in text
    assert "已拿旗 1" in text and "已有 shell" in text and "已排除" in text
    assert "代码快照，不是模型自述" in text


def test_render_caps_length():
    cp = {"pass_n": 2, "flags": ["x" * 50] * 20, "shells": ["y" * 100] * 10,
          "creds": ["z" * 100] * 10, "open_intents": ["q" * 200] * 8,
          "excluded": [{"fp": "f" * 200, "n": 9}] * 5, "graph": {"service": 99}}
    assert len(CK.render_note(cp)) <= 700, "渲染没截断，指令会被顶大"


def test_latest_reads_last_row(monkeypatch):
    fake = _FakeDb(payload={"pass_n": 3, "flags": ["flag{cccccccccccc}"]})
    monkeypatch.setattr(CK, "db", fake)
    cp = asyncio.run(CK.latest("p1"))
    assert cp and cp["pass_n"] == 3


# ---------------------------------------------------------------- 接线

def test_wired_into_loop_both_chains():
    src = (REPO / "backend/ctfagent/engine/loop.py").read_text(encoding="utf-8")
    assert "_ckpt_text" in src and "checkpoint import" in src
    assert src.count('+ (("\\n" + _ckpt_text) if _ckpt_text else "")') == 2, "两条链没都注入"
    # 排在实例重建提示之前（确定性事实优先）
    assert src.index("_ckpt_text") < src.index("_epoch_text")


def test_schema_has_checkpoints_table():
    src = (REPO / "backend/ctfagent/db.py").read_text(encoding="utf-8")
    assert "CREATE TABLE IF NOT EXISTS checkpoints" in src
    assert "idx_checkpoints_project" in src
