"""P73 无场景题却拿不到附件：必须大声报错，不许静默空转。

为什么值得防回归（2026-12-03）：
`BenchmarkClient`（tsecbench）**没有实现 fetch_attachments**，只有 ai_race 客户端
有；于是 `_download_no_scene_attachments` 永远返回 []，而给模型的简报却写着
「附件已下载到 workspace/challenge/」——纯附件题（逆向/取证/密码）变成"没有任何
素材、也不报错"的死局。本平台 10 道纯附件题合计 4700 分，正好全军覆没。

这里钉两件事：
1. 拿不到附件时 `_warn_no_attachments` 会发 warn 事件并往项目描述里写警告；
2. 重复触发不会重复写描述（幂等），避免每次 restart 都追加一遍。
"""
from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent import db as db_mod  # noqa: E402


PID = "p73_attach"


# 全程共用一个事件循环：aiosqlite 的连接绑在创建它的事件循环上，每个断言各起一个
# asyncio.run 会让它的工作线程回调到已关闭的循环（表现：测试绿但结尾挂住，
# 或者 emit 静默失败）。同目录 test_p74_flag_auto.py 有同样的处理。
_LOOP = None


def _run(coro):
    global _LOOP
    if _LOOP is None or _LOOP.is_closed():
        _LOOP = asyncio.new_event_loop()
    return _LOOP.run_until_complete(coro)


@pytest.fixture(scope="session", autouse=True)
def _close_loop_at_end():
    yield
    global _LOOP
    if _LOOP is not None and not _LOOP.is_closed():
        _LOOP.close()


@pytest.fixture()
def tmpdb(tmp_path, monkeypatch):
    d = db_mod.Database(str(tmp_path / "t.db"))
    _run(d.connect())
    _rebind_db(monkeypatch, d)
    yield d
    _run(d.close())


def _rebind_db(monkeypatch, d) -> None:
    """把所有 backend.ctfagent.* 模块里指向旧单例的 `db` 名字统一换掉。

    只 patch `db_mod.db` 和 `tools.db`/`events.db` 是不够的：`projects.py`、
    `graph.store` 等都是 `from .db import db` 的模块级引用，漏一个就会写到真库，
    于是「测试单独跑绿、全量跑红」这种诡异失败就来了（真踩过）。
    """
    orig = db_mod.db
    del orig
    for name, mod in list(sys.modules.items()):
        if not name.startswith("backend.ctfagent"):
            continue
        # 不能只挑 `db is db_mod.db` 的模块：前一个测试文件可能在它自己的 fixture
        # 生效期间才 import 某个模块，那个模块就把**当时的临时库**绑死了；
        # 按类型替换才不漏（否则 emit 静默写到已关闭的库，测试莫名其妙变红）。
        cur = getattr(mod, "db", None)
        if isinstance(cur, db_mod.Database) and cur is not d:
            monkeypatch.setattr(mod, "db", d, raising=False)


def _project(tmpdb) -> None:
    _run(tmpdb.execute(
        "INSERT INTO projects(id, name, kind, target, ports, scope, config, status, created_at, updated_at)"
        " VALUES(?,?,?,?,?,?,?,?,?,?)",
        (PID, "mk-attach", "single", None, None, "{}",
         json.dumps({"no_scene": True, "description": "逆向这个附件"}), "idle", 1.0, 1.0),
    ))


def _logs(tmpdb) -> list[str]:
    rows = _run(tmpdb.fetchall(
        "SELECT payload FROM events WHERE project_id=? AND type='log'", (PID,)))
    out = []
    for r in rows or []:
        try:
            out.append(json.loads(r["payload"] or "{}").get("message") or "")
        except Exception:
            continue
    return out


def _config(tmpdb) -> dict:
    row = _run(tmpdb.fetchone("SELECT config FROM projects WHERE id=?", (PID,)))
    return json.loads((row or {})["config"] or "{}")


def _desc(tmpdb) -> str:
    return str(_config(tmpdb).get("description") or "")


def test_warn_when_no_attachments(tmpdb):
    from backend.ctfagent.benchmark import _warn_no_attachments

    _project(tmpdb)
    _run(_warn_no_attachments({"id": PID}))
    msgs = _logs(tmpdb)
    assert any("没有下发任何附件" in m for m in msgs), msgs
    assert "警告" in _desc(tmpdb)
    assert _config(tmpdb)["no_attachments"] is True
    assert _config(tmpdb)["completion_reason"] == "no_attachments"
    row = _run(tmpdb.fetchone("SELECT status FROM projects WHERE id=?", (PID,)))
    assert row["status"] == "error"


def test_warn_is_idempotent(tmpdb):
    from backend.ctfagent.benchmark import _warn_no_attachments

    _project(tmpdb)
    _run(_warn_no_attachments({"id": PID}))
    first = _desc(tmpdb)
    _run(_warn_no_attachments({"id": PID}))
    assert _desc(tmpdb) == first, "重复 restart 不该把警告重复追加到描述里"


def test_download_returns_empty_for_tsecbench_client():
    """tsecbench 客户端确实没有 fetch_attachments —— 这就是上面那个死局的根因。"""
    from backend.ctfagent.benchmark import BenchmarkClient

    assert not hasattr(BenchmarkClient, "fetch_attachments"), (
        "如果哪天给 BenchmarkClient 实现了 fetch_attachments，本组测试的"
        "「必然拿不到附件」前提就变了，请连同 _warn_no_attachments 一起复核"
    )


def test_start_challenge_calls_warn_for_no_scene():
    """报警必须挂在 start_challenge 的 no_scene 分支上。

    （行为级用例见 test_warn_when_no_attachments；这里只钉调用点，因为
    `_download_no_scene_attachments` 在客户端没有 fetch_attachments 时会早退，
    尾部兜底根本走不到——这个调用点一丢，附件题又会静默空转。）
    """
    src = (REPO / "backend/ctfagent/benchmark.py").read_text(encoding="utf-8")
    marker = 'if (sub_project.get("config") or {}).get("no_scene"):'
    seg = src[src.index(marker): src.index(marker) + 700]
    assert "_warn_no_attachments" in seg, seg[:400]
