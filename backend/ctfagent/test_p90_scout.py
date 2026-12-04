"""P90 scout：开局把 SSH 常见口令试掉（代码角色，每主机整场一次）。

依据：B-01 的 flag2/3、B-02 的 flag5 都是 SSH 弱口令；我们实测模型基本不会主动去试。
抄 rui 的四条纪律：
1. 只试 6 组（再多会触发锁定，把正经登录也挡住）；
2. 三态判定：uid= 成功 / permission denied 才是"这组不行" / 连不上只记"没试成"（不记死路）；
3. 每主机整场一次（靠图的节点判重，不靠内存）；
4. 命中即停，凭据写进攻击图交给主手。
"""
from __future__ import annotations

import asyncio
import os
import stat
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent import db as db_mod  # noqa: E402
from backend.ctfagent import scout as S  # noqa: E402

PID = "p90_scout"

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
    for name, mod in list(sys.modules.items()):
        if not name.startswith("backend.ctfagent"):
            continue
        cur = getattr(mod, "db", None)
        if isinstance(cur, db_mod.Database) and cur is not d:
            monkeypatch.setattr(mod, "db", d, raising=False)
    yield d
    _run(d.close())


def _fake_sshpass(tmp_path, monkeypatch, *, body: str):
    """在 PATH 前置一个假 sshpass：body 是它要打印的内容（$? 由 exit 决定）。"""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    p = bin_dir / "sshpass"
    p.write_text("#!/bin/sh\n" + body + "\n", encoding="utf-8")
    p.chmod(p.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("PATH", f"{bin_dir}:{os.environ.get('PATH','')}")
    return p


def _project(host="10.0.0.5", port=22):
    return {"id": PID, "scope": {"targets": [f"{host}:{port}"]}, "config": {}}


def test_six_creds_only():
    assert len(S.QUICK_CREDS) == 6
    assert ("root", "root") in S.QUICK_CREDS


def test_ok_records_cred_and_stops(tmpdb, tmp_path, monkeypatch):
    _fake_sshpass(tmp_path, monkeypatch, body='echo "uid=0(root) gid=0(root)"; exit 0')
    res = _run(S.probe_and_record(_project(), budget_sec=10))
    assert res and res[0]["status"] == "ok"
    rows = _run(tmpdb.fetchall("SELECT key, title, type FROM nodes WHERE project_id=?", (PID,)))
    assert any(r["key"].startswith("scout:cred:") and "SSH 可登录" in (r["title"] or "") for r in rows)


def test_refused_records_negative_once(tmpdb, tmp_path, monkeypatch):
    _fake_sshpass(tmp_path, monkeypatch, body='echo "Permission denied (publickey,password)."; exit 255')
    first = _run(S.probe_and_record(_project(host="10.0.0.6"), budget_sec=10))
    assert first and first[0]["status"] == "refused"
    second = _run(S.probe_and_record(_project(host="10.0.0.6"), budget_sec=10))
    assert second == [], "每主机整场只试一次"
    rows = _run(tmpdb.fetchall("SELECT title FROM nodes WHERE project_id=?", (PID,)))
    assert sum(1 for r in rows if "常见口令速试都不行" in (r["title"] or "")) == 1


def test_unavailable_is_not_a_dead_end(tmpdb, tmp_path, monkeypatch):
    _fake_sshpass(tmp_path, monkeypatch, body='echo "Connection refused"; exit 255')
    res = _run(S.probe_and_record(_project(host="10.0.0.7"), budget_sec=10))
    assert res and res[0]["status"] == "unavailable"
    rows = _run(tmpdb.fetchall("SELECT key FROM nodes WHERE project_id=?", (PID,)))
    assert not any("negative" in (r["key"] or "") for r in rows), "连不上不能记死路（下轮还要重试）"
