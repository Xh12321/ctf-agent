"""P74 平台错误语义：`invalid_state` 是**通用状态冲突**，不是"任务结束"。

为什么值得防回归（2026-12-04，来自 rui-ctf-agent 0.6.1 的实测教训）：
它早年把 `invalid_state` 当"任务已结束"，结果一次提交撞上就收官——一场 8 小时的
任务在 68 分钟停了，50 道题只启动了 24 道。我们原来是同一类实现：`submit_flag`
撞到 `is_environment_closed_error` 就 `mark_environment_closed()` + 停所有兄弟 run。

这里钉四件事：
1. 五类错误分类（slot_full / not_found / task_ended / transient / other）各自归位；
2. **提交/提示失败不改环境状态**（只记信号）；
3. "任务结束"信号要连续 N 次才算数，任何一次成功调用都会清零；
4. 题目级"没有这道题"不能被当成任务结束。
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
from backend.ctfagent.benchmark import BenchmarkError  # noqa: E402

PID = "p74_sem"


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
    # 注意：不能只挑 `db is db_mod.db` 的模块——前一个测试文件可能在 fixture 生效
    # 期间才 import 某个模块，于是它把**当时的临时库**绑死了；按类型替换才不漏。
    for name, mod in list(sys.modules.items()):
        if not name.startswith("backend.ctfagent"):
            continue
        cur = getattr(mod, "db", None)
        if isinstance(cur, db_mod.Database) and cur is not d:
            monkeypatch.setattr(mod, "db", d, raising=False)
    yield d
    _run(d.close())


def _project(tmpdb, pid: str = PID, *, config: dict | None = None, parent_id=None) -> None:
    _run(tmpdb.execute(
        "INSERT INTO projects(id, name, kind, target, ports, scope, config, status, parent_id,"
        " created_at, updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
        (pid, pid, "single", None, None, "{}", json.dumps(config or {}),
         "idle", parent_id, 1.0, 1.0),
    ))


def _cfg(tmpdb, pid: str = PID) -> dict:
    row = _run(tmpdb.fetchone("SELECT config FROM projects WHERE id=?", (pid,)))
    return json.loads((row or {})["config"] or "{}") if row else {}


def _err(code: str, message: str, status: int = 409) -> BenchmarkError:
    return BenchmarkError(code, message, status)


# ---------------------------------------------------------------------------
# 1. 五类分类
# ---------------------------------------------------------------------------


def test_capacity_is_slot_full():
    from backend.ctfagent import benchmark as bm

    e = _err("invalid_state", "max active containers reached (3/3)")
    assert bm.classify_platform_error(e) == bm.PLATFORM_SLOT_FULL
    assert bm.is_capacity_error(e) is True


def test_missing_challenge_is_not_task_ended():
    from backend.ctfagent import benchmark as bm

    for e in (
        _err("challenge_not_found", "challenge not found"),
        _err("http_error", "题目不存在"),
        _err("not_found", "removed"),
    ):
        assert bm.classify_platform_error(e) == bm.PLATFORM_NOT_FOUND, e
        assert bm.is_environment_closed_error(e) is False, (
            "题目级不存在被当成任务结束，会把整场停掉"
        )


def test_task_level_ended():
    from backend.ctfagent import benchmark as bm

    e = _err("invalid_state", "task task_123 already finished")
    assert bm.classify_platform_error(e) == bm.PLATFORM_TASK_ENDED
    assert bm.is_environment_closed_error(e) is True
    assert bm.classify_platform_error(
        _err("task_not_found", "nope", 404)) == bm.PLATFORM_TASK_ENDED


def test_transient_and_other():
    from backend.ctfagent import benchmark as bm

    assert bm.classify_platform_error(_err("network_error", "dns")) == bm.PLATFORM_TRANSIENT
    assert bm.classify_platform_error(_err("boom", "whatever", 500)) == bm.PLATFORM_OTHER
    assert bm.classify_platform_error(ValueError("x")) == bm.PLATFORM_OTHER


# ---------------------------------------------------------------------------
# 2. 结束信号要连续 N 次
# ---------------------------------------------------------------------------


def test_ended_signal_needs_consecutive_polls():
    from backend.ctfagent import benchmark as bm

    bm.note_platform_alive("p74_streak")
    assert bm.ended_polls_required() >= 2
    assert bm.note_ended_signal("p74_streak") is False
    assert bm.note_ended_signal("p74_streak") is True
    bm.note_platform_alive("p74_streak")
    assert bm.ended_signal_count("p74_streak") == 0
    assert bm.note_ended_signal("p74_streak") is False


# ---------------------------------------------------------------------------
# 3. 提交/提示失败不改环境状态
# ---------------------------------------------------------------------------


class _Client:
    def __init__(self, exc=None, res=None):
        self.exc = exc
        self.res = res or {}

    async def submit(self, code, flag):
        if self.exc:
            raise self.exc
        return self.res

    async def hint(self, code):
        if self.exc:
            raise self.exc
        return self.res


def _patch_client(monkeypatch, client) -> None:
    from backend.ctfagent import benchmark as bm

    async def _cf(sub):
        return client, "mk-1"

    monkeypatch.setattr(bm, "_client_for_sub", _cf)
    bm.note_platform_alive(PID)


def test_submit_invalid_state_does_not_close_env(tmpdb, monkeypatch):
    from backend.ctfagent import benchmark as bm

    _project(tmpdb)
    _patch_client(monkeypatch, _Client(exc=_err("invalid_state", "task already finished")))
    res = _run(bm.submit_flag(
        {"id": PID, "parent_id": None, "config": {"benchmark": {"unique_code": "mk-1"}}},
        "flag{x-1}"))
    assert res.get("error") == "invalid_state"
    assert not _cfg(tmpdb).get("env_closed"), "一次提交异常就把整场标关停了"
    assert bm.ended_signal_count(PID) == 1


def test_submit_success_resets_streak(tmpdb, monkeypatch):
    from backend.ctfagent import benchmark as bm

    _project(tmpdb)
    _patch_client(monkeypatch, _Client(exc=_err("invalid_state", "task already finished")))
    sub = {"id": PID, "parent_id": None, "config": {"benchmark": {"unique_code": "mk-1"}}}
    _run(bm.submit_flag(sub, "flag{x-1}"))
    assert bm.ended_signal_count(PID) == 1
    _patch_client(monkeypatch, _Client(res={"correct": True, "awarded": 100}))
    _run(bm.submit_flag(sub, "flag{x-2}"))
    assert bm.ended_signal_count(PID) == 0, "平台正常应答后结束计数必须清零"


def test_hint_invalid_state_does_not_close_env(tmpdb, monkeypatch):
    from backend.ctfagent import benchmark as bm

    _project(tmpdb)
    _patch_client(monkeypatch, _Client(exc=_err("invalid_state", "already finished")))
    res = _run(bm.fetch_hint(
        {"id": PID, "parent_id": None, "config": {"benchmark": {"unique_code": "mk-1"}}}))
    assert res.get("error") == "invalid_state"
    assert not _cfg(tmpdb).get("env_closed"), "取提示失败不该停整场（平台上这常表示已通关）"


# ---------------------------------------------------------------------------
# 4. run 级：第一次只让槽，第二次才收场
# ---------------------------------------------------------------------------


def test_abort_run_only_halts_on_second_signal(tmpdb, monkeypatch):
    from backend.ctfagent import benchmark as bm
    from backend.ctfagent.engine import loop as loop_mod

    _project(tmpdb, PID)
    _project(tmpdb, "p74_parent", config={})
    bm.note_platform_alive("p74_parent")
    halted: list[str] = []
    statuses: list[dict] = []

    async def _fake_halt(**kw):
        halted.append(str(kw.get("reason") or ""))

    async def _fake_finish(*a, **kw):
        return None

    async def _fake_update(pid, status):
        return None

    async def _fake_emit(pid, typ, payload=None, run_id=None, **kw):
        if typ == "status":
            statuses.append(payload or {})
        return {}

    monkeypatch.setattr(loop_mod, "_halt_closed_env", _fake_halt)
    monkeypatch.setattr(loop_mod, "_finish_run", _fake_finish)
    monkeypatch.setattr(loop_mod, "update_status", _fake_update)
    monkeypatch.setattr(loop_mod, "emit", _fake_emit)
    project = {"id": PID, "parent_id": "p74_parent", "config": {}}
    err = _err("invalid_state", "task task_x already finished")
    assert _run(loop_mod._abort_run_on_platform_error(
        err, project=project, project_id=PID, rid="r1")) is True
    assert halted == [], "第一次结束信号就把整场 halt 了"
    assert statuses[-1].get("reason") == "platform_suspect"
    assert _run(loop_mod._abort_run_on_platform_error(
        err, project=project, project_id=PID, rid="r2")) is True
    assert len(halted) == 1 and "env_closed" in halted[0]
