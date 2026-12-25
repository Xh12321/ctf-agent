"""提示成本/转化与平台完成状态辅助函数的聚焦回归测试。"""
from __future__ import annotations

import asyncio
import hashlib
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent import benchmark as bm  # noqa: E402
from backend.ctfagent import db as db_mod  # noqa: E402
from backend.ctfagent import hint_policy as hp  # noqa: E402

PID = "p_hint_policy"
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
    database = db_mod.Database(str(tmp_path / "hint.db"))
    _run(database.connect())
    for name, module in list(sys.modules.items()):
        if not name.startswith("backend.ctfagent"):
            continue
        current = getattr(module, "db", None)
        if isinstance(current, db_mod.Database) and current is not database:
            monkeypatch.setattr(module, "db", database, raising=False)
    yield database
    _run(database.close())


def _project(database, *, config: dict | None = None, pid: str = PID) -> dict:
    cfg = config if config is not None else {"benchmark": {"unique_code": "mk-1"}}
    _run(database.execute(
        "INSERT INTO projects(id, name, kind, target, ports, scope, config, status, parent_id,"
        " created_at, updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
        (pid, pid, "single", None, None, "{}", json.dumps(cfg), "idle", None, 1.0, 1.0),
    ))
    return {"id": pid, "parent_id": None, "config": cfg}


def _cfg(database, pid: str = PID) -> dict:
    row = _run(database.fetchone("SELECT config FROM projects WHERE id=?", (pid,)))
    return json.loads(row["config"])


def _events(database, type_: str, pid: str = PID) -> list[dict]:
    rows = _run(database.fetchall(
        "SELECT payload FROM events WHERE project_id=? AND type=? ORDER BY id", (pid, type_),
    ))
    return [json.loads(row["payload"] or "{}") for row in rows]


def _patch_client(monkeypatch, client, code: str = "mk-1") -> None:
    async def client_for_sub(_project):
        return client, code
    monkeypatch.setattr(bm, "_client_for_sub", client_for_sub)


class _Client:
    def __init__(self, *, hint=None, challenges=None, error=None, close_result=None):
        self.hint_response = hint if hint is not None else {"hint": "检查另一种编码", "cost": 10}
        self.challenges = challenges if challenges is not None else []
        self.error = error
        self.close_result = close_result if close_result is not None else {}
        self.hint_calls = 0
        self.charges = 0
        self.list_calls = 0
        self.close_calls = []

    async def hint(self, _code):
        self.hint_calls += 1
        if self.error:
            raise self.error
        self.charges += int(self.hint_response.get("cost") or 0)
        return self.hint_response

    async def list_challenges(self):
        self.list_calls += 1
        if self.error:
            raise self.error
        return self.challenges

    async def close(self, code):
        self.close_calls.append(code)
        if self.error:
            raise self.error
        return self.close_result


def test_fetch_hint_charges_once_and_initializes_state(tmpdb, monkeypatch):
    client = _Client()
    _patch_client(monkeypatch, client)
    project = _project(tmpdb, config={
        "benchmark": {"unique_code": "mk-1"},
        "evidence_keys": ["old-evidence"],
    })
    monkeypatch.setattr(hp, "time", SimpleNamespace(time=lambda: 1000.0))

    first = _run(bm.fetch_hint(project))
    assert first["cached"] is False and first["cost"] == 10
    state = _cfg(tmpdb)["hint_state"]
    assert state == {
        "fetched_at": 1000.0,
        "cost": 10,
        "hint_hash": hashlib.sha256("检查另一种编码".encode()).hexdigest(),
        "evidence_baseline": ["old-evidence"],
        "action_due_at": 1120.0,
        "status": "pending",
    }
    assert "检查另一种编码" not in json.dumps(state, ensure_ascii=False)

    second = _run(bm.fetch_hint(project))
    assert second["cached"] is True and second["hint"] == first["hint"]
    assert second["cost"] == 0
    third = _run(bm.fetch_hint(project))
    assert third["error"] == "hint_repeat"
    assert client.hint_calls == 1 and client.charges == 10
    assert _cfg(tmpdb)["benchmark"]["hint_views"] == 2
    assert _cfg(tmpdb)["hint_state"] == state, "缓存查看不得重置提示状态或成本"


def test_first_action_and_conversion_windows_are_idempotent(tmpdb, monkeypatch):
    initial = hp.build_hint_state("秘密提示正文", cost=5, baseline=["old"], fetched_at=1000)
    project = _project(tmpdb, config={"hint_state": initial})
    clock = [1120.0]
    monkeypatch.setattr(hp, "time", SimpleNamespace(time=lambda: clock[0]))

    assert _run(hp.note_hint_action(project, "tool", "action-1")) is True
    assert _run(hp.note_hint_action(project, "other", "action-2")) is False
    state = _cfg(tmpdb)["hint_state"]
    assert state["action_kind"] == "tool"
    assert state["action_evidence_key"] == "action-1"
    assert state["status"] == "acted"

    assert _run(hp.note_hint_conversion(project, "evidence", "new-5m")) is True
    assert _run(hp.note_hint_conversion(project, "evidence", "new-5m")) is False
    assert _run(hp.note_hint_conversion(project, "evidence", "old")) is False
    events = _events(tmpdb, "hint_conversion")
    assert len(events) == 1
    assert events[0]["window"] == "5m"
    assert events[0]["elapsed_sec"] == 120.0
    assert events[0]["cost"] == 5
    assert "秘密提示正文" not in json.dumps(events[0], ensure_ascii=False)

    clock[0] = 1301.0
    assert _run(hp.note_hint_conversion(project, "score", "flag-1", score=True)) is True
    assert _events(tmpdb, "hint_conversion")[-1]["window"] == "10m"
    clock[0] = 1601.0
    assert _run(hp.note_hint_conversion(project, "evidence", "too-late")) is False
    assert len(_events(tmpdb, "hint_conversion")) == 2
    state = _cfg(tmpdb)["hint_state"]
    assert state["status"] == "converted"
    assert state["action_evidence_key"] == "action-1"


@pytest.mark.parametrize("platform, expected_status, expected_done, expected_correct", [
    ({"correct_flag_count": 2, "total_flag_count": 2, "is_completed": True},
     "completed", True, 2),
    ({"correct_flag_count": 1, "total_flag_count": 2, "is_completed": False},
     "partial", False, 1),
])
def test_refresh_submission_progress_success(
    tmpdb, monkeypatch, platform, expected_status, expected_done, expected_correct,
):
    challenge = {"unique_code": "MK-1", **platform}
    client = _Client(challenges=[challenge])
    _patch_client(monkeypatch, client)
    project = _project(tmpdb, config={
        "benchmark": {"unique_code": "mk-1", "correct_flag_count": 0, "is_completed": False},
        "flag_count": 2,
        "keep_local": "yes",
    })

    result = _run(bm.refresh_submission_progress(project))
    assert result["refreshed"] is True and "error" not in result
    assert result["status"] == expected_status
    assert result["is_completed"] is expected_done
    assert result["correct_flag_count"] == expected_correct
    assert result["total_flag_count"] == 2
    cfg = _cfg(tmpdb)
    assert cfg["benchmark"]["correct_flag_count"] == expected_correct
    assert cfg["benchmark"]["total_flag_count"] == 2
    assert cfg["benchmark"]["is_completed"] is expected_done
    assert cfg["keep_local"] == "yes"


@pytest.mark.parametrize("platform", [
    {"correct_flag_count": 1, "total_flag_count": 9, "has_solved": True},
    {"correct_flag_count": 1, "total_flag_count": 9, "is_completed": True},
])
def test_refresh_never_completes_partial_nine_flag_task(tmpdb, monkeypatch, platform):
    client = _Client(challenges=[{"unique_code": "mk-1", **platform}])
    _patch_client(monkeypatch, client)
    project = _project(tmpdb, config={
        "benchmark": {"unique_code": "mk-1"}, "flag_count": 9,
    })
    result = _run(bm.refresh_submission_progress(project))
    assert result["refreshed"] is True
    assert result["correct_flag_count"] == 1 and result["total_flag_count"] == 9
    assert result["is_completed"] is False
    assert result["status"] == "partial"


def test_refresh_merges_latest_db_config_not_stale_caller(tmpdb, monkeypatch):
    from backend.ctfagent.projects import update_config

    project = _project(tmpdb, config={
        "benchmark": {"unique_code": "mk-1"}, "flag_count": 9,
    })
    latest = {
        "benchmark": {"unique_code": "mk-1"}, "flag_count": 9,
        "instance_epoch": 4, "hunt": {"pass_n": 2, "pass_elapsed_sec": 33},
        "research_state": {"run_count": 1},
    }
    _run(update_config(project["id"], latest))
    # caller deliberately remains the stale pre-start snapshot.
    client = _Client(challenges=[{
        "unique_code": "mk-1", "correct_flag_count": 1,
        "total_flag_count": 9, "is_completed": False,
    }])
    _patch_client(monkeypatch, client)
    result = _run(bm.refresh_submission_progress(project))
    assert result["refreshed"] is True and result["is_completed"] is False
    cfg = _cfg(tmpdb)
    assert cfg["instance_epoch"] == 4
    assert cfg["hunt"] == {"pass_n": 2, "pass_elapsed_sec": 33}
    assert cfg["research_state"] == {"run_count": 1}
    assert project["config"]["instance_epoch"] == 4


def test_refresh_submission_progress_failure_preserves_local_state(tmpdb, monkeypatch):
    original = {
        "benchmark": {"unique_code": "mk-1", "correct_flag_count": 2, "total_flag_count": 2},
        "flag_count": 2,
        "keep_local": {"value": 7},
    }
    project = _project(tmpdb, config=original)
    client = _Client(error=bm.BenchmarkError("network_error", "offline"))
    _patch_client(monkeypatch, client)

    result = _run(bm.refresh_submission_progress(project))
    assert result["error"] == "network_error" and result["refreshed"] is False
    assert result["is_completed"] is False, "查询失败不得按本地计数推导完成"
    assert result["correct_flag_count"] == 2 and result["total_flag_count"] == 2
    assert _cfg(tmpdb) == original
    assert project["config"] == original


def test_close_persists_stopped_into_config(tmpdb, monkeypatch):
    """2026-12-24：关题后 config 里必须写回 `stopped`，别让"已收口"的题还显示容器开着。

    实测（mock LLM 闭环）：平台 close 返回 `{"closed": true}`、没有 container_status，
    旧代码只把 `stopped` 发进审计事件，config 一直留着 `available`——复盘表和重开判断
    都会看到假象。
    """
    project = _project(tmpdb, config={"benchmark": {
        "unique_code": "mk-1", "container_status": "available",
        "container_addr": ["10.0.0.7:8080"],
    }})
    client = _Client(close_result={"unique_code": "mk-1", "closed": True})
    _patch_client(monkeypatch, client)

    assert _run(bm.close_challenge(project)) is None
    stored = _cfg(tmpdb)["benchmark"]
    assert stored["container_status"] == "stopped"
    # 地址留着当历史；它是"只在这道题开着的期间有效"，不是要抹掉的秘密
    assert stored["container_addr"] == ["10.0.0.7:8080"]
    assert project["config"]["benchmark"]["container_status"] == "stopped"


def test_close_failure_does_not_claim_stopped(tmpdb, monkeypatch):
    """close 三次都失败时不能把状态改成 stopped —— 平台那边容器可能还开着。"""
    project = _project(tmpdb, config={"benchmark": {
        "unique_code": "mk-1", "container_status": "available",
    }})
    client = _Client(error=bm.BenchmarkError("network_error", "offline"))
    _patch_client(monkeypatch, client)

    assert _run(bm.close_challenge(project)) is None
    assert _cfg(tmpdb)["benchmark"]["container_status"] == "available"
    assert len(client.close_calls) == 3, "失败要短重试 3 次"


def test_close_event_has_metadata_but_no_secrets(tmpdb, monkeypatch):
    from backend.ctfagent import app_version
    from backend.ctfagent.agents import pi_runtime

    secret = "top-secret-platform-token"
    project = _project(tmpdb, config={
        "benchmark": {"unique_code": "mk-1", "token": secret, "container_status": "running"},
        "api_key": secret,
        "supplied_auth": {"password": secret},
        "completion_reason": "environment_blocked",
        "environment_blocked": True,
        "hunt": {"pass_n": 2},
        "model": "safe-model",
    })
    client = _Client(close_result={"container_status": "stopped", "token": secret})
    _patch_client(monkeypatch, client)
    monkeypatch.setattr(app_version, "source_fingerprint", lambda: {
        "fingerprint": "abc123def456", "version": "test", "git_head": "abc123", "git_dirty": True,
    })
    monkeypatch.setattr(pi_runtime, "resolve_pi_route", lambda _role, model: ("safe-provider", model))

    assert _run(bm.close_challenge(project)) is None
    assert client.close_calls == ["mk-1"]
    events = _events(tmpdb, "challenge_close")
    assert len(events) == 1
    event = events[0]
    assert event["close_reason"] == "environment_blocked"
    assert event["container_status"] == "stopped"
    assert event["pass_n"] == 2 and event["environment_blocked"] is True
    assert event["source_fingerprint"] == "abc123def456"
    assert event["model_route"] == {"provider": "safe-provider", "model": "safe-model"}
    blob = json.dumps(event, ensure_ascii=False)
    assert secret not in blob
    assert "password" not in blob and "api_key" not in blob and "token" not in blob


def test_should_consider_hint_gate():
    assert hp.should_consider_hint(1, 0, 0, False, False) is False
    assert hp.should_consider_hint(1, 899.99, 0, False, False) is False
    assert hp.should_consider_hint(1, 900, 0, False, False) is True
    assert hp.should_consider_hint(1, 1200, 0, True, False) is False
    assert hp.should_consider_hint(1, 1200, 1, False, False) is False
    assert hp.should_consider_hint(1, 1200, 0, False, True) is False
    assert hp.should_consider_hint(2, 0, 0, False, False) is True
    assert hp.should_consider_hint(2, 1200, 0, True, False) is False
    assert hp.should_consider_hint(2, 1200, 0, False, True) is False
