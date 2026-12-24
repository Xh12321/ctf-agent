"""P0：benchmark 附件、题型传播与不可重排原因的回归测试。"""
from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))


def _run(coro):
    return asyncio.run(coro)


def _imported_config(monkeypatch, challenge: dict) -> dict:
    from backend.ctfagent import benchmark as bm

    captured: dict = {}

    async def fake_execute(sql, params=()):
        captured["sql"] = sql
        captured["params"] = params

    monkeypatch.setattr(bm.db, "execute", fake_execute)
    ch = {"unique_code": "P0-1", "flag_count": 1, **challenge}
    _run(bm._create_challenge_subproject("parent", ch, "https://example.test", parent={"config": {}}))
    return json.loads(captured["params"][6])


@pytest.mark.parametrize(
    ("challenge", "expected"),
    [
        ({"category": "CRYPTO", "description": "RSA 参数"}, "crypto"),
        ({"group": "Forensics", "description": "pcap 流量"}, "misc"),
        ({"type": "Steganography", "description": "PNG 图片"}, "misc"),
        ({"ctf_category": "逆向", "description": "ELF 校验"}, "reverse"),
        ({"group": "Pwn"}, "pwn"),  # Slab list_challenges 摊平后的分类字段
        ({"category": "Web 安全"}, "web"),
        ({"category": "unknown", "group": "密码学"}, "crypto"),
    ],
)
def test_import_propagates_explicit_category_and_offline(monkeypatch, challenge, expected):
    cfg = _imported_config(monkeypatch, {**challenge, "has_scene": False})
    assert cfg["ctf_category"] == expected
    assert cfg["offline"] is True
    assert cfg["no_scene"] is True
    assert "本地附件分析" in cfg["description"]
    assert "直接在本地分析（逆向/取证/密码/代码审计）" not in cfg["description"]


def test_import_does_not_guess_category_from_challenge_text(monkeypatch):
    cfg = _imported_config(monkeypatch, {
        "name": "RSA-pcap-PNG-ELF",
        "description": "RSA、pcap、PNG、ELF 都可能只是素材，不是分类字段",
        "has_scene": False,
    })
    assert cfg["ctf_category"] == ""


def test_no_scene_description_is_neutral_without_universal_reverse(monkeypatch):
    cfg = _imported_config(monkeypatch, {
        "category": "crypto",
        "description": "RSA: n/e/c",
        "has_scene": False,
    })
    assert "本地附件分析" in cfg["description"]
    assert "逆向" not in cfg["description"]
    assert "不要等靶场" in cfg["description"]


def test_scene_challenge_is_not_marked_offline(monkeypatch):
    cfg = _imported_config(monkeypatch, {"category": "web", "has_scene": True})
    assert cfg["ctf_category"] == "web"
    assert cfg["offline"] is False
    assert "no_scene" not in cfg


def test_no_scene_without_attachments_fails_fast(monkeypatch):
    from backend.ctfagent import benchmark as bm

    warnings = []

    class Client:
        async def start(self, uc):
            raise AssertionError("no_scene 不应创建远程场景")

        async def fetch_attachments(self, uc):
            return []

    async def fake_client(sub):
        return Client(), "P0-no-files"

    async def fake_warn(sub):
        warnings.append(sub["id"])

    monkeypatch.setattr(bm, "_client_for_sub", fake_client)
    monkeypatch.setattr(bm, "_warn_no_attachments", fake_warn)
    with pytest.raises(bm.BenchmarkError) as caught:
        _run(bm.start_challenge({"id": "p_empty", "config": {"no_scene": True, "offline": True}}))
    assert caught.value.code == bm.NO_ATTACHMENTS_REASON
    assert warnings == ["p_empty"]


def test_known_no_attachments_fails_before_platform_client(monkeypatch):
    from backend.ctfagent import benchmark as bm

    async def forbidden_client(sub):
        raise AssertionError("已知缺附件时不应再访问平台或创建运行上下文")

    async def fake_warn(sub):
        return None

    monkeypatch.setattr(bm, "_client_for_sub", forbidden_client)
    monkeypatch.setattr(bm, "_warn_no_attachments", fake_warn)
    with pytest.raises(bm.BenchmarkError) as caught:
        _run(bm.start_challenge({
            "id": "p_known_empty",
            "config": {"no_scene": True, "no_attachments": True},
        }))
    assert caught.value.code == bm.NO_ATTACHMENTS_REASON


class _FakeManager:
    def __init__(self):
        self.started: list[str] = []
        self.stopped: list[str] = []
        self.running_ids: set[str] = set()

    def is_running(self, project_id):
        return project_id in self.running_ids

    def is_queued(self, project_id):
        return False

    def start(self, project_id, *, hard_restart=False):
        self.started.append(project_id)
        return object()

    async def stop(self, project_id):
        self.stopped.append(project_id)
        self.running_ids.discard(project_id)
        return True


def _sub(project_id: str, unique_code: str, **config) -> dict:
    cfg = {
        "benchmark": {"unique_code": unique_code},
        "flag_count": 1,
        **config,
    }
    return {
        "id": project_id,
        "kind": "single",
        "parent_id": "p0-parent",
        "status": "idle",
        "config": json.dumps(cfg, ensure_ascii=False),
    }


def _install_autopilot_fakes(monkeypatch, subs):
    from backend.ctfagent import benchmark as bm
    from backend.ctfagent.engine import scheduler as scheduler_mod
    from backend.ctfagent import projects as projects_mod

    parent = {
        "id": "p0-parent",
        "kind": "benchmark",
        "status": "idle",
        "config": {"autopilot": True, "challenges": []},
    }
    fake_manager = _FakeManager()

    async def fake_get_project(project_id):
        return parent if project_id == parent["id"] else None

    async def fake_update_status(project_id, status):
        return None

    async def fake_ensure_alive():
        return False

    async def fake_fetchall(sql, params=()):
        assert "FROM projects" in sql
        return subs

    async def fake_orphans(parent_id):
        return {"closed": 0}

    async def fake_completed(items):
        return set()

    async def fake_progress(items):
        return {s["id"]: 0 for s in items}

    async def fake_attempts(ids, **kwargs):
        return {project_id: 0 for project_id in ids}

    monkeypatch.setattr(scheduler_mod, "manager", fake_manager)
    monkeypatch.setattr(projects_mod, "get_project", fake_get_project)
    monkeypatch.setattr(projects_mod, "update_status", fake_update_status)
    monkeypatch.setattr(bm.db, "ensure_alive", fake_ensure_alive)
    monkeypatch.setattr(bm.db, "fetchall", fake_fetchall)
    monkeypatch.setattr(bm, "reconcile_orphan_containers", fake_orphans)
    monkeypatch.setattr(bm, "_completed_sub_ids", fake_completed)
    monkeypatch.setattr(bm, "_flag_progress_map", fake_progress)
    monkeypatch.setattr(bm, "real_attempt_counts", fake_attempts)
    return fake_manager


@pytest.mark.parametrize(
    "blocked_config",
    [
        {"no_scene": True, "no_attachments": True, "completion_reason": "no_attachments"},
        {"completion_reason": "wrong_flag_cap"},
    ],
)
def test_autopilot_never_manager_starts_blocked_challenge(monkeypatch, blocked_config):
    from backend.ctfagent import benchmark as bm

    blocked = _sub("p_blocked", "P0-blocked", **blocked_config)
    manager = _install_autopilot_fakes(monkeypatch, [blocked])
    result = _run(bm.autopilot_tick("p0-parent"))
    assert manager.started == []
    assert result["started"] == 0
    assert result["picked"] == []
    assert result["remaining"] == 0
    assert result["remaining_fresh"] == 0


def test_autopilot_still_starts_unblocked_control(monkeypatch):
    from backend.ctfagent import benchmark as bm

    healthy = _sub("p_healthy", "P0-healthy")
    manager = _install_autopilot_fakes(monkeypatch, [healthy])
    result = _run(bm.autopilot_tick("p0-parent"))
    assert manager.started == ["p_healthy"]
    assert result["started"] == 1
    assert result["picked"] == ["P0-healthy"]


def test_running_no_attachments_is_stopped_and_released(monkeypatch):
    from backend.ctfagent import benchmark as bm

    missing = _sub(
        "p_running_missing", "P0-running-missing",
        no_scene=True, no_attachments=True, completion_reason="no_attachments",
    )
    manager = _install_autopilot_fakes(monkeypatch, [missing])
    manager.running_ids.add("p_running_missing")
    warned = []

    async def fake_warn(project):
        warned.append(project["id"])

    monkeypatch.setattr(bm, "_warn_no_attachments", fake_warn)
    result = _run(bm.autopilot_tick("p0-parent"))
    assert manager.stopped == ["p_running_missing"]
    assert manager.started == []
    assert warned == ["p_running_missing"]
    assert result["running"] == 0
    assert result["stopped"] == ["p_running_missing"]


def test_no_attachments_is_never_completed_from_stale_score(monkeypatch):
    from backend.ctfagent import benchmark as bm

    project = _sub("p_empty_score", "P0-empty-score", no_attachments=True)
    cfg = json.loads(project["config"])
    cfg["benchmark"]["correct_flag_count"] = 1
    project["config"] = json.dumps(cfg)

    async def forbidden_flag_query(sql, params=()):
        raise AssertionError("no_attachments 应在计分查询前排除")

    monkeypatch.setattr(bm.db, "fetchall", forbidden_flag_query)
    assert _run(bm._completed_sub_ids([project])) == set()


def test_wrong_flag_cap_is_blocked_but_not_completed_by_reason(monkeypatch):
    from backend.ctfagent import benchmark as bm

    project = _sub("p_cap", "P0-cap", completion_reason=bm.WRONG_FLAG_CAP_REASON)
    assert bm.autopilot_block_reason(project) == bm.WRONG_FLAG_CAP_REASON

    async def no_correct_flags(sql, params=()):
        return []

    monkeypatch.setattr(bm.db, "fetchall", no_correct_flags)
    assert _run(bm._completed_sub_ids([project])) == set()
    assert project["status"] == "idle"
