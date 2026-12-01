"""AI Race 平台适配回归（2026-12-01）。

要点：
- 平台业务错误 HTTP 200 + code，只有 AD-000000 成功；
- 限频 3 次/秒；场景数上限（AD-162006）要映射成可重试的 capacity；
- 多 flag：flag_count = total_flag_num，进度取 current_user_solved。
"""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent import benchmark as bm  # noqa: E402
from backend.ctfagent.race_client import AiRaceClient, _addr, _retry_wait  # noqa: E402


def test_platform_registered():
    assert bm._platform_of({"platform": "ai_race"}) == "ai_race"
    client = bm._make_client("ai_race", "http://host", "tok")
    assert isinstance(client, AiRaceClient)
    assert client.base.endswith("/api/ct/agent/ai_race/race")


def test_addr_and_wait():
    assert _addr({"access_ip": "10.0.0.1", "access_port": 8080}) == "10.0.0.1:8080"
    assert _addr({"access_ip": "10.0.0.2"}) == "10.0.0.2"
    assert _addr({}) == ""
    assert _retry_wait("提交过于频繁，请在 2 秒后重试") >= 2.0
    assert _retry_wait("unknown") == 1.0


def test_list_mapping(monkeypatch):
    c = AiRaceClient("http://host", "tok")

    async def fake_call(method, path, *, params=None, json=None, retries=4):
        if path.endswith("question_list"):
            return {"total": 1, "list": [{
                "id": "10001", "name": "Web Easy", "direction": "web", "score": 100,
                "total_flag_num": 2, "current_user_solved": 1, "scene_status": 1,
                "attachment": [],
                "scene_addresses": [{"access_ip": "10.1.1.1", "access_port": 8080, "protocol": "http"}],
            }]}
        if path.endswith("question_info"):
            return {"desc": "题面", "attachment": [{"url": "http://host/file.apk"}],
                    "difficulty": "easy", "total_flag_num": 2}
        return {}

    monkeypatch.setattr(c, "_call", fake_call)
    items = asyncio.run(c.list_challenges())
    assert len(items) == 1
    it = items[0]
    assert it["unique_code"] == "10001"
    assert it["flag_count"] == 2
    assert it["total_score"] == 100
    assert "file.apk" in it["description"]


def test_start_returns_scene_addrs(monkeypatch):
    c = AiRaceClient("http://host", "tok")

    async def fake_call(method, path, *, params=None, json=None, retries=4):
        if path.endswith("question_start"):
            return {}
        if path.endswith("question_instance_info"):
            return {"scene_status": 1,
                    "scene_addresses": [{"access_ip": "10.1.1.2", "access_port": 22}]}
        return {}

    monkeypatch.setattr(c, "_call", fake_call)
    res = asyncio.run(c.start("10001"))
    assert res["container_addr"] == ["10.1.1.2:22"]


def test_submit_mapping(monkeypatch):
    c = AiRaceClient("http://host", "tok")

    async def fake_call(method, path, *, params=None, json=None, retries=4):
        if path.endswith("submit_flag"):
            return {"is_pass": True, "score": 300, "is_duplicate": False}
        if path.endswith("question_info"):
            return {"total_flag_num": 3, "current_user_solved": 2}
        return {}

    monkeypatch.setattr(c, "_call", fake_call)
    out = asyncio.run(c.submit("10001", "flag{x}"))
    assert out["correct"] is True
    assert out["awarded"] == 300
    assert out["correct_flag_count"] == 2
    assert out["total_flag_count"] == 3


def test_hint_unsupported():
    c = AiRaceClient("http://host", "tok")
    try:
        asyncio.run(c.hint("10001"))
    except Exception as e:
        assert getattr(e, "code", "") == "hint_unavailable"
    else:
        raise AssertionError("hint 应该报不支持")
