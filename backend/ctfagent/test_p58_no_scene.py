"""无场景题（附件题）回归：不调起场景、附件落到 workspace/challenge。"""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))


def test_no_scene_attachment_download(monkeypatch, tmp_path):
    from backend.ctfagent import benchmark as bm
    from backend.ctfagent.config import settings
    from backend.ctfagent import projects as projects_mod

    monkeypatch.setattr(settings, "workspaces_dir", str(tmp_path / "ws"), raising=False)

    async def _none(_pid):
        return None

    monkeypatch.setattr(projects_mod, "get_project", _none)

    class FakeClient:
        async def fetch_attachments(self, uc):
            return [("a.zip", b"PK\x03\x04zip"), ("flag.txt", b"hello")]

    names = asyncio.run(bm._download_no_scene_attachments({"id": "p_test"}, FakeClient(), "1"))
    assert names == ["a.zip", "flag.txt"]
    base = tmp_path / "ws" / "p_test" / "challenge"
    assert (base / "a.zip").read_bytes() == b"PK\x03\x04zip"


def test_no_scene_start_skips_platform(monkeypatch):
    from backend.ctfagent import benchmark as bm

    async def fake_client(sub):
        class C:
            async def start(self, uc):
                raise AssertionError("无场景题不应调用平台 start")
            async def fetch_attachments(self, uc):
                return []
        return C(), "uc1"

    async def fake_download(sub, client, uc):
        return []

    async def fake_warn(sub):
        return None

    monkeypatch.setattr(bm, "_client_for_sub", fake_client)
    monkeypatch.setattr(bm, "_download_no_scene_attachments", fake_download)
    monkeypatch.setattr(bm, "_warn_no_attachments", fake_warn)
    with pytest.raises(bm.BenchmarkError) as caught:
        asyncio.run(bm.start_challenge({"id": "p_x", "config": {"no_scene": True}}))
    assert caught.value.code == bm.NO_ATTACHMENTS_REASON
