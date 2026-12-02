"""P67-F2 回合结论持久化回归。"""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))


def test_digest_persisted():
    loop = (REPO / "backend/ctfagent/engine/loop.py").read_text(encoding="utf-8")
    assert "_persist_turn_digest" in loop
    assert 'source="lead"' in loop
    assert 'topic="turn-digest"' in loop


def test_digest_write(monkeypatch, tmp_path):
    """主手结论应写进黑板（带证据行）。"""
    from backend.ctfagent import blackboard as bb
    from backend.ctfagent.config import settings
    from backend.ctfagent.engine import loop as loop_mod

    monkeypatch.setattr(settings, "data_dir", str(tmp_path), raising=False)

    class FakeAgent:
        workspace_dir = str(tmp_path)

    text = "\n".join([
        "意图: 试 /admin",
        "结论: /admin 存在 200",
        "证据: GET /admin -> 200",
    ])
    loop_mod._persist_turn_digest(FakeAgent(), {"text": text})
    items = bb.list_intel(str(tmp_path))
    assert items
    assert "证据" in items[0]["evidence"]
