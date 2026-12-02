"""P67-E2 跨题黑板（同族打法共享）回归。"""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))


def test_global_intel_requires_evidence(monkeypatch, tmp_path):
    from backend.ctfagent import blackboard as bb
    from backend.ctfagent.config import settings

    monkeypatch.setattr(settings, "data_dir", str(tmp_path), raising=False)
    bad = bb.add_global_intel("有个默认口令 admin/admin", evidence="")
    assert bad["ok"] is False
    ok = bb.add_global_intel("某 CMS 后台默认口令 admin/admin",
                            evidence="POST /login admin:admin -> 302 /dashboard",
                            cluster="cms-default")
    assert ok["ok"] is True
    items = bb.list_global_intel(cluster="cms-default")
    assert len(items) == 1


def test_global_brief_filtered(monkeypatch, tmp_path):
    from backend.ctfagent import blackboard as bb
    from backend.ctfagent.config import settings

    monkeypatch.setattr(settings, "data_dir", str(tmp_path), raising=False)
    bb.add_global_intel("A 族打法", evidence="cmd -> out aaaaaa", cluster="fam-a")
    bb.add_global_intel("B 族打法", evidence="cmd -> out bbbbbb", cluster="fam-b")
    text = bb.global_brief(cluster="fam-a")
    assert "A 族打法" in text
    assert "B 族打法" not in text


def test_infer_cluster_from_attachment(tmp_path):
    from backend.ctfagent.blackboard import infer_cluster

    cdir = tmp_path / "challenge"
    cdir.mkdir(parents=True)
    (cdir / "reverse-11-rustall.zip").write_bytes(b"PK")
    got = infer_cluster(str(tmp_path))
    assert got == "rustall"


def test_tools_and_wiring():
    tools = (REPO / "backend/ctfagent/agents/tools.py").read_text(encoding="utf-8")
    assert '"broadcast"' in tools
    assert "global_scope" in tools
    assert "add_global_intel" in tools
    loop = (REPO / "backend/ctfagent/engine/loop.py").read_text(encoding="utf-8")
    assert "同族已验证打法" in loop
    assert "infer_cluster" in loop
