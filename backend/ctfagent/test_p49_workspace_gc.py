"""P49-2 回归：删项目要连工作区目录一起删（2026-11-29 体检）。

体检发现 `_purge_project_rows()` 只删数据库行，全仓没有 rmtree：
- 工作区目录永久残留（实测 2 个孤儿目录 `p_766b6a29d3be` / `p_3a8527ac7ddb`）；
- 2,012 MB 工作区里 418 个目录对应 444 个项目行，越删越对不上。
"""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent import projects  # noqa: E402


def test_remove_workspace(tmp_path, monkeypatch):
    monkeypatch.setattr(projects, "workspace_path", lambda pid: tmp_path / pid)
    ws = tmp_path / "p_abc"
    (ws / "loot").mkdir(parents=True)
    (ws / "loot" / "flag.txt").write_text("x", encoding="utf-8")
    assert projects.remove_workspace("p_abc") is True
    assert not ws.exists()
    # 幂等：已经不存在时返回 False，不抛异常
    assert projects.remove_workspace("p_abc") is False


def test_remove_workspace_rejects_bad_pid(tmp_path, monkeypatch):
    monkeypatch.setattr(projects, "workspace_path", lambda pid: tmp_path / pid)
    outside = tmp_path / "other"
    outside.mkdir()
    for bad in ("", "  ", "../other", "p/../other", ".hidden", "a b"):
        assert projects.remove_workspace(bad) is False, bad
    assert outside.exists()


def test_purge_calls_remove_workspace():
    src = (REPO / "backend/ctfagent/projects.py").read_text(encoding="utf-8")
    seg = src[src.index("async def _purge_project_rows"):]
    seg = seg[:seg.index("\n\n\nasync def") if "\n\n\nasync def" in seg else len(seg)]
    assert "remove_workspace(pid)" in seg
