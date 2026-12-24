"""G0 只能由真实路由记录通过，不能由任意成功命令自动跳过。"""
from __future__ import annotations

from types import SimpleNamespace

from backend.ctfagent.engine import route_gate as G


def test_successful_command_does_not_substitute_route_record(tmp_path, monkeypatch):
    (tmp_path / "FINDINGS.md").write_text("# findings\n", encoding="utf-8")
    ctx = SimpleNamespace(
        project_id="p92-g0",
        workspace_dir=str(tmp_path),
        loot_dir=str(tmp_path / "loot"),
    )
    monkeypatch.setattr(G, "_gate_enabled", lambda: True)
    monkeypatch.setattr(G, "_gated", set())

    G.mark_gated(ctx)
    assert "p92-g0" not in G._gated
    assert G.check(ctx, "curl -s http://target/") is not None

    record = tmp_path / "work" / "t1" / "route.json"
    record.parent.mkdir(parents=True)
    record.write_text('{"observe": "http entry"}', encoding="utf-8")
    G.mark_gated(ctx)
    assert "p92-g0" in G._gated
    assert G.check(ctx, "curl -s http://target/") is None


def test_gate_error_uses_current_project_and_real_record_path(tmp_path, monkeypatch):
    (tmp_path / "FINDINGS.md").write_text("# findings\n", encoding="utf-8")
    ctx = SimpleNamespace(
        project_id="p-current",
        workspace_dir=str(tmp_path),
        loot_dir=str(tmp_path / "loot"),
    )
    monkeypatch.setattr(G, "_gate_enabled", lambda: True)
    monkeypatch.setattr(G, "_gated", set())
    msg = G.check(ctx, "curl -s http://target/")
    assert "--task p-current" in msg
    assert str(tmp_path / "work" / "p-current" / "route.json") in msg
    assert "--task t1" not in msg


def test_empty_route_record_is_not_accepted(tmp_path):
    record = tmp_path / "work" / "t1" / "route.json"
    record.parent.mkdir(parents=True)
    record.write_text("", encoding="utf-8")
    assert not G._has_route_record(str(tmp_path))
    record.write_text('{"ok": true}', encoding="utf-8")
    assert G._has_route_record(str(tmp_path))
