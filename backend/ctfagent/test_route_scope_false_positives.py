"""真实日志回归：route 不靠猜 task/路径，报告邮箱不冒充攻击目标。"""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from backend.ctfagent.agents.tools import _out_of_scope_hosts
from backend.ctfagent.engine import route_gate as G
from backend.ctfagent.exec.guard import Guard, extract_hosts
from backend.ctfagent.scope import Scope, public_hosts_in_text

REPO = Path(__file__).resolve().parents[2]
_SPEC = importlib.util.spec_from_file_location("route_context_regression", REPO / "tools" / "route.py")
assert _SPEC and _SPEC.loader
R = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(R)


def _project_context(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, pid: str = "p_route_real"):
    ws = tmp_path / pid
    ws.mkdir()
    (ws / "FINDINGS.md").write_text("# findings\n", encoding="utf-8")
    monkeypatch.chdir(ws)
    monkeypatch.setenv("CTF_AGENT_PROJECT_ID", pid)
    monkeypatch.delenv("CTF_AGENT_WORKSPACE", raising=False)
    monkeypatch.setattr(R, "WORK", str(tmp_path / "repo-work"))
    monkeypatch.setattr(G, "_gate_enabled", lambda: True)
    monkeypatch.setattr(G, "_gated", set())
    ctx = SimpleNamespace(
        project_id=pid,
        workspace_dir=str(ws),
        loot_dir=str(ws / "loot"),
    )
    expected = ws / "work" / pid / "route.json"
    return ctx, expected


def test_route_check_error_has_real_project_path_and_executable_fix(tmp_path, monkeypatch, capsys):
    ctx, expected = _project_context(tmp_path, monkeypatch, "p_error_path")

    rc = R.cmd_check(SimpleNamespace(task="guessed-t1", workspace=""))

    assert rc == 3
    out = capsys.readouterr().out
    assert "当前项目 id: p_error_path" in out
    assert "可用 task 标识: p_error_path" in out
    assert str(expected) in out
    assert "可执行修复:" in out
    assert f"cd {ctx.workspace_dir}" in out
    assert "record --task p_error_path --observe" in out
    assert "record --task guessed-t1" not in out


def test_route_record_uses_calling_context_and_passes_g0(tmp_path, monkeypatch, capsys):
    ctx, expected = _project_context(tmp_path, monkeypatch, "p_auto_route")
    assert G.check(ctx, "curl -s http://target/") is not None

    rc = R.cmd_record(SimpleNamespace(
        # 模拟日志里的错误猜测；项目上下文必须纠正它，而不是写到 REPO/work/t1。
        task="t1", workspace="", observe="URL 里有个像 ID 的数字，换 ID 返回 403",
        topn=3, reason="",
    ))

    assert rc == 0
    assert expected.is_file()
    rec = json.loads(expected.read_text(encoding="utf-8"))
    assert rec["task"] == "p_auto_route"
    assert rec["project_id"] == "p_auto_route"
    assert rec["observe"]
    assert rec["matched"], "测试观察必须产生真实路由命中，而不是空记录"
    assert not (Path(R.WORK) / "t1" / "route.json").exists()
    assert "已忽略猜测的 --task 't1'" in capsys.readouterr().out
    assert R.cmd_check(SimpleNamespace(task="t1", workspace="")) == 0
    assert G.check(ctx, "curl -s http://target/") is None
    G.mark_gated(ctx)
    assert "p_auto_route" in G._gated


def test_empty_or_unexplained_route_cannot_pass_g0(tmp_path, monkeypatch, capsys):
    ctx, expected = _project_context(tmp_path, monkeypatch, "p_no_empty_route")

    assert R.cmd_record(SimpleNamespace(
        task="", workspace="", observe="   ", topn=3, reason="",
    )) == 1
    assert not expected.exists()
    assert G._has_route_record(ctx.workspace_dir) is False

    # 即使无命中，也必须填写真实例外理由；否则不落任何 route.json。
    monkeypatch.setattr(R, "build_index", lambda: [])
    assert R.cmd_record(SimpleNamespace(
        task="", workspace="", observe="没有任何已有能力适用的实际形状", topn=3, reason="",
    )) == 3
    assert not expected.exists()
    assert G.check(ctx, "curl -s http://target/") is not None

    expected.parent.mkdir(parents=True)
    expected.write_text("", encoding="utf-8")
    assert G._has_route_record(ctx.workspace_dir) is False
    assert R.cmd_check(SimpleNamespace(task="", workspace="")) == 3
    assert "不存在或为空" in capsys.readouterr().out


@pytest.mark.parametrize("text", [
    "email=admin@admin.com",
    "报告正文：用户 admin@admin.com，凭证 password=hunter2",
    "user_info={'username':'admin','email':'admin@admin.com'}",
    "报告引用 https://outside.example.net/advisory，仅作文字参考，没有访问",
])
def test_report_userinfo_and_email_are_not_scope_targets(text):
    scope = Scope(targets=["target.com"], mode="strict")
    ctx = SimpleNamespace(
        project={"target": "target.com"}, scope=scope,
        peer_hosts=set(), own_addrs=set(),
    )
    assert public_hosts_in_text(text) == []
    assert _out_of_scope_hosts(ctx, text) == []


@pytest.mark.parametrize("command", [
    "curl -u admin@admin.com http://target.com/login",
    "curl --user=admin@admin.com http://target.com/login",
    "curl -d 'email=admin@admin.com&password=hunter2' http://target.com/login",
])
def test_guard_allows_credentials_and_email_data_on_authorized_target(command):
    guard = Guard(Scope(targets=["target.com"], mode="strict"), objective="flag")
    decision = guard.check_command(command)
    assert decision.allow is True, decision.reason
    assert decision.hosts == ["target.com"]
    assert "admin.com" not in extract_hosts(command)


def test_real_foreign_url_is_still_rejected():
    scope = Scope(targets=["target.com"], mode="strict")
    guard = Guard(scope, objective="flag")
    command = "curl -s https://outside.example.net/admin"
    decision = guard.check_command(command)
    assert decision.allow is False
    assert decision.category == "out_of_scope"
    assert "outside.example.net" in decision.reason

    ctx = SimpleNamespace(
        project={"target": "target.com"}, scope=scope,
        peer_hosts=set(), own_addrs=set(),
    )
    assert public_hosts_in_text("https://outside.example.net/admin") == ["outside.example.net"]
    assert _out_of_scope_hosts(ctx, command) == ["outside.example.net"]
