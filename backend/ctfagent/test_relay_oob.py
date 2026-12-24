"""RCE 自动通道登记、受控一次性 OOB 与 flag WAF 证据回归。"""
from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import re
import sys
import urllib.error
import urllib.request

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent import oob as O  # noqa: E402
from backend.ctfagent import relay as R  # noqa: E402
from backend.ctfagent.agents import tools as T  # noqa: E402
from backend.ctfagent.agents.context import AgentContext  # noqa: E402
from backend.ctfagent.exec.guard import Guard  # noqa: E402
from backend.ctfagent.scope import Scope  # noqa: E402


def _group_live(pgid: int) -> list[int]:
    """组内仍存活的进程（排除僵尸）——断言要用真实意图。"""
    return O._group_live_members(int(pgid))


def _wait_no_live(pgid: int, timeout: float = 2.0, step: float = 0.05) -> list[int]:
    """有界轮询等清理完成（D-12：全量负载下后台清理可能还没跑完）。"""
    import time as _time

    deadline = _time.monotonic() + timeout
    live = _group_live(pgid)
    while live and _time.monotonic() < deadline:
        _time.sleep(step)
        live = _group_live(pgid)
    return live


def _ctx(tmp_path: Path, pid: str) -> AgentContext:
    scope = Scope(targets=["entry.test"], mode="strict")
    ctx = AgentContext(
        project_id=pid, workspace_dir=str(tmp_path / "ws"),
        loot_dir=str(tmp_path / "loot"), scope=scope, guard=Guard(scope),
        run_id="relay-oob-test",
    )
    ctx.project = {
        "id": pid, "target": "entry.test", "scope": scope.to_dict(),
        "config": {"internal_net": True, "flag_count": 10},
    }
    ctx.objective = "flag"
    ctx.flags_needed = 10
    return ctx


def _stub_graph(monkeypatch, graph: dict, events: list):
    async def fake_emit(pid, kind, payload=None, run_id=None, **_kwargs):
        events.append({"project_id": pid, "kind": kind, "payload": dict(payload or {})})

    async def get_graph(_pid):
        return graph

    async def upsert_node(_pid, node, run_id=None):
        row = node.model_dump() if hasattr(node, "model_dump") else dict(node)
        row.setdefault("id", "node-" + str(row.get("key")))
        row.setdefault("status", "open")
        for idx, old in enumerate(graph["nodes"]):
            if old.get("key") == row.get("key"):
                graph["nodes"][idx] = row
                break
        else:
            graph["nodes"].append(row)
        return row

    async def set_node_channel(_pid, key, channel):
        for node in graph["nodes"]:
            if node.get("key") != key:
                continue
            detail = node.get("detail")
            if not isinstance(detail, dict):
                detail = {}
            detail["channel"] = dict(channel)
            node["detail"] = detail
            return True
        return False

    async def no_result(*_args, **_kwargs):
        return {}

    async def no_text(*_args, **_kwargs):
        return ""

    monkeypatch.setattr(T, "emit", fake_emit)
    monkeypatch.setattr(T.gstore, "get_graph", get_graph)
    monkeypatch.setattr(T.gstore, "upsert_node", upsert_node)
    monkeypatch.setattr(T.gstore, "set_node_channel", set_node_channel)
    monkeypatch.setattr(T.gstore, "add_finding", no_result)
    monkeypatch.setattr(T.gstore, "add_edge", no_result)
    monkeypatch.setattr(T.gstore, "fill_source_node", no_result)
    monkeypatch.setattr(T.gstore, "find_host_source", no_text)
    monkeypatch.setattr(T.gstore, "ensure_host_target", no_text)
    monkeypatch.setattr(T, "_schedule_milestone", lambda *_a, **_k: None)
    monkeypatch.setattr(T, "_append_shell_asset", lambda *_a, **_k: None)

    async def no_lateral(_ctx):
        return None

    monkeypatch.setattr(T, "_maybe_emit_lateral", no_lateral)


def _tools(ctx):
    return {t._ctfagent_name: t for t in T.build_ctfagent_tools(ctx)}


def _text(out):
    return out["content"][0]["text"]


def _field(text: str, name: str) -> str:
    match = re.search(rf"(?m)^{re.escape(name)}=(.*)$", text)
    assert match, f"missing {name} in:\n{text}"
    return match.group(1).strip()


def _shell_channel(graph: dict) -> dict | None:
    node = next(n for n in graph["nodes"] if n.get("key") == "foothold:shell")
    detail = node.get("detail") if isinstance(node.get("detail"), dict) else {}
    return detail.get("channel")


def test_report_shell_auto_registers_only_explicit_authorized_webshell(tmp_path, monkeypatch):
    ctx = _ctx(tmp_path, "relay-auto-report")
    graph = {"nodes": [], "edges": []}
    events = []
    _stub_graph(monkeypatch, graph, events)
    out = asyncio.run(_tools(ctx)["report_shell"]({
        "access": "www-data", "host": "entry.test", "channel": "webshell",
        "evidence": "uid=33(www-data) gid=33(www-data)",
        "channel_template": "http://entry.test/shell.php?cmd={P}",
    }))
    assert not out.get("is_error"), _text(out)
    channel = _shell_channel(graph)
    assert channel and channel["kind"] == "webshell"
    assert channel["template"] == "http://entry.test/shell.php?cmd={P}"
    assert channel["verified"] is True
    node = next(n for n in graph["nodes"] if n.get("key") == "foothold:shell")
    _node, _ch, kind = R.resolve_channel(graph, "foothold:shell")
    assert kind == "rce" and node["is_rce"] is True
    assert "relay_http 可复用" in _text(out)
    assert any(e["kind"] == "relay_channel" and e["payload"]["registered"] for e in events)


def test_write_handoff_registers_explicit_template_for_existing_rce(tmp_path, monkeypatch):
    ctx = _ctx(tmp_path, "relay-auto-handoff")
    graph = {"nodes": [], "edges": []}
    _stub_graph(monkeypatch, graph, [])
    tools = _tools(ctx)
    asyncio.run(tools["report_shell"]({
        "access": "www-data", "host": "entry.test", "channel": "webshell",
        "evidence": "uid=33(www-data) gid=33(www-data)",
    }))
    assert _shell_channel(graph) is None
    out = asyncio.run(tools["write_handoff"]({
        "text": (
            "现状：已有 www-data webshell，恢复步骤按原入口重连。\n"
            "relay_template=http://entry.test/shell.php?cmd={P}\n"
            "下一步：relay_http 打授权内层；死路：不要猜其它公网入口。"
        ),
    }))
    assert not out.get("is_error"), _text(out)
    assert _shell_channel(graph)["kind"] == "webshell"
    assert "relay_http 可复用" in _text(out)


@pytest.mark.parametrize("kind,template,code", [
    ("ssh", "http://entry.test/shell.php?cmd={P}", "unsupported_channel"),
    ("reverse-shell", "http://entry.test/shell.php?cmd={P}", "unsupported_channel"),
    ("webshell", "http://new-public.example/shell.php?cmd={P}", "channel_host_mismatch"),
    ("webshell", "http://entry.test/shell.php", "bad_channel"),
])
def test_invalid_auto_channel_fails_closed_without_rejecting_shell(
    tmp_path, monkeypatch, kind, template, code,
):
    ctx = _ctx(tmp_path, "relay-reject-" + re.sub(r"[^a-z]", "", kind + code))
    graph = {"nodes": [], "edges": []}
    _stub_graph(monkeypatch, graph, [])
    out = asyncio.run(_tools(ctx)["report_shell"]({
        "access": "root", "host": "entry.test", "channel": kind,
        "evidence": "uid=0(root) gid=0(root)", "channel_template": template,
    }))
    assert not out.get("is_error"), "已有 shell 不能因 relay 登记失败被否定"
    assert _shell_channel(graph) is None
    assert code in _text(out) and "已有 RCE/webshell 访问不受影响" in _text(out)


def test_registration_cannot_attach_current_template_to_other_host_node(tmp_path):
    ctx = _ctx(tmp_path, "relay-cross-host-node")
    graph = {"nodes": [{
        "id": "other", "key": "foothold:shell@other.test", "type": "foothold",
        "is_rce": True, "status": "verified", "tags": ["host:other.test"], "detail": {},
    }], "edges": []}
    result = R.registration_candidate(
        graph, node_key="other", current_host="entry.test", scope=ctx.scope,
        kind="webshell", template="http://entry.test/shell.php?cmd={P}",
    )
    assert result["ok"] is False and result["code"] == "channel_host_mismatch"
    assert graph["nodes"][0]["detail"] == {}


def test_handoff_malformed_channel_json_does_not_guess(tmp_path, monkeypatch):
    ctx = _ctx(tmp_path, "relay-handoff-bad-json")
    graph = {"nodes": [], "edges": []}
    _stub_graph(monkeypatch, graph, [])
    tools = _tools(ctx)
    asyncio.run(tools["report_shell"]({
        "host": "entry.test", "channel": "webshell", "evidence": "uid=33(www-data) gid=33(www-data)",
    }))
    out = asyncio.run(tools["write_handoff"]({
        "text": "现状：已有立足点且恢复步骤明确。\nrelay_channel={bad json}\n下一步：不要猜新入口。", 
    }))
    assert not out.get("is_error")
    assert _shell_channel(graph) is None
    assert "bad_channel" in _text(out)


async def _http(url: str, data: bytes | None = None, method: str = "GET"):
    def call():
        request = urllib.request.Request(url, data=data, method=method)
        with urllib.request.urlopen(request, timeout=3) as response:
            return response.status, response.read(100)
    return await asyncio.to_thread(call)


def test_oob_one_shot_token_bounded_evidence_and_group_cleanup(tmp_path, monkeypatch):
    ctx = _ctx(tmp_path, "oob-one-shot")
    events = []

    async def fake_emit(pid, kind, payload=None, run_id=None, **_kwargs):
        events.append((kind, dict(payload or {})))

    monkeypatch.setattr(T, "emit", fake_emit)
    tools = _tools(ctx)

    async def scenario():
        started = await tools["oob_session"]({
            "action": "start", "name": "spel", "host": "127.0.0.1", "port": 0, "timeout": 3,
        })
        start_text = _text(started)
        assert not started.get("is_error"), start_text
        token = _field(start_text, "token")
        callback = _field(start_text, "callback_url")
        pgid = int(_field(start_text, "process_group_id"))
        try:
            with pytest.raises(urllib.error.HTTPError) as denied:
                await _http(callback.replace(token, "wrong-token-value"))
            assert denied.value.code == 403
            pending = await tools["oob_session"]({
                "action": "read", "name": "spel", "token": token,
            })
            assert "status=listening" in _text(pending)
            assert "not_proven" in _text(pending), "HTTP 200/错误 token 不能自动成功"
            body = b"spel-rce-marker:" + b"x" * (O.MAX_EVIDENCE_BODY + 1000)
            status, _response = await _http(callback, body, "POST")
            assert status == 200  # 状态只表示回调服务器应答；成功由下面的 token 证据独立判定
            read = await tools["oob_session"]({
                "action": "read", "name": "spel", "token": token, "wait_ms": 1500,
            })
            read_text = _text(read)
            assert "status=hit" in read_text and "oob_callback" in read_text
            assert "body_truncated=true" in read_text
            assert "spel-rce-marker" in read_text
            assert len(read_text) <= O.MAX_RESULT_CHARS + 1000
            with pytest.raises((OSError, urllib.error.URLError)):
                await _http(callback)
            evidence = Path(ctx.workspace_dir) / _field(read_text, "evidence")
            assert evidence.is_file() and evidence.stat().st_size <= O.MAX_EVIDENCE_BYTES
            saved = json.loads(evidence.read_text(encoding="utf-8"))
            assert saved["proof"]["state"] == "oob_callback"
            assert saved["hit"]["token_verified"] is True
            stopped = await tools["oob_session"]({
                "action": "stop", "name": "spel", "token": token,
            })
            assert not stopped.get("is_error")
            assert _wait_no_live(pgid) == [], f"OOB 清理后仍有活进程：{_group_live(pgid)}"
        finally:
            await tools["oob_session"]({"action": "stop", "name": "spel", "token": token})

    asyncio.run(scenario())
    result = next(p for k, p in events if k == "tool_result" and p.get("execution_proven"))
    assert result["proof"] == "oob_callback" and result["consumed"] is True
    assert len(result["body"]) <= 4000 and result["body_truncated"] is True


def test_oob_can_bind_one_specific_local_private_address(tmp_path, monkeypatch):
    import ipaddress
    from backend.ctfagent.scope import local_self_hosts

    candidates = [
        h for h in sorted(local_self_hosts())
        if ipaddress.ip_address(h).is_private or ipaddress.ip_address(h).is_link_local
    ]
    if not candidates:
        pytest.skip("本机没有可用于非回环绑定测试的私网地址")
    ctx = _ctx(tmp_path, "oob-local-private-bind")

    async def no_emit(*_args, **_kwargs):
        return {}

    monkeypatch.setattr(T, "emit", no_emit)
    tools = _tools(ctx)

    async def scenario():
        started = await tools["oob_session"]({
            "action": "start", "name": "private-bind", "host": candidates[0], "timeout": 2,
        })
        text = _text(started)
        assert not started.get("is_error"), text
        assert "status=listening" in text and int(_field(text, "port")) > 0
        token = _field(text, "token")
        stopped = await tools["oob_session"]({
            "action": "stop", "name": "private-bind", "token": token,
        })
        assert not stopped.get("is_error") and "status=stopped" in _text(stopped)

    asyncio.run(scenario())


def test_oob_timeout_is_not_success_persists_evidence_and_cleans_group(tmp_path, monkeypatch):
    ctx = _ctx(tmp_path, "oob-timeout")

    async def no_emit(*_args, **_kwargs):
        return {}

    monkeypatch.setattr(T, "emit", no_emit)
    tools = _tools(ctx)

    async def scenario():
        started = await tools["oob_session"]({
            "action": "start", "name": "timeout", "timeout": 0.2,
        })
        text = _text(started)
        token = _field(text, "token")
        pgid = int(_field(text, "process_group_id"))
        read = await tools["oob_session"]({
            "action": "read", "name": "timeout", "token": token, "wait_ms": 1500,
        })
        read_text = _text(read)
        assert "status=timeout" in read_text and "not_proven" in read_text
        assert "HTTP 200" in read_text or "HTTP" in read_text
        evidence = Path(ctx.workspace_dir) / _field(read_text, "evidence")
        saved = json.loads(evidence.read_text(encoding="utf-8"))
        assert saved["status"] == "timeout" and saved["proof"]["proven"] is False
        assert _wait_no_live(pgid) == [], f"OOB 超时清理后仍有活进程：{_group_live(pgid)}"

    asyncio.run(scenario())


@pytest.mark.parametrize("args,code", [
    ({"host": "0.0.0.0"}, "wildcard_listen"),
    ({"host": "::"}, "wildcard_listen"),
    ({"host": "8.8.8.8"}, "public_listen"),
    ({"host": "10.255.255.254"}, "unauthorized_listen"),
    ({"port": -1}, "bad_port"),
    ({"port": 65536}, "bad_port"),
    ({"token": "short"}, "bad_token"),
])
def test_oob_rejects_wildcard_public_bad_port_and_token(tmp_path, monkeypatch, args, code):
    ctx = _ctx(tmp_path, "oob-validation-" + code)

    async def no_emit(*_args, **_kwargs):
        return {}

    monkeypatch.setattr(T, "emit", no_emit)
    out = asyncio.run(_tools(ctx)["oob_session"]({
        "action": "start", "name": "invalid", "timeout": 0.2, **args,
    }))
    assert out.get("is_error") is True
    assert code in _text(out) and "not_proven" in _text(out)


def test_oob_control_read_requires_token(tmp_path, monkeypatch):
    ctx = _ctx(tmp_path, "oob-control-token")

    async def no_emit(*_args, **_kwargs):
        return {}

    monkeypatch.setattr(T, "emit", no_emit)
    tools = _tools(ctx)

    async def scenario():
        started = await tools["oob_session"]({"action": "start", "name": "control", "timeout": 2})
        token = _field(_text(started), "token")
        try:
            denied = await tools["oob_session"]({
                "action": "read", "name": "control", "token": "x" * 32,
            })
            assert denied.get("is_error") is True and "bad_token" in _text(denied)
        finally:
            await tools["oob_session"]({"action": "stop", "name": "control", "token": token})

    asyncio.run(scenario())


def test_report_flag_environment_bypass_warns_but_accepts_and_does_not_leak(
    tmp_path, monkeypatch,
):
    events = []
    graph = {"nodes": [], "edges": []}
    _stub_graph(monkeypatch, graph, events)

    async def yes(*_args, **_kwargs):
        return True

    async def no(*_args, **_kwargs):
        return False

    async def no_note(*_args, **_kwargs):
        return None

    monkeypatch.setattr(T, "_flag_appears_in_output", yes)
    monkeypatch.setattr(T, "_flag_already_rejected", no)
    monkeypatch.setattr(T, "_note_flag_candidate", no_note)

    ctx1 = _ctx(tmp_path / "one", "waf-flag-one")
    out = asyncio.run(_tools(ctx1)["report_flag"]({
        "flag": "flag{correct-despite-environment-bypass}",
        "waf": {
            "environment_bypass": True, "waf_bypass": True, "waf_bypass_claim": True,
            "control_status": 403, "control_waf_signal": True, "path": "/api/flags",
        },
    }))
    assert not out.get("is_error"), _text(out)
    assert "waf_bypass_claim=false" in _text(out) and "不是 WAF bypass" in _text(out)
    flag_event = next(e["payload"] for e in events if e["kind"] == "flag")
    assert flag_event["correct"] is True
    assert flag_event["environment_bypass"] is True
    assert flag_event["waf_bypass_claim"] is False
    assert flag_event["waf"]["waf_bypass"] is False
    assert ctx1.flags_captured[0]["waf"]["waf_bypass_claim"] is False

    ctx2 = _ctx(tmp_path / "two", "waf-flag-two")
    out2 = asyncio.run(_tools(ctx2)["report_flag"]({"flag": "flag{other-clean-task}"}))
    assert not out2.get("is_error"), _text(out2)
    second = [e["payload"] for e in events if e["kind"] == "flag"][-1]
    assert "waf" not in second and "waf_bypass_claim" not in second
    assert "waf" not in ctx2.flags_captured[0]


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
