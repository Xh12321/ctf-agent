"""受控 relay_http 与执行证明回归测试。"""
from __future__ import annotations

import asyncio
import shlex
import sys
import time
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent import relay as R
from backend.ctfagent.agents import tools as tools_mod
from backend.ctfagent.agents.context import AgentContext
from backend.ctfagent.exec.guard import Guard
from backend.ctfagent.graph.channels import build_channel_url
from backend.ctfagent.scope import Scope

PID = "relay-proof-test"
TARGET = "http://10.0.0.9/a/%2e%2e/admin?x=1"


def _ssrf_graph() -> dict:
    return {
        "nodes": [{
            "id": "ch-ssrf", "key": "vuln:ssrf", "type": "vuln",
            "title": "已验证 SSRF", "status": "verified",
            "detail": {"channel": {
                # 现有 report_pivot_capability 的旧登记格式：没有 kind，由 ssrf_* note 唯一判定。
                "template": "http://entry.test/fetch?url={P}",
                "protocols": ["http"], "echo": True,
                "note": "ssrf_direct from entry.test",
            }},
        }],
        "edges": [],
    }


def _rce_graph() -> dict:
    return {
        "nodes": [{
            "id": "ch-rce", "key": "foothold:shell@entry.test", "type": "foothold",
            "title": "已确认 webshell", "status": "verified", "is_rce": True,
            "detail": {"channel": {
                "kind": "webshell",
                "template": "http://entry.test/shell.php?cmd={P}",
                "outer_method": "GET", "echo": True,
            }},
        }],
        "edges": [],
    }


def _ctx(tmp_path) -> AgentContext:
    scope = Scope(targets=["entry.test"], ips=["10.0.0.9"], mode="strict")
    ws = tmp_path / "ws"
    ws.mkdir(parents=True, exist_ok=True)
    ctx = AgentContext(
        project_id=PID, workspace_dir=str(ws), loot_dir=str(tmp_path / "loot"),
        scope=scope, guard=Guard(scope), run_id="relay-test",
    )
    ctx.project = {
        "id": PID, "target": "entry.test", "scope": scope.to_dict(),
        "config": {"internal_net": True},
    }
    ctx.objective = "flag"
    return ctx


def _tool(ctx, graph, monkeypatch, fake_http, events):
    async def fake_emit(project_id, kind, payload=None, run_id=None, **_kwargs):
        events.append((kind, dict(payload or {})))

    async def get_graph(_pid):
        return graph

    monkeypatch.setattr(tools_mod, "emit", fake_emit)
    monkeypatch.setattr(tools_mod.gstore, "get_graph", get_graph)
    monkeypatch.setattr(ctx, "http", fake_http)
    tools = {t._ctfagent_name: t for t in tools_mod.build_ctfagent_tools(ctx)}
    assert "relay_http" in tools
    return tools["relay_http"]


def test_legal_ssrf_forwarding_preserves_encoded_dot_segments_and_evidence(
    tmp_path, monkeypatch,
):
    ctx = _ctx(tmp_path)
    graph = _ssrf_graph()
    calls = []
    events = []

    async def fake_http(url, method="GET", headers=None, data=None, **_kwargs):
        calls.append({"url": url, "method": method, "headers": headers, "data": data})
        return {"status": 200, "headers": {"Content-Type": "text/plain"}, "body": "inner response"}

    tool = _tool(ctx, graph, monkeypatch, fake_http, events)
    out = asyncio.run(tool({
        "channel": "ch-ssrf", "target": TARGET, "method": "POST",
        "headers": {"X-Test": "yes"}, "body": "a=1", "timeout": 2,
    }))
    text = out["content"][0]["text"]
    assert not out.get("is_error"), text
    assert len(calls) == 1
    expected = build_channel_url(graph["nodes"][0]["detail"]["channel"], TARGET, raw=False)
    assert calls[0] == {
        "url": expected, "method": "POST", "headers": {"X-Test": "yes"}, "data": "a=1",
    }
    # 外层解码一次后仍是最初的 %2e%2e；relay 没有 urlnorm 或改打内层地址。
    assert "%252e%252e" in calls[0]["url"]
    assert calls[0]["url"] != TARGET and calls[0]["url"].startswith("http://entry.test/")
    assert "not_proven" in text and "HTTP 200 本身不是执行证据" in text
    result_event = next(p for k, p in events if k == "tool_result")
    assert result_event["proof"] == "not_proven"
    assert result_event["execution_proven"] is False
    assert "[ev:" in text, "现有证据收据包装必须给回执"
    assert any((Path(ctx.workspace_dir) / "evidence").rglob("*.txt"))


def test_rce_template_builds_one_controlled_path_as_is_curl_and_marker_proves(
    tmp_path, monkeypatch,
):
    ctx = _ctx(tmp_path)
    calls = []
    marker = "relay-marker-7f29c"

    async def fake_http(url, method="GET", headers=None, data=None, **_kwargs):
        calls.append({"url": url, "method": method, "headers": headers, "data": data})
        return {
            "status": 200, "headers": {},
            "body": f"target output {marker}\n__CTFAGENT_RELAY_STATUS__:201\n",
        }

    tool = _tool(ctx, _rce_graph(), monkeypatch, fake_http, [])
    out = asyncio.run(tool({
        "channel": "ch-rce", "target": TARGET, "method": "POST",
        "headers": '{"X-Inner":"yes"}', "body": "a=1&b=two",
        "timeout": 2, "proof_marker": marker,
    }))
    text = out["content"][0]["text"]
    assert not out.get("is_error"), text
    assert len(calls) == 1
    assert calls[0]["url"].startswith("http://entry.test/shell.php?")
    assert calls[0]["method"] == "GET"  # 外层方法来自登记，不由内层 POST 覆盖。
    command = parse_qs(urlsplit(calls[0]["url"]).query)["cmd"][0]
    argv = shlex.split(command)
    assert argv[0] == "curl" and "sh" not in argv[:2]
    assert "--path-as-is" in argv
    assert argv[argv.index("--request") + 1] == "POST"
    assert argv[argv.index("--max-time") + 1] == "2"
    assert argv[argv.index("--header") + 1] == "X-Inner: yes"
    assert argv[argv.index("--data-binary") + 1] == "a=1&b=two"
    assert argv[argv.index("--url") + 1] == TARGET
    assert "%2e%2e" in argv[argv.index("--url") + 1]
    assert "--location" not in argv, "重定向可能把后续请求带出 Scope"
    assert "direct_output" in text and "内层 HTTP 201" in text


def test_unauthorized_target_rejected_before_any_transport(tmp_path, monkeypatch):
    ctx = _ctx(tmp_path)
    calls = []

    async def fake_http(*_args, **_kwargs):
        calls.append(_args)
        return {"status": 200, "body": "must not happen"}

    async def no_run_cmd(*_args, **_kwargs):
        raise AssertionError("禁止降级为攻击机 run_cmd 直连")

    monkeypatch.setattr(ctx, "run_command", no_run_cmd)
    tool = _tool(ctx, _ssrf_graph(), monkeypatch, fake_http, [])
    out = asyncio.run(tool({
        "channel": "ch-ssrf", "target": "http://10.0.0.10/private", "timeout": 1,
    }))
    text = out["content"][0]["text"]
    assert out.get("is_error") is True
    assert "out_of_scope" in text and "verified pivot" in text
    assert "report_pivot_capability" in text and "禁止改成攻击机直连" in text
    assert calls == []


def test_verified_pivot_is_authorizing_but_plain_edge_is_not():
    scope = Scope(targets=["entry.test"], mode="strict")
    target = "http://10.0.0.20/admin"
    graph = {
        "nodes": [
            {"key": "foothold:a", "type": "foothold", "is_rce": True, "status": "verified"},
            {"key": "target:10.0.0.20", "type": "target", "status": "open"},
        ],
        "edges": [{
            "from": "foothold:a", "to": "target:10.0.0.20", "relation": "PIVOTS_TO",
        }],
    }
    assert R.target_authorization(target, scope, graph)["via"] == "verified_pivot"
    graph["nodes"][0]["is_rce"] = False
    graph["nodes"][0]["status"] = "open"
    assert R.target_authorization(target, scope, graph)["allowed"] is False
    graph["edges"][0].update({
        "relation": "LEADS_TO", "rationale": "pivot_capability ssrf_direct: self-declared",
        "verified": True,
    })
    assert R.target_authorization(target, scope, graph)["allowed"] is False


def test_http_200_and_not_found_do_not_prove_execution():
    proof = R.proof_of_execution("not found", status=200, echo=True)
    assert proof["state"] == "not_proven" and proof["proven"] is False
    assert "HTTP 200 本身不是执行证据" in proof["summary"]
    assert "not found" in proof["summary"]


def test_marker_side_effect_oob_and_not_proven_are_distinct():
    direct = R.proof_of_execution("prefix random-marker-123 suffix", marker="random-marker-123")
    side = R.proof_of_execution("", side_effect="独立读取确认临时文件存在")
    blind = R.proof_of_execution("HTTP 200", status=200, echo=False)
    plain = R.proof_of_execution("ordinary page", status=200)
    assert direct["state"] == "direct_output" and direct["proven"] is True
    assert side["state"] == "side_effect" and side["proven"] is True
    assert blind["state"] == "oob_required" and blind["proven"] is False
    assert plain["state"] == "not_proven" and plain["proven"] is False


def test_marker_from_request_input_cannot_self_prove():
    scope = Scope(targets=["entry.test"], ips=["10.0.0.9"], mode="strict")
    called = False

    async def fake_http(*_args, **_kwargs):
        nonlocal called
        called = True
        return {"status": 200, "body": "reflected marker"}

    ctx = SimpleNamespace(scope=scope, http=fake_http)
    result = asyncio.run(R.relay_http(
        ctx, _ssrf_graph(), channel="ch-ssrf",
        target="http://10.0.0.9/echo?value=marker-in-request",
        proof_marker="marker-in-request", timeout=1,
    ))
    assert result["code"] == "bad_marker" and result["proof"]["state"] == "not_proven"
    assert called is False


def test_no_echo_explicitly_requires_touch_or_callback_without_flag_fabrication():
    proof = R.proof_of_execution("", status=200, echo=False)
    assert proof["state"] == "oob_required"
    assert "touch" in proof["next_step"] and "回连" in proof["next_step"]
    assert "不要虚构 flag" in proof["next_step"]
    assert "flag{" not in proof["next_step"]


def test_timeout_cawait_is_cancelled_and_never_falls_back(tmp_path):
    scope = Scope(targets=["entry.test"], ips=["10.0.0.9"], mode="strict")
    cancelled = asyncio.Event()
    calls = []

    async def hanging_http(url, **_kwargs):
        calls.append(url)
        try:
            await asyncio.sleep(5)
        finally:
            cancelled.set()
        return {"status": 200, "body": "late"}

    ctx = SimpleNamespace(scope=scope, http=hanging_http)

    async def run():
        started = time.monotonic()
        result = await R.relay_http(
            ctx, _ssrf_graph(), channel="ch-ssrf", target=TARGET, timeout=0.05,
        )
        return result, time.monotonic() - started

    result, elapsed = asyncio.run(run())
    assert elapsed < 1.0, f"超时等待失控：{elapsed:.3f}s"
    assert cancelled.is_set(), "wait_for 必须取消仍在等待的外层任务"
    assert result["ok"] is False and result["code"] == "timeout"
    assert result["proof"]["state"] == "not_proven"
    assert "未转直连" in result["error"]
    assert len(calls) == 1 and calls[0].startswith("http://entry.test/")


def test_unknown_rce_channel_fails_closed_with_concrete_registration_hint(tmp_path):
    graph = _rce_graph()
    channel = graph["nodes"][0]["detail"]["channel"]
    del channel["kind"]
    channel["note"] = "legacy shell endpoint"
    scope = Scope(targets=["entry.test"], ips=["10.0.0.9"], mode="strict")
    called = False

    async def fake_http(*_args, **_kwargs):
        nonlocal called
        called = True
        return {"status": 200, "body": "bad"}

    ctx = SimpleNamespace(scope=scope, http=fake_http)
    result = asyncio.run(R.relay_http(
        ctx, graph, channel="ch-rce", target=TARGET, timeout=1,
    ))
    assert result["code"] == "ambiguous_channel" and result["ok"] is False
    assert called is False
    hint = R.registration_hint(graph)
    assert "detail.channel" in hint and "kind':'rce" in hint
    assert "command_param" in hint and "不会降级为 run_cmd" in hint


def test_outer_guard_result_is_not_execution_success(tmp_path, monkeypatch):
    ctx = _ctx(tmp_path)

    async def blocked_http(*_args, **_kwargs):
        return {"blocked": True, "status": 0, "error": "越界：外层入口未授权"}

    tool = _tool(ctx, _ssrf_graph(), monkeypatch, blocked_http, [])
    out = asyncio.run(tool({"channel": "ch-ssrf", "target": TARGET, "timeout": 1}))
    text = out["content"][0]["text"]
    assert out.get("is_error") is True
    assert "outer_blocked" in text and "现有守卫" in text
    assert "not_proven" in text


def test_response_and_event_body_are_bounded(tmp_path, monkeypatch):
    ctx = _ctx(tmp_path)
    events = []

    async def large_http(*_args, **_kwargs):
        return {"status": 200, "headers": {}, "body": "x" * 50_000}

    tool = _tool(ctx, _ssrf_graph(), monkeypatch, large_http, events)
    out = asyncio.run(tool({"channel": "ch-ssrf", "target": TARGET, "timeout": 1}))
    text = out["content"][0]["text"]
    assert len(text) < R.MAX_RESULT_CHARS + 1000
    assert "响应 50000 字符" in text and "响应已按 relay 上限截断" in text
    event = next(p for k, p in events if k == "tool_result")
    assert len(event["body"]) <= 4000 and event["truncated"] is True


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
