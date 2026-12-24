"""受限敏感只读 API 探测与 WAF 环境旁路语义测试。"""
from __future__ import annotations

import asyncio
import json
import sys
import time
from pathlib import Path
from urllib.parse import urlparse

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO))

from backend.ctfagent.agents.context import AgentContext  # noqa: E402
from backend.ctfagent.agents import tools as T  # noqa: E402
from backend.ctfagent.exec.guard import Guard  # noqa: E402
from backend.ctfagent.scope import Scope  # noqa: E402
from backend.ctfagent.waf import is_direct_backend_port, waf_evidence  # noqa: E402


def _ctx(tmp_path, host="target.test"):
    scope = Scope(targets=[host], mode="strict")
    ws = tmp_path / "ws"
    ctx = AgentContext(
        project_id="p_sensitive_" + tmp_path.name,
        workspace_dir=str(ws), loot_dir=str(tmp_path / "loot"),
        scope=scope, guard=Guard(scope), objective="getshell",
        project={"target": host, "config": {}},
    )
    return ctx


def _call(ctx, args):
    fn = {t._ctfagent_name: t for t in T.build_ctfagent_tools(ctx)}["sensitive_api_probe"]
    return asyncio.run(fn(args))


def _text(out):
    return "\n".join(c.get("text", "") for c in out.get("content", []))


def _report(out):
    # 统一证据包装器会在 JSON 后追加 [ev:...] 把手。
    return json.loads(_text(out).split("\n[ev:", 1)[0])


def test_custom_paths_append_to_required_sensitive_api_baseline(tmp_path):
    ctx = _ctx(tmp_path)
    seen = []

    async def fake_http(url, method="GET", **_kwargs):
        seen.append(urlparse(url).path)
        return {"status": 404, "body": "not found", "final_url": url}

    ctx.http = fake_http
    out = _call(ctx, {"base_url": "http://target.test:8000", "paths": ["/custom"]})
    report = _report(out)
    paths = {r["path"] for r in report["results"]}
    assert "/custom" in paths
    assert set(T.SENSITIVE_API_DEFAULT_PATHS) <= paths
    assert set(seen) == paths


def test_default_paths_find_flags_with_bounded_concurrency_and_receipt(tmp_path):
    ctx = _ctx(tmp_path)
    calls = []
    active = 0
    max_active = 0

    async def fake_http(url, method="GET", **_kwargs):
        nonlocal active, max_active
        assert method == "GET"
        calls.append(url)
        active += 1
        max_active = max(max_active, active)
        try:
            await asyncio.sleep(0.01)
            path = urlparse(url).path
            if path == "/api/flags":
                return {"status": 200, "body": '{"flag":"flag{api-test-1234}"}', "final_url": url}
            return {"status": 404, "body": "not found", "final_url": url}
        finally:
            active -= 1

    ctx.http = fake_http
    out = _call(ctx, {"base_url": "http://target.test:8000"})
    report = _report(out)
    row = next(r for r in report["results"] if r["path"] == "/api/flags")
    assert row["status"] == 200 and row["len"] > 0
    assert row["flag_hits"] == ["flag{api-test-1234}"]
    assert report["sensitive_candidates"] == ["/api/flags"]
    assert {urlparse(u).path for u in calls} == set(T.SENSITIVE_API_DEFAULT_PATHS)
    assert len(calls) == 7 and max_active <= 3
    assert "先应用逻辑，后SQLi/WAF绕过" in _text(out)
    assert '{"flag":' not in _text(out), "不得回显敏感 API 原始正文"
    assert "[ev:" in _text(out)
    assert list((tmp_path / "ws" / "evidence").glob("*/*.txt"))


def test_same_origin_allowed_and_cross_origin_or_out_of_scope_rejected(tmp_path):
    ctx = _ctx(tmp_path)
    calls = []

    async def fake_http(url, method="GET", **_kwargs):
        calls.append(url)
        return {"status": 200, "body": "ok", "final_url": url}

    ctx.http = fake_http
    out = _call(ctx, {
        "base_url": "http://target.test:8000",
        "paths": ["/api/status", "http://target.test:8000/api/health"],
    })
    assert not out.get("is_error")
    results = _report(out)["results"]
    # 自定义路径追加到核心底座，且 /api/status、/api/health 重复项去重。
    assert len(results) == len(T.SENSITIVE_API_DEFAULT_PATHS)
    assert {r["path"] for r in results} >= {"/api/status", "/api/health"}
    assert len(calls) == len(T.SENSITIVE_API_DEFAULT_PATHS)

    calls.clear()
    out = _call(ctx, {
        "base_url": "http://target.test:8000",
        "paths": ["/api/status", "http://evil.test/api/flags"],
    })
    assert out.get("is_error") and "跨源" in _text(out) and not calls
    out = _call(ctx, {"base_url": "http://evil.test:8000"})
    assert out.get("is_error") and "越界" in _text(out) and not calls
    out = _call(ctx, {
        "base_url": "http://target.test:8000",
        "paths": [f"/api/{i}" for i in range(T.SENSITIVE_API_MAX_PATHS + 1)],
    })
    assert out.get("is_error") and "大字典" in _text(out) and not calls


def test_total_deadline_keeps_partial_result_and_times_out_remainder(tmp_path):
    ctx = _ctx(tmp_path)

    async def fake_http(url, method="GET", **_kwargs):
        if urlparse(url).path == "/api/flags":
            return {"status": 200, "body": "flag{fast-api-flag}", "final_url": url}
        await asyncio.sleep(0.3)
        return {"status": 200, "body": "late", "final_url": url}

    ctx.http = fake_http
    started = time.monotonic()
    out = _call(ctx, {"base_url": "http://target.test:8000", "timeout": 0.06})
    elapsed = time.monotonic() - started
    report = _report(out)
    rows = {r["path"]: r for r in report["results"]}
    assert elapsed < 0.2, elapsed
    assert rows["/api/flags"]["status"] == 200
    assert rows["/api/flags"]["flag_hits"] == ["flag{fast-api-flag}"]
    assert all(rows[p].get("timed_out") for p in T.SENSITIVE_API_DEFAULT_PATHS if p != "/api/flags")
    assert report["total_timeout"] is True


def test_no_flag_and_200_empty_are_not_false_positive_or_bypass(tmp_path):
    ctx = _ctx(tmp_path)

    async def fake_http(url, method="GET", **_kwargs):
        body = '{"status":"ok"}' if url.endswith("/api/status") else ""
        return {"status": 200, "body": body, "final_url": url}

    ctx.http = fake_http
    out = _call(ctx, {
        "base_url": "http://target.test:8000",
        "paths": ["/api/status", "/api/health", "/api/posts"],
    })
    text = _text(out)
    report = _report(out)
    assert all(r["flag_hits"] == [] for r in report["results"])
    assert "flag{" not in text
    assert report["sensitive_candidates"] == ["/api/status"]
    for path in ("/api/health", "/api/posts"):
        row = next(r for r in report["results"] if r["path"] == path)
        assert row["status"] == 200 and row["len"] == 0
        assert row["discovered"] is False and row["assessment"] == "200_empty_not_bypass"
    assert "200空结果不算敏感发现或任何bypass" in text


def test_waf_port_mismatch_is_environment_bypass_not_waf_bypass(tmp_path):
    ctx = _ctx(tmp_path)

    async def fake_http(url, method="GET", **_kwargs):
        if urlparse(url).port == 5000:
            return {"status": 200, "body": '{"users":[]}', "final_url": url}
        return {"status": 403, "body": "private WAF control body", "final_url": url}

    ctx.http = fake_http
    out = _call(ctx, {
        "base_url": "http://target.test:5000", "paths": ["/api/users"], "waf_port": 8080,
    })
    text = _text(out)
    evidence = _report(out)["results"][0]["waf"]
    assert evidence["environment_bypass"] is True
    assert evidence["direct_backend_hint"] is True
    assert evidence["control_status"] == 403 and evidence["control_waf_signal"] is True
    assert evidence["waf_bypass"] is False and "不是 WAF bypass" in evidence["note"]
    assert "private WAF control body" not in text


def test_backend_port_is_only_a_hint_and_other_business_ports_are_allowed():
    assert is_direct_backend_port(5000) and is_direct_backend_port("5001")
    assert not is_direct_backend_port(8000) and not is_direct_backend_port("bad")
    evidence = waf_evidence(
        "http://target.test:9000", "target.test", 8000, "http", "/api/status", 200, "",
    )
    assert evidence["environment_bypass"] is True
    assert evidence["direct_backend_hint"] is False
    assert evidence["waf_bypass"] is False
    same = waf_evidence("http://target.test:8000", "target.test", 8000)
    assert same["environment_bypass"] is False


def test_mcp_rest_action_evidence_and_lead_registration_consistent(tmp_path):
    from backend.ctfagent.agents import mcp_http as M

    ctx = _ctx(tmp_path)
    mcp_names = set(T.mcp_tool_map(ctx))
    defs = {d["name"] for d in T.mcp_tool_defs(ctx)}
    assert "sensitive_api_probe" in T.tool_names("getshell")
    assert "sensitive_api_probe" in mcp_names == defs
    assert "sensitive_api_probe" in T.ACTION_TOOL_NAMES
    assert "sensitive_api_probe" in T.EVIDENCE_TOOLS
    assert "sensitive_api_probe" in T.EVIDENCE_TOOLS_FOR_RECEIPT
    assert "sensitive_api_probe" in T.FLAG_SCAN_TOOLS
    assert "sensitive_api_probe" in M._LEAD_HANDS_ON
