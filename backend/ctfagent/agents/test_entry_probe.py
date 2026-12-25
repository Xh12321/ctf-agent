"""`entry_probe`：把开局四连（主页头/指纹 + robots + sitemap + 链接表单）合成一次调用。

为什么值得钉住：首跑 6 题 530 次调用里，每题开局都有 4–6 次纯取数的调用；
合并后同样信息 1 次拿到。测试的重点不是"能跑"，而是：
- 解析对不对（标题/指纹/链接/表单/robots）；
- 一次探针到底打几发（不许偷偷膨胀）；
- 守卫/越界语义与 `http_request` 一致（被拦要明说，不许当"打到了"）；
- flag 出现在任何一发里都要能被扫到（否则自动交旗这条链就断了）。
"""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO))

from backend.ctfagent.agents import tools as T  # noqa: E402
from backend.ctfagent.agents.context import AgentContext  # noqa: E402
from backend.ctfagent.agents import entry_digest as ED  # noqa: E402
from backend.ctfagent.exec.guard import Guard  # noqa: E402
from backend.ctfagent.scope import Scope  # noqa: E402

HOST = "target.test"
HOME_HTML = (
    "<html><head><title> ACME Portal </title>"
    '<meta name="generator" content="WordPress 6.2"></head><body>'
    '<a href="/login">login</a>'
    '<a href="/static/app.css">css</a>'
    '<a href="/wp-admin/install.php">setup</a>'
    '<a href="https://cdn.example.net/x.js">cdn</a>'
    '<form action="/login" method="post"></form>'
    "</body></html>"
)
ROBOTS = "User-agent: *\nDisallow: /wp-admin/\nSitemap: /sitemap.xml\nflag{l33k_from_robots}\n"


def _ctx(tmp_path, host: str = HOST) -> AgentContext:
    scope = Scope(targets=[host], mode="strict")
    return AgentContext(
        project_id="p_entry_" + tmp_path.name,
        workspace_dir=str(tmp_path / "ws"), loot_dir=str(tmp_path / "loot"),
        scope=scope, guard=Guard(scope), objective="flag",
        project={"target": host, "config": {}},
    )


def _probe(ctx, args):
    fn = {t._ctfagent_name: t for t in T.build_ctfagent_tools(ctx)}["entry_probe"]
    return asyncio.run(fn(args))


def _text(out) -> str:
    return "\n".join(c.get("text", "") for c in out.get("content", []))


# --------------------------------------------------------------- 纯解析

def test_title_fingerprint_and_same_origin_links():
    row = ED.summarize("http://t:8080/", {
        "status": 200,
        "headers": {"Server": "nginx/1.18.0", "X-Powered-By": "PHP/7.4.3",
                    "Content-Type": "text/html"},
        "body": HOME_HTML,
    })
    assert row["title"] == "ACME Portal"
    assert row["generator"] == "WordPress 6.2"
    assert ED.fingerprint(row) == "nginx/1.18.0 · PHP/7.4.3 · WordPress 6.2"
    # 静态资源不进清单；有先验的路径排前面
    assert all("/static/app.css" not in u for u in row["links"])
    assert row["links"][0].endswith("/login")
    assert any("/wp-admin/install.php" in u for u in row["links"])
    assert row["forms"] == [{"method": "POST", "action": "http://t:8080/login"}]


def test_links_are_capped_and_deduped():
    body = "".join(f'<a href="/p{i}">x</a>' for i in range(50)) + '<a href="/p1">dup</a>'
    links = ED.links_of("http://t/", body)
    assert len(links) == ED.MAX_LINKS
    assert len(set(links)) == len(links)


def test_robots_lines_are_extracted_not_dumped():
    row = ED.summarize("http://t/robots.txt", {
        "status": 200, "headers": {"Content-Type": "text/plain"}, "body": ROBOTS,
    })
    assert "Disallow: /wp-admin/" in row["robots"]
    assert "flag{l33k_from_robots}" not in " ".join(row["robots"])


def test_probe_targets_are_home_plus_conventions_plus_extras_capped():
    targets = ED.probe_targets("http://t:8080", [f"/x{i}" for i in range(20)])
    assert targets[0] == "http://t:8080"
    assert targets[1].endswith("/robots.txt") and targets[2].endswith("/sitemap.xml")
    # 主页 + 2 条约定 + 最多 6 条自定义
    assert len(targets) == 1 + len(ED.DEFAULT_PATHS) + ED.MAX_EXTRA_PATHS


def test_blocked_response_is_rendered_as_blocked_not_as_hit():
    rows = [ED.summarize("http://t/admin", {"blocked": True, "error": "越界：不在 scope", "status": 0})]
    text = ED.render(rows, entry="http://t")
    assert "被拦" in text and "越界" in text
    assert "HTTP 0" not in text


# --------------------------------------------------------------- 整条工具

def test_probe_does_three_requests_and_reports_flag(tmp_path):
    ctx = _ctx(tmp_path)
    seen: list[str] = []

    async def fake_http(url, method="GET", **_kw):
        seen.append(url)
        path = ED.urlparse(url).path or "/"
        if path == "/":
            return {"status": 200, "engine": "httpx", "body": HOME_HTML,
                    "headers": {"Server": "nginx", "Content-Type": "text/html"}}
        if path == "/robots.txt":
            return {"status": 200, "body": ROBOTS, "headers": {"Content-Type": "text/plain"}}
        return {"status": 404, "body": "not found", "headers": {"Content-Type": "text/html"}}

    ctx.http = fake_http
    out = _text(_probe(ctx, {"url": "http://target.test:8080"}))
    assert len(seen) == 3, seen                       # 主页 + robots + sitemap，就这三发
    assert "入口探针" in out and "1 次工具调用" in out
    assert "指纹=nginx" in out
    assert "链接:" in out and "/wp-admin/install.php" in out
    assert "表单: POST" in out
    assert "flag{l33k_from_robots}" in out            # 旗必须回到模型眼前


def test_probe_accepts_extra_paths_but_caps_them(tmp_path):
    ctx = _ctx(tmp_path)
    seen: list[str] = []

    async def fake_http(url, method="GET", **_kw):
        seen.append(url)
        return {"status": 404, "body": ""}

    ctx.http = fake_http
    _probe(ctx, {"url": "http://target.test", "paths": [f"/p{i}" for i in range(20)]})
    assert len(seen) == 1 + len(ED.DEFAULT_PATHS) + ED.MAX_EXTRA_PATHS


def test_probe_survives_one_broken_subrequest(tmp_path):
    ctx = _ctx(tmp_path)

    async def fake_http(url, method="GET", **_kw):
        if url.endswith("/sitemap.xml"):
            raise RuntimeError("boom")
        return {"status": 200, "body": "<html><title>x</title></html>",
                "headers": {"Content-Type": "text/html"}}

    ctx.http = fake_http
    out = _text(_probe(ctx, {"url": "http://target.test"}))
    assert "RuntimeError" in out and "入口探针" in out     # 一发坏不毁整发


def test_missing_url_is_a_clear_error(tmp_path):
    out = _probe(_ctx(tmp_path), {})
    assert "url 必填" in _text(out)


# --------------------------------------------------------------- 接线

def test_tool_is_wired_into_scan_evidence_and_roles():
    assert "entry_probe" in T.tool_names("flag")
    assert "entry_probe" in T.ACTION_TOOL_NAMES           # 占短 Explore 预算
    assert "entry_probe" in T.FLAG_SCAN_TOOLS             # 扫到旗要能自动交
    assert "entry_probe" in T.EVIDENCE_TOOLS              # 输出要进证据语料
    assert "entry_probe" in T.EVIDENCE_TOOLS_FOR_RECEIPT  # 给 [ev:..] 收据
    ctx = _ctx(Path("/tmp"))
    for role in ("recon", "web-exploit", "other"):
        assert "entry_probe" in {t._ctfagent_name for t in T.build_ctfagent_tools(ctx, role=role)}
    research = {t._ctfagent_name for t in T.build_ctfagent_tools(ctx, role="research")}
    assert "entry_probe" not in research                  # 研究角色只读，不给动手面
