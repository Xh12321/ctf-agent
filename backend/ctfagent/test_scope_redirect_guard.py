"""C-01 / C-02 回归：命令范围守卫与 HTTP 重定向必须逐跳校验。

C-01：curl 的 -L/--location、-R/--remote-name 是**布尔开关**，不带参数。
旧口径把它们当成"吞掉下一个值"的选项，导致 `curl -L https://outside.example/`
里的越界 URL 被当成 -L 的参数跳过，范围守卫形同虚设。

C-02：初始 URL 校验通过不代表重定向目标合法。范围内站点 302 到未授权主机
或本机控制台时，客户端会自动跟过去，必须在发出请求前逐跳拦截。
"""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path

import httpx
import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent.agents.context import AgentContext  # noqa: E402
from backend.ctfagent.exec.guard import Guard  # noqa: E402
from backend.ctfagent.scope import Scope  # noqa: E402


def _guard() -> Guard:
    return Guard(Scope(targets=["target.example"], mode="strict"))


def _ctx(pid: str = "p-scope") -> AgentContext:
    sc = Scope(targets=["target.example"], mode="strict")
    return AgentContext(
        project_id=pid,
        workspace_dir=f"/tmp/{pid}-ws",
        loot_dir=f"/tmp/{pid}-loot",
        scope=sc,
        guard=Guard(sc),
    )


# ---------------------------------------------------------------------------
# C-01
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "curl https://outside.example.net/",
        "curl -L https://outside.example.net/",
        "curl -R https://outside.example.net/",
        "curl --location https://outside.example.net/",
        "curl --remote-name https://outside.example.net/",
        "curl -L -k https://outside.example.net/",
        "curl -s -L https://outside.example.net/",
        "wget -L https://outside.example.net/",
        "curl -L -o out.txt https://outside.example.net/",
    ],
)
def test_boolean_switch_flags_do_not_hide_out_of_scope_url(command: str) -> None:
    """布尔开关不得吞掉后面的连接目标。"""
    res = _guard().check_command(command)
    allowed = getattr(res, "allow", None)
    if allowed is None and isinstance(res, tuple):
        allowed = res[0]
    assert not allowed, f"{command} 绕过了范围守卫：{res}"


@pytest.mark.parametrize(
    "command",
    [
        "curl https://target.example/ok",
        "curl -L https://target.example/ok",
        "curl -s -L https://target.example/ok",
        "curl -k https://target.example/ok",
    ],
)
def test_boolean_switch_flags_still_allow_authorized_target(command: str) -> None:
    res = _guard().check_command(command)
    allowed = getattr(res, "allow", None)
    if allowed is None and isinstance(res, tuple):
        allowed = res[0]
    assert allowed, f"{command} 被误拦：{res}"


def test_data_flags_still_skip_their_own_value() -> None:
    """-d/-H 这类**带值**选项仍必须吞掉自己的值，否则 payload 里的 URL 会误杀。"""
    res = _guard().check_command(
        "curl -d 'x=https://attacker.invalid/' -H 'X-T: https://payload.invalid/' "
        "https://target.example/ok"
    )
    allowed = getattr(res, "allow", None)
    if allowed is None and isinstance(res, tuple):
        allowed = res[0]
    assert allowed, res


# ---------------------------------------------------------------------------
# C-02
# ---------------------------------------------------------------------------


def _mock_client(monkeypatch: pytest.MonkeyPatch, handler) -> None:
    original = httpx.AsyncClient

    class _FakeClient(original):  # type: ignore[misc,valid-type]
        def __init__(self, *args, **kwargs):
            kwargs["transport"] = httpx.MockTransport(handler)
            super().__init__(*args, **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", _FakeClient)


def test_redirect_out_of_scope_is_blocked_before_request(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        if str(request.url).endswith("/start"):
            return httpx.Response(302, headers={"location": "https://outside.example.net/x"})
        return httpx.Response(200, text="secret-from-outside")

    _mock_client(monkeypatch, handler)
    ctx = _ctx("p-redirect-out")

    async def scenario():
        return await ctx.http("https://target.example/start")

    out = asyncio.run(scenario())
    assert seen == ["https://target.example/start"], seen
    assert out.get("status") == 0
    assert "越界" in str(out.get("error") or "")


def test_redirect_to_loopback_is_blocked(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        if str(request.url).endswith("/start"):
            return httpx.Response(302, headers={"location": "http://127.0.0.1:2333/x"})
        return httpx.Response(200, text="console")

    _mock_client(monkeypatch, handler)
    ctx = _ctx("p-redirect-loopback")

    async def scenario():
        return await ctx.http("https://target.example/start")

    out = asyncio.run(scenario())
    assert seen == ["https://target.example/start"], seen
    assert out.get("status") == 0
    assert "越界" in str(out.get("error") or "")


def test_in_scope_redirect_still_followed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        if str(request.url).endswith("/a"):
            return httpx.Response(302, headers={"location": "https://target.example/b"})
        return httpx.Response(200, text="ok-body")

    _mock_client(monkeypatch, handler)
    ctx = _ctx("p-redirect-ok")

    async def scenario():
        return await ctx.http("https://target.example/a")

    out = asyncio.run(scenario())
    assert seen == ["https://target.example/a", "https://target.example/b"], seen
    assert out.get("status") == 200
    assert out.get("body") == "ok-body"
