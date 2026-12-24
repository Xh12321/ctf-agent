"""WS 端点输入校验回归（2026-12-24 审计 D6）。

旧实现直接 `await ws.receive_json()`：客户端发一个非 JSON 帧就抛
`json.JSONDecodeError`，接收循环整个退出，连接静默断掉且没有任何提示；
`steer`/`start`/`stop` 也不校验 `pid` 是否存在。

这里用假的 WebSocket 直接驱动 `project_ws` 的接收循环，断言：
1. 非 JSON 帧 / 非对象帧 / 缺 type 帧都只回一条告警，循环继续；
2. 正常 `ping` 仍能拿到 `pong`；
3. 不存在的项目下达命令只回错误，不落到 manager；
4. 断开帧让接收循环正常返回，不带异常。
"""
from __future__ import annotations

import asyncio

import pytest

from backend.ctfagent.api import ws as ws_mod


class _FakeWS:
    def __init__(self, frames: list[dict]) -> None:
        self._frames = list(frames)
        self.sent: list[dict] = []
        self.closed: list[int] = []

    async def accept(self) -> None:
        return None

    async def close(self, code: int = 1000) -> None:
        self.closed.append(code)

    async def send_json(self, obj: dict) -> None:
        self.sent.append(obj)

    async def receive(self) -> dict:
        if not self._frames:
            return {"type": "websocket.disconnect"}
        return self._frames.pop(0)


def _frame(text: str) -> dict:
    return {"type": "websocket.receive", "text": text}


@pytest.fixture()
def patched(monkeypatch):
    async def token_ok(_ws):
        return True

    async def session_from_request(_ws):
        return {"user": "tester", "must_change": False}

    async def no_graph(_pid):
        return {"nodes": [], "edges": []}

    async def no_project(_pid):
        return None

    started: list[tuple[str, str]] = []

    monkeypatch.setattr(ws_mod, "_ws_token_ok", token_ok)
    monkeypatch.setattr(
        "backend.ctfagent.auth.gate.session_from_request", session_from_request,
    )
    monkeypatch.setattr("backend.ctfagent.auth.gate.session_must_change", lambda s: False)
    monkeypatch.setattr(ws_mod.gstore, "get_graph", no_graph)
    monkeypatch.setattr(ws_mod.manager, "is_running", lambda _pid: False)
    monkeypatch.setattr(ws_mod.manager, "is_queued", lambda _pid: False)
    monkeypatch.setattr(ws_mod.manager, "steer", lambda pid, content: started.append(("steer", pid)))
    monkeypatch.setattr(ws_mod.manager, "start", lambda pid, **kw: started.append(("start", pid)))

    import backend.ctfagent.projects as projects
    monkeypatch.setattr(projects, "get_project", no_project)
    return started


def test_bad_frames_do_not_kill_receiver(patched):
    async def scenario():
        ws = _FakeWS([
            _frame("这不是 JSON"),
            _frame("[1, 2, 3]"),
            _frame("{}"),
            _frame('{"type": "ping"}'),
            {"type": "websocket.disconnect"},
        ])
        await asyncio.wait_for(ws_mod.project_ws(ws, "proj-x"), timeout=2.0)
        return ws

    ws = asyncio.run(scenario())
    types = [m.get("type") for m in ws.sent]
    assert types[0] == "snapshot"
    assert "pong" in types
    warnings = [
        m for m in ws.sent
        if m.get("type") == "log" and m.get("payload", {}).get("level") == "warn"
    ]
    # 三个坏帧各一条告警；循环没有因为第一帧就退出（否则收不到 pong）。
    assert len(warnings) == 3
    assert "非 JSON" in warnings[0]["payload"]["message"]


def test_command_on_missing_project_is_refused(patched):
    async def scenario():
        ws = _FakeWS([
            _frame('{"type": "steer", "content": "往左"}'),
            _frame('{"type": "stop"}'),
            {"type": "websocket.disconnect"},
        ])
        await asyncio.wait_for(ws_mod.project_ws(ws, "no-such-project"), timeout=2.0)
        return ws

    ws = asyncio.run(scenario())
    errors = [
        m for m in ws.sent
        if m.get("type") == "log" and m.get("payload", {}).get("level") == "error"
    ]
    assert len(errors) == 2
    assert "项目不存在" in errors[0]["payload"]["message"]
    assert patched == []  # 未落到 manager.steer / manager.start
