"""WebSocket：实时推送攻击图/时间线事件，并接收人机协同指令（steer/start/stop）。"""
from __future__ import annotations

import asyncio
import json
import logging

from fastapi import APIRouter, WebSocket, WebSocketDisconnect

from ..engine.scheduler import manager
from ..events import bus, emit
from ..graph import store as gstore

ws_router = APIRouter()
log = logging.getLogger("ctfagent.ws")


async def _ws_token_ok(ws: WebSocket) -> bool:
    from ..auth.gate import auth_ok
    return await auth_ok(ws)


@ws_router.websocket("/api/projects/{pid}/ws")
async def project_ws(ws: WebSocket, pid: str):
    if not await _ws_token_ok(ws):
        await ws.close(code=4401)
        return
    from ..auth.gate import session_from_request, session_must_change
    sess = await session_from_request(ws)
    if session_must_change(sess):
        await ws.close(code=4403)
        return
    await ws.accept()
    q = bus.subscribe(pid)
    try:
        graph = await gstore.get_graph(pid)
        await ws.send_json({
            "type": "snapshot",
            "payload": graph,
            "running": manager.is_running(pid),
            "queued": manager.is_queued(pid),
        })
    except Exception:
        pass

    async def sender():
        while True:
            ev = await q.get()
            await ws.send_json(ev)

    async def _warn(payload: dict) -> None:
        try:
            await ws.send_json({"type": "log", "payload": payload})
        except Exception:
            pass

    async def receiver():
        while True:
            frame = await ws.receive()
            if frame.get("type") == "websocket.disconnect":
                return
            raw = frame.get("text")
            if raw is None:
                blob = frame.get("bytes")
                raw = blob.decode("utf-8", "replace") if isinstance(blob, (bytes, bytearray)) else ""
            try:
                msg = json.loads(raw) if str(raw or "").strip() else None
            except (ValueError, TypeError):
                # 旧实现直接 receive_json()：一个坏帧就让接收循环异常退出，
                # 连接静默断掉且没有任何提示。
                await _warn({"level": "warn", "message": "收到非 JSON 帧，已忽略"})
                continue
            if not isinstance(msg, dict):
                await _warn({"level": "warn", "message": "指令帧必须是 JSON 对象，已忽略"})
                continue
            mtype = msg.get("type")
            if not isinstance(mtype, str):
                await _warn({"level": "warn", "message": "指令帧缺少 type，已忽略"})
                continue
            if mtype in ("steer", "start", "stop"):
                from ..projects import get_project
                if await get_project(pid) is None:
                    await _warn({"level": "error", "message": f"项目不存在：{pid}"})
                    continue
            if mtype == "steer":
                content = (msg.get("content") or "").strip()
                if content:
                    ok = manager.steer(pid, content)
                    await emit(pid, "steer", {"content": content, "queued": ok, "from": "chat"})
            elif mtype == "start":
                if not manager.is_running(pid):
                    from ..projects import ensure_project_target_safe
                    from .. import benchmark as bmk
                    try:
                        await ensure_project_target_safe(pid)
                    except ValueError as e:
                        await emit(pid, "log", {"level": "error", "message": str(e)})
                        continue
                    from ..projects import get_project
                    p = await get_project(pid)
                    refuse = await bmk.gate_start_against_closed_env(p)
                    if refuse:
                        await emit(pid, "log", {"level": "warn", "message": refuse})
                        continue
                    from ..agents.pi_runtime import llm_api_key_configured, llm_key_missing_message
                    if not llm_api_key_configured():
                        await emit(pid, "log", {"level": "error", "message": llm_key_missing_message()})
                        continue
                    manager.start(pid, hard_restart=bool(msg.get("confirm_restart")))
            elif mtype == "stop":
                await manager.halt(pid)
            elif mtype == "ping":
                await ws.send_json({"type": "pong"})

    send_task = asyncio.create_task(sender())
    recv_task = asyncio.create_task(receiver())
    try:
        done, _ = await asyncio.wait(
            {send_task, recv_task}, return_when=asyncio.FIRST_COMPLETED,
        )
        for task in done:
            exc = task.exception() if not task.cancelled() else None
            if exc and not isinstance(exc, WebSocketDisconnect):
                log.warning("websocket 任务异常退出 pid=%s: %r", pid, exc)
    except WebSocketDisconnect:
        pass
    finally:
        send_task.cancel()
        recv_task.cancel()
        bus.unsubscribe(pid, q)
