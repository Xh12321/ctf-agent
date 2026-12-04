"""按项目暴露图工具：Streamable HTTP MCP + 本地 REST（给 DSH 运行时插件桥接）。"""
from __future__ import annotations

import os
import uuid
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, Response

from .context import AgentContext
from .tools import mcp_tool_defs, mcp_tool_map


async def _merged_defs(pid: str) -> list[dict]:
    return list(_DEFS.get(pid) or [])


async def _open_context(pid: str) -> AgentContext | None:
    """按项目从库里重建一份最小上下文，供「猎面已停但复核还在跑」时补工具表。

    2026-11-17 借鉴上游 2.0 `agent_tools.ensure_project_tools`：工具表原本
    只由猎面会话 `register_project_mcp` 登记；`session.close()` 注销后
    `schedule_drain` 仍会让专职复核把队列打完，此时复核调工具会拿到 404
    —— 队列里那些二次验证就白排了。这里按项目现场重建，不依赖原会话活着。
    """
    from ..config import settings
    from ..db import db
    from ..exec.guard import Guard
    from ..objective import normalize_objective
    from ..scope import Scope

    try:
        row = await db.fetchone("SELECT * FROM projects WHERE id=?", (pid,))
    except Exception:
        # 库未连接/查询失败时不能让端点 500：调用方据此回 404 更安全。
        return None
    if not row:
        return None
    project = dict(row)

    def _json_dict(value) -> dict:
        if isinstance(value, dict):
            return dict(value)
        if isinstance(value, str):
            try:
                import json
                got = json.loads(value)
                return dict(got) if isinstance(got, dict) else {}
            except Exception:
                return {}
        return {}

    cfg = _json_dict(project.get("config"))
    scope_raw = _json_dict(project.get("scope"))
    host = str(project.get("target") or "").strip()
    targets = [str(x) for x in (scope_raw.get("targets") or []) if str(x).strip()]
    if host and host not in targets:
        targets.append(host)
    scope_raw["targets"] = targets
    scope = Scope.from_dict(scope_raw)
    objective = normalize_objective(str(cfg.get("objective") or cfg.get("track") or ""))
    workspace = os.path.join(settings.workspaces_dir, pid)
    loot = os.path.join(workspace, "loot")
    os.makedirs(loot, exist_ok=True)
    guard = Guard(scope, objective=objective)
    guard.workspace_dir = workspace
    ports = project.get("ports")
    primary = None
    if isinstance(ports, list) and ports:
        try:
            primary = int(ports[0])
        except (TypeError, ValueError):
            primary = None
    guard.primary_port = primary
    try:
        flags_needed = int(cfg.get("flag_count") or 1)
    except (TypeError, ValueError):
        flags_needed = 1
    return AgentContext(
        project_id=pid,
        workspace_dir=workspace,
        loot_dir=loot,
        scope=scope,
        guard=guard,
        objective=objective,
        project=project,
        flags_needed=max(1, flags_needed),
        primary_port=primary,
    )


async def ensure_project_tools(pid: str) -> bool:
    """工具表没登记就按项目现场补（复核在猎面停后仍要能调工具）。"""
    if pid in _CTX:
        return True
    ctx = await _open_context(pid)
    if ctx is None:
        return False
    register_project_mcp(ctx)
    return True


router = APIRouter()

_CTX: dict[str, AgentContext] = {}
_TOOLS: dict[str, dict[str, Any]] = {}
_DEFS: dict[str, list[dict]] = {}
_SESSIONS: dict[str, str] = {}  # mcp session id -> project id


def register_project_mcp(ctx: AgentContext) -> None:
    pid = ctx.project_id
    fns = mcp_tool_map(ctx)
    _CTX[pid] = ctx
    _TOOLS[pid] = fns
    _DEFS[pid] = mcp_tool_defs(ctx)


def unregister_project_mcp(pid: str) -> None:
    _CTX.pop(pid, None)
    _TOOLS.pop(pid, None)
    _DEFS.pop(pid, None)
    for sid, p in list(_SESSIONS.items()):
        if p == pid:
            _SESSIONS.pop(sid, None)


def _rpc_result(rid: Any, result: Any) -> dict:
    return {"jsonrpc": "2.0", "id": rid, "result": result}


def _rpc_error(rid: Any, code: int, message: str) -> dict:
    return {"jsonrpc": "2.0", "id": rid, "error": {"code": code, "message": message}}


async def _dispatch(pid: str, body: dict) -> dict | None:
    method = body.get("method")
    rid = body.get("id")
    params = body.get("params") if isinstance(body.get("params"), dict) else {}
    if method == "initialize":
        sid = uuid.uuid4().hex
        _SESSIONS[sid] = pid
        proto = params.get("protocolVersion") or "2025-03-26"
        result = {
            "protocolVersion": proto,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": "ctfagent", "version": "1.0.0"},
            "_sessionId": sid,
        }
        return _rpc_result(rid, result)
    if method in ("notifications/initialized", "notifications/cancelled", "notifications/progress"):
        return None
    if method == "ping":
        return _rpc_result(rid, {})
    if method == "tools/list":
        return _rpc_result(rid, {"tools": await _merged_defs(pid)})
    if method == "tools/call":
        name = str(params.get("name") or "")
        args = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
        fns = _TOOLS.get(pid) or {}
        fn = fns.get(name)
        if fn is None:
            return _rpc_result(rid, {
                "content": [{"type": "text", "text": f"unknown tool {name}"}],
                "isError": True,
            })
        out = await fn(args)
        content = out.get("content") if isinstance(out, dict) else [{"type": "text", "text": str(out)}]
        return _rpc_result(rid, {
            "content": content,
            "isError": bool(isinstance(out, dict) and out.get("is_error")),
        })
    if rid is not None:
        return _rpc_error(rid, -32601, f"Method not found: {method}")
    return None


def _json_headers(session_id: str | None = None) -> dict[str, str]:
    h = {"Content-Type": "application/json"}
    if session_id:
        h["Mcp-Session-Id"] = session_id
    return h


@router.api_route("/projects/{pid}/mcp", methods=["GET", "POST", "DELETE"])
@router.api_route("/projects/{pid}/mcp/{path:path}", methods=["GET", "POST", "DELETE"])
async def mcp_endpoint(pid: str, request: Request, path: str = ""):
    if not await ensure_project_tools(pid):
        return JSONResponse({"detail": "project MCP not registered"}, status_code=404)
    if request.method == "DELETE":
        sid = request.headers.get("mcp-session-id") or ""
        _SESSIONS.pop(sid, None)
        return Response(status_code=204)
    if request.method == "GET":
        return JSONResponse({"ok": True, "service": "ctfagent-mcp", "project_id": pid})
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"detail": "invalid json"}, status_code=400)
    messages = body if isinstance(body, list) else [body]
    replies: list[dict] = []
    session_id = request.headers.get("mcp-session-id")
    for msg in messages:
        if not isinstance(msg, dict):
            continue
        reply = await _dispatch(pid, msg)
        if reply is None:
            continue
        result = reply.get("result") if isinstance(reply.get("result"), dict) else None
        if result and "_sessionId" in result:
            session_id = str(result.pop("_sessionId"))
        replies.append(reply)
    payload: Any = replies[0] if len(replies) == 1 else replies
    if not replies:
        return Response(status_code=202)
    return JSONResponse(payload, headers=_json_headers(session_id))


@router.get("/projects/{pid}/agent-tools")
async def list_agent_tools(pid: str):
    if not await ensure_project_tools(pid):
        return JSONResponse({"detail": "project tools not registered"}, status_code=404)
    return {"tools": await _merged_defs(pid)}


@router.post("/projects/{pid}/agent-tools/{name}")
async def call_agent_tool(pid: str, name: str, request: Request):
    if not await ensure_project_tools(pid):
        return JSONResponse({"detail": "project tools not registered"}, status_code=404)
    try:
        from ..engine.scheduler import manager as _mgr
        if not _mgr.is_running(pid) and not _mgr.is_queued(pid):
            return JSONResponse(
                {"text": "hunt stopped", "is_error": True}, status_code=409,
            )
    except Exception:
        pass
    role = (request.headers.get("x-ctfagent-role") or "").strip().lower()
    if role == "lead" and name in ("http_request", "http_fuzzer", "web_crawler"):
        # P67-M1：主智能体现在可以自己打 HTTP（不再硬拦）。
        # 硬拦的代价：主手的"发现→验证"要绕一圈派给工人，一来一回几分钟；
        # 实测 run_cmd 占 98% 而 http_request 只有 40 次 —— 主手基本没在打洞。
        # 大范围枚举（目录/端口全扫）仍建议交副手，但那是纪律不是权限。
        # 需要回退到旧行为（A/B 对照）时设 CTF_AGENT_LEAD_DIRECT=0。
        import os as _os

        if str(_os.environ.get("CTF_AGENT_LEAD_DIRECT") or "1").strip().lower() in ("0", "false", "off", "no"):
            return {
                "text": "从者不要自己打 HTTP，交给工人 src-hunt/web-exploit/recon。你只计划、写图与汇总。",
                "is_error": True,
            }
    fn = (_TOOLS.get(pid) or {}).get(name)
    try:
        args = await request.json()
    except Exception:
        args = {}
    if not isinstance(args, dict):
        args = {}
    # P84：lead 的"动手类工具"预算。用完就往回退——连续工具循环该交回工人，
    # lead 只做规划与收口（三轮 A/B 都显示 lead 是成本大头）。
    blocked = _lead_budget_block(pid, role, name)
    if blocked:
        # 留痕：否则"预算有没有真的挡住"只能靠猜（P72 的教训），A/B 也就没法归因
        try:
            from ..events import emit as _emit

            ctx_b = _CTX.get(pid)
            await _emit(pid, "log", {
                "level": "warn",
                "message": f"lead 动手预算用完（挡下 {name}）：连续工具循环交回工人",
            }, run_id=getattr(ctx_b, "run_id", None))
        except Exception:
            pass
        return {"text": blocked, "is_error": True}
    if fn is None:
        return JSONResponse({"text": f"unknown tool {name}", "is_error": True}, status_code=404)
    from ..engine.intent_gate import tool_caller_role
    role_token = tool_caller_role.set(role)
    try:
        out = await fn(args)
    finally:
        tool_caller_role.reset(role_token)
    text = ""
    if isinstance(out, dict):
        content = out.get("content") or []
        if isinstance(content, list):
            text = "\n".join(
                str(c.get("text") or "") for c in content if isinstance(c, dict)
            )
        return {"text": text, "is_error": bool(out.get("is_error"))}
    return {"text": str(out), "is_error": False}


# 动手类工具（读文件/记图这类不算）：只有它们计入 lead 的预算。
_LEAD_HANDS_ON = frozenset({
    "run_cmd", "http_request", "interactive_session", "channel_request",
    "payload_probe", "fscan_run", "lan_sweep",
})


def _lead_budget_block(pid: str, role: str, name: str) -> str:
    """lead 本回合动手次数超预算时返回拒绝文案（不改状态，只挡这一次调用）。"""
    if role != "lead" or name not in _LEAD_HANDS_ON:
        return ""
    from ..config import settings

    try:
        budget = int(getattr(settings, "lead_tool_budget_per_turn", 0) or 0)
    except (TypeError, ValueError):
        budget = 0
    if budget <= 0:
        return ""
    ctx = _CTX.get(pid)
    if ctx is None:
        return ""
    try:
        used = int(getattr(ctx, "lead_tools_used", 0) or 0) + 1
        if used > budget:
            return (
                f"⛔ 本回合你自己动手的预算（{budget} 次）已经用完。剩下的连续工具循环"
                "交给工人：用 `delegate(role, task)` 把下一步排给 web-exploit / recon / rce-hunt "
                "（一句话写清打哪里、要什么结果），下一回合他们就去打；"
                "你这一轮只做规划、看回报、交旗与收口。"
            )
        ctx.lead_tools_used = used
    except Exception:
        return ""
    return ""
