"""按项目暴露图工具：Streamable HTTP MCP + 本地 REST（给 DSH 运行时插件桥接）。"""
from __future__ import annotations

import os
import uuid
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, Response

from .context import AgentContext
from .tools import (
    ACTION_TOOL_NAMES,
    mcp_tool_defs,
    mcp_tool_map,
    research_call_error,
    role_tool_names,
)


async def _merged_defs(pid: str, role: str = "") -> list[dict]:
    normalized = str(role or "").strip().lower()
    defs = list(
        (_RESEARCH_DEFS.get(pid) or _DEFS.get(pid) or [])
        if normalized == "research" else (_DEFS.get(pid) or [])
    )
    allowed = set(role_tool_names(normalized, [str(d.get("name") or "") for d in defs]))
    return [d for d in defs if str(d.get("name") or "") in allowed]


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
_RESEARCH_TOOLS: dict[str, dict[str, Any]] = {}
_RESEARCH_DEFS: dict[str, list[dict]] = {}
_RESEARCH_CALLS: dict[str, int] = {}
# (project, role) -> 当前一个明确 Explore 任务已执行的动作工具数。
# 同角色 prompt 由 ProjectAgent 串行化；每个任务开始时清零，图/笔记永不进入此表。
_EXPLORE_CALLS: dict[tuple[str, str], int] = {}
_SESSIONS: dict[str, str] = {}  # mcp session id -> project id
_SESSION_ROLES: dict[str, str] = {}


def explore_role_names() -> frozenset[str]:
    from ..config import settings
    raw = getattr(settings, "explore_roles", "recon")
    if isinstance(raw, str):
        items = raw.replace(";", ",").split(",")
    else:
        try:
            items = list(raw or ())
        except TypeError:
            items = []
    return frozenset(str(x or "").strip().lower() for x in items if str(x or "").strip())


def reset_explore_budget(pid: str, role: str) -> None:
    """一个明确任务一个新预算；只清当前角色，不影响并发的其它 Explore。"""
    _EXPLORE_CALLS.pop((str(pid), str(role or "").strip().lower()), None)


def _explore_budget_block(pid: str, role: str, name: str) -> str:
    role = str(role or "").strip().lower()
    if role not in explore_role_names() or name not in ACTION_TOOL_NAMES:
        return ""
    from ..config import settings
    try:
        limit = max(1, int(getattr(settings, "explore_max_tool_calls", 12) or 12))
    except (TypeError, ValueError):
        limit = 12
    key = (str(pid), role)
    used = int(_EXPLORE_CALLS.get(key, 0) or 0)
    if used >= limit:
        return (
            f"Explore 动作工具预算已用完（{used}/{limit}）。不要再调用动作工具；"
            "立即结束当前任务，只返回一个 Intent 的 verified fact / artifact / disproved / blocked 结论及证据。"
        )
    _EXPLORE_CALLS[key] = used + 1
    return ""


def reset_research_budget(pid: str) -> None:
    """每片研究独立计算工具预算，避免上一次的阅读次数带入下一片。"""
    _RESEARCH_CALLS.pop(pid, None)


def _research_budget_block(pid: str, name: str) -> str:
    """研究检索达到上限后只准 submit_methods/结束，防止无限阅读和犹豫。"""
    if name == "submit_methods":
        return ""
    from ..config import settings
    try:
        limit = max(1, int(getattr(settings, "research_max_tool_calls", 12) or 12))
    except (TypeError, ValueError):
        limit = 12
    used = int(_RESEARCH_CALLS.get(pid, 0) or 0)
    if used >= limit:
        return (
            f"研究工具预算已用完（{limit} 次）。请立即 submit_methods 提交已合格的方法卡，"
            "或写「研究完成：无合格卡」结束；不要继续检索、阅读或重复核对。"
        )
    _RESEARCH_CALLS[pid] = used + 1
    return ""


def register_project_mcp(ctx: AgentContext) -> None:
    pid = ctx.project_id
    fns = mcp_tool_map(ctx)
    _CTX[pid] = ctx
    _TOOLS[pid] = fns
    _DEFS[pid] = mcp_tool_defs(ctx)
    _RESEARCH_TOOLS[pid] = mcp_tool_map(ctx, role="research")
    _RESEARCH_DEFS[pid] = mcp_tool_defs(ctx, role="research")


def unregister_project_mcp(pid: str) -> None:
    _CTX.pop(pid, None)
    _TOOLS.pop(pid, None)
    _DEFS.pop(pid, None)
    _RESEARCH_TOOLS.pop(pid, None)
    _RESEARCH_DEFS.pop(pid, None)
    _RESEARCH_CALLS.pop(pid, None)
    for key in list(_EXPLORE_CALLS):
        if key[0] == pid:
            _EXPLORE_CALLS.pop(key, None)
    for sid, p in list(_SESSIONS.items()):
        if p == pid:
            _SESSIONS.pop(sid, None)
            _SESSION_ROLES.pop(sid, None)


def _rpc_result(rid: Any, result: Any) -> dict:
    return {"jsonrpc": "2.0", "id": rid, "result": result}


def _rpc_error(rid: Any, code: int, message: str) -> dict:
    return {"jsonrpc": "2.0", "id": rid, "error": {"code": code, "message": message}}


def _with_clock(text):
    """把实测时钟贴到工具结果尾部（2026-12-16，Ncode 报告 P0-1）。失败静默。"""
    try:
        from ..clock import append_clock
        return append_clock(text)
    except Exception:
        return text


async def _dispatch(pid: str, body: dict, role: str = "") -> dict | None:
    method = body.get("method")
    rid = body.get("id")
    caller_role = str(role or "").strip().lower()
    params = body.get("params") if isinstance(body.get("params"), dict) else {}
    if method == "initialize":
        sid = uuid.uuid4().hex
        _SESSIONS[sid] = pid
        _SESSION_ROLES[sid] = caller_role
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
        return _rpc_result(rid, {"tools": await _merged_defs(pid, caller_role)})
    if method == "tools/call":
        name = str(params.get("name") or "")
        args = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
        if caller_role == "research":
            denied = research_call_error(name, args)
            if denied:
                return _rpc_result(rid, {
                    "content": [{"type": "text", "text": denied}], "isError": True,
                })
            budget = _research_budget_block(pid, name)
            if budget:
                return _rpc_result(rid, {
                    "content": [{"type": "text", "text": budget}], "isError": True,
                })
        explore_denied = _explore_budget_block(pid, caller_role, name)
        if explore_denied:
            return _rpc_result(rid, {
                "content": [{"type": "text", "text": explore_denied}], "isError": True,
            })
        fns = (_RESEARCH_TOOLS.get(pid) or {}) if caller_role == "research" else (_TOOLS.get(pid) or {})
        allowed = set(role_tool_names(caller_role, list(fns)))
        fn = fns.get(name) if name in allowed else None
        if fn is None:
            return _rpc_result(rid, {
                "content": [{"type": "text", "text": f"unknown tool {name}"}],
                "isError": True,
            })
        from ..engine.intent_gate import tool_caller_role
        role_token = tool_caller_role.set(caller_role)
        try:
            out = await fn(args)
        finally:
            tool_caller_role.reset(role_token)
        content = out.get("content") if isinstance(out, dict) else [{"type": "text", "text": str(out)}]
        if isinstance(content, list):
            # D-5：多 text block 时只在**最后一个**贴时钟，避免重复 1 行/block
            last_text = None
            for _i in range(len(content) - 1, -1, -1):
                if isinstance(content[_i], dict) and content[_i].get("type") == "text":
                    last_text = _i
                    break
            if last_text is not None:
                content = list(content)
                content[last_text] = {
                    **content[last_text],
                    "text": _with_clock(content[last_text].get("text")),
                }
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
        _SESSION_ROLES.pop(sid, None)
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
    role = (request.headers.get("x-ctfagent-role") or "").strip().lower()
    if not role and session_id:
        role = _SESSION_ROLES.get(session_id, "")
    for msg in messages:
        if not isinstance(msg, dict):
            continue
        reply = await _dispatch(pid, msg, role=role)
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
async def list_agent_tools(pid: str, request: Request):
    if not await ensure_project_tools(pid):
        return JSONResponse({"detail": "project tools not registered"}, status_code=404)
    role = (request.headers.get("x-ctfagent-role") or "").strip().lower()
    return {"tools": await _merged_defs(pid, role)}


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
    if role == "research":
        try:
            args_for_guard = await request.json()
        except Exception:
            args_for_guard = {}
        if not isinstance(args_for_guard, dict):
            args_for_guard = {}
        denied = research_call_error(name, args_for_guard)
        if denied:
            return {"text": denied, "is_error": True}
        budget = _research_budget_block(pid, name)
        if budget:
            return {"text": budget, "is_error": True}
    explore_denied = _explore_budget_block(pid, role, name)
    if explore_denied:
        return {"text": explore_denied, "is_error": True}
    if role == "lead" and name in ("http_request", "http_fuzzer", "web_crawler"):
        # P67-M1：主智能体现在可以自己打 HTTP（不再硬拦）。
        # 硬拦的代价：主手的"发现→验证"要绕一圈派给工人，一来一回几分钟；
        # 实测 run_cmd 占 98% 而 http_request 只有 40 次 —— 主手基本没在打洞。
        # 大范围枚举（目录/端口全扫）仍建议交副手，但那是纪律不是权限。
        # 需要回退到旧行为（A/B 对照）时设 CTF_AGENT_LEAD_DIRECT=0。
        import os as _os

        if str(_os.environ.get("CTF_AGENT_LEAD_DIRECT") or "1").strip().lower() in ("0", "false", "off", "no"):
            return {
                "text": "当前配置要求 lead 用 delegate 把 HTTP 动作交给 src-hunt/web-exploit/recon，"
                        "本回合尽快派工。你只负责自己路线、写图与汇总。",
                "is_error": True,
            }
    fns = (_RESEARCH_TOOLS.get(pid) or {}) if role == "research" else (_TOOLS.get(pid) or {})
    allowed = set(role_tool_names(role, list(fns)))
    fn = fns.get(name) if name in allowed else None
    try:
        args = await request.json()
    except Exception:
        args = {}
    if not isinstance(args, dict):
        args = {}
    # P84：lead 的"动手类工具"预算。用完就往回退——连续工具循环该交回工人，
    # lead 只负责自己路线与收口（三轮 A/B 都显示 lead 是成本大头）。
    blocked = _lead_budget_block(pid, role, name, args)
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
        return {"text": _with_clock(text), "is_error": bool(out.get("is_error"))}
    return {"text": _with_clock(str(out)), "is_error": False}


def _is_bookkeeping(name: str, args: dict | None) -> bool:
    try:
        from ..engine.lead_budget import is_bookkeeping as _ib

        return bool(_ib(name, args or {}))
    except Exception:
        return False


# 动手类工具（读文件/记图这类不算）：只有它们计入 lead 的预算。
_LEAD_HANDS_ON = frozenset({
    "run_cmd", "http_request", "interactive_session", "channel_request", "relay_http",
    "payload_probe", "sensitive_api_probe", "fscan_run", "lan_sweep",
})


def _lead_budget_block(pid: str, role: str, name: str, args: dict | None = None) -> str:
    """lead 本回合动手次数超预算时返回拒绝文案（不改状态，只挡这一次调用）。

    2026-12-24：**只读本地簿记的 run_cmd 不计数**。T-Vuls 那轮 45 次硬停里，
    相当一部分是「读 FINDINGS.md / ls tools」把 2 次预算花光，然后整回合只剩 delegate；
    004 就死在"记账把子弹用完了"上（见 `engine/lead_budget.py`）。
    """
    if role != "lead" or name not in _LEAD_HANDS_ON:
        return ""
    if args and _is_bookkeeping(name, args):
        return ""
    from ..config import settings
    if bool(getattr(settings, "plain_agent_mode", False)):
        return ""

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
                "（一句话写清打哪里、要什么结果），本回合尽快派工；"
                "你只负责自己路线，看回报、交旗与收口，不要替工人连续执行。"
            )
        ctx.lead_tools_used = used
    except Exception:
        return ""
    return ""
