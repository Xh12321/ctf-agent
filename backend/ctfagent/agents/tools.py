"""ctf-agent 自定义 MCP 工具集（in-process）。

这是智能体与外界交互的唯一受控通道：
- run_cmd / http_request：命令与 HTTP 均经作业对象校验。
- add_node / add_edge / report_finding / report_shell / propose_intents：实时构建攻击图与发现。
- note / mark_honeypot：思考流与蜜罐标记。
每个工具闭包绑定一个 AgentContext。
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
import shlex
import time
from urllib.parse import urljoin, urlparse, urlunsplit

def tool(name: str, description: str, input_schema: dict):
    """本地工具装饰器：不再依赖 claude_agent_sdk。"""
    def deco(fn):
        fn._ctfagent_name = name
        fn._ctfagent_description = description
        fn._ctfagent_schema = input_schema
        return fn
    return deco

# 2026-12-10 审计复核：此前只在个别函数里局部 `from ..config import settings`，
# 而 `http_request`(探索轮次提醒) 与 `payload_probe`(载荷批量探测) 两处漏了，
# 一处被 try/except 吞掉、一处直接 NameError。顶层导入一次，别再靠局部导入。
from ..config import settings
from ..db import db, new_id, now
from ..events import emit
from ..flag_burst import candidate_hash, evaluate_flag_burst, evidence_hash
from ..graph import store as gstore
from ..graph.model import EdgeIn, FindingIn, IntentIn, NodeIn, display_finding_severity
from ..objective import (
    DATA_ACCESS_CATEGORIES,
    KEY_LEAK_CATEGORIES,
    REDTEAM,
    SRC,
    awarded_sum,
    ctf_full_score,
    hint_gate,
    hint_tool_removed,
    normalize_objective,
    objective_allows_flag,
    objective_is_src,
    src_impact_proven,
)
from .. import benchmark as bm
from ..scope import (
    _IP_RE,
    _norm_host,
    public_hosts_in_text,
    unauthorized_peer_endpoint,
    unauthorized_private_host,
    unauthorized_public_host,
    private_out_of_scope_hint,
    public_out_of_scope_hint,
)
from .context import AgentContext
from .findings_ledger import append_finding, infer_kind

SERVER_NAME = "ctfagent"

# 真正对目标/交互环境执行动作的工具。图、笔记、知识检索与本地读文件不占短 Explore 预算。
# MCP 与 REST 必须在调用闭包前共用这一份名单，避免两条桥接通道计数不一致。
ACTION_TOOL_NAMES = frozenset({
    "run_cmd", "http_request", "entry_probe", "interactive_session",
    "channel_request", "relay_http",
    "payload_probe", "sensitive_api_probe", "sweep_host", "fscan_run", "lan_sweep",
})

SENSITIVE_API_DEFAULT_PATHS = (
    "/api/flags", "/api/users", "/api/config", "/api/status",
    "/api/info", "/api/health", "/api/posts",
)
SENSITIVE_API_MAX_PATHS = 12


def research_tool_names() -> frozenset[str]:
    """研究院工具白名单的唯一运行时来源；模块未就绪时 fail closed。"""
    try:
        from .research import RESEARCH_TOOL_NAMES
        return frozenset(str(x or "").strip() for x in RESEARCH_TOOL_NAMES if str(x or "").strip())
    except Exception:
        return frozenset()


# Schema 最小集：工人保留完成自己路线所需的记录/读写/交旗能力，不获得 lead 的
# delegate/request_hint/propose_intents。可用性仍受 objective 与内网局面门控。
_SCHEMA_WORKER_COMMON = frozenset({
    "add_node", "add_edge", "report_finding", "report_shell", "report_flag",
    "resolve_intent", "note", "read_file", "edit_file", "write_file",
    "lease_workspace", "intel_share", "intel_read", "kb_search", "vuln_search",
    "submit_methods", "write_handoff",
})
_SCHEMA_ROLE_EXTRA = {
    "recon": frozenset({
        "run_cmd", "http_request", "entry_probe", "mark_honeypot",
        "note_scan_coverage", "coverage_mark", "sweep_host", "fscan_run", "lan_sweep",
    }),
    "web-exploit": frozenset({
        "run_cmd", "http_request", "entry_probe", "sensitive_api_probe", "interactive_session",
        "oob_session", "report_pivot_capability", "mark_honeypot",
        "note_scan_coverage", "coverage_mark", "payload_probe", "sweep_host",
        # 横向仍按现有 channel/relay 局面门控：只有 build_ctfagent_tools 的
        # _allow["channel"] 为真时这两个工具才真正存在，这里只是不额外剥夺。
        "channel_request", "relay_http",
    }),
    "reverse": frozenset({"run_cmd", "http_request", "entry_probe", "interactive_session"}),
    "protocol-model": frozenset({"run_cmd", "http_request", "entry_probe", "interactive_session"}),
    # rce-hunt/src-hunt/privesc/lateral/flag-hunt/复核等其它工人：
    # 能完成动作与复核，但仍不获得任何 lead 调度工具。
    "other": frozenset({
        "run_cmd", "http_request", "entry_probe", "sensitive_api_probe", "interactive_session",
        "oob_session", "report_pivot_capability", "mark_honeypot",
        "note_scan_coverage", "coverage_mark", "payload_probe", "sweep_host",
        "fscan_run", "lan_sweep", "channel_request", "relay_http",
    }),
}


def role_tool_names(role: str, available) -> list[str]:
    """按 caller role 过滤现有工具名；默认/lead 清单保持原顺序与全局注册不变。"""
    names = [str(name) for name in available]
    normalized = str(role or "").strip().lower()
    if normalized in ("", "lead"):
        return names
    if normalized == "research":
        allowed = research_tool_names()
    else:
        allowed = _SCHEMA_WORKER_COMMON | _SCHEMA_ROLE_EXTRA.get(
            normalized, _SCHEMA_ROLE_EXTRA["other"],
        )
    return [name for name in names if name in allowed]


# 只允许一个不带 shell 控制符的本地只读命令。搜索 PoC/附件、核对版本足够；
# 不在 research 里开放 curl/nmap/python 脚本等可打目标或改状态的通用执行能力。
_RESEARCH_READ_COMMANDS = frozenset({
    "cat", "head", "tail", "grep", "egrep", "fgrep", "rg", "find", "ls", "pwd",
    "file", "stat", "wc", "sort", "uniq", "strings", "readelf", "objdump", "nm",
    "sha256sum", "sha1sum", "md5sum", "realpath", "readlink", "du",
})
_RESEARCH_VERSION_COMMANDS = _RESEARCH_READ_COMMANDS | frozenset({
    "python", "python3", "java", "node", "ruby", "perl", "php", "gdb", "r2",
    "radare2", "nmap", "sqlmap", "hydra", "ffuf", "gobuster", "dirsearch", "curl",
    "wget", "openssl", "ssh", "nc", "ncat", "tshark", "binwalk", "exiftool", "git",
})


def research_command_error(command: str) -> str:
    """返回 research run_cmd 的拒绝原因；空串表示无害本地读/检索/版本核对。"""
    raw = str(command or "").strip()
    denied = "research 的 run_cmd 仅允许单条无害本地读/检索/版本核对命令；禁止扫描、爆破、网络访问与状态修改。"
    if not raw or len(raw) > 4000:
        return denied
    # 先拒绝 shell 元语法，避免用管道、重定向、替换或多条命令绕过可执行文件白名单。
    if re.search(r"[|;&<>`\n\r]|\$\(|\$\{", raw):
        return denied
    try:
        parts = shlex.split(raw, posix=True)
    except (TypeError, ValueError):
        return denied
    if not parts:
        return denied
    exe = os.path.basename(parts[0]).lower()
    args = parts[1:]
    if exe in _RESEARCH_VERSION_COMMANDS and len(args) == 1 and args[0] in ("--version", "-V", "-version"):
        return ""
    if exe not in _RESEARCH_READ_COMMANDS:
        return denied
    low = {a.lower() for a in args}
    if exe == "find" and low & {"-exec", "-execdir", "-ok", "-okdir", "-delete", "-fprint", "-fprintf", "-fls"}:
        return denied
    if exe == "sort" and (
        low & {"-o", "--output"}
        or any(a.startswith("--output=") or (a.startswith("-o") and not a.startswith("--")) for a in args)
    ):
        return denied
    if exe == "tail" and (low & {"-f", "-f.", "--follow", "--pid"} or any(a.startswith("--follow=") for a in args)):
        return denied
    if exe == "rg" and (
        low & {"--pre", "--pre-glob", "--hostname-bin"}
        or any(a.startswith(("--pre=", "--hostname-bin=")) for a in args)
    ):
        return denied
    return ""


def research_call_error(name: str, args: dict | None = None) -> str:
    """MCP/REST 与工具闭包共用的 research 权限闸（默认拒绝伪造工具名）。"""
    tool_name = str(name or "").strip()
    if tool_name not in research_tool_names():
        return f"research 工具白名单禁止调用 {tool_name or '(empty)'}。"
    values = args if isinstance(args, dict) else {}
    if tool_name == "run_cmd":
        return research_command_error(str(values.get("command") or ""))
    if tool_name == "http_request":
        method = str(values.get("method") or "GET").strip().upper()
        if method not in ("GET", "HEAD"):
            return "research 的 http_request 仅允许 GET/HEAD。"
        if values.get("data") not in (None, ""):
            return "research 的 GET/HEAD 不携带请求体，避免改变业务状态。"
        raw_headers = values.get("headers")
        headers = raw_headers if isinstance(raw_headers, dict) else {}
        if isinstance(raw_headers, str) and raw_headers.strip():
            try:
                parsed = json.loads(raw_headers)
                headers = parsed if isinstance(parsed, dict) else {}
            except Exception:
                headers = {}
        if any(str(k).strip().lower() in {
            "x-http-method-override", "x-method-override", "x-http-method",
        } for k in headers):
            return "research 禁止 HTTP 方法覆盖头。"
    return ""


def _truthy(v) -> bool:
    if isinstance(v, bool):
        return v
    if isinstance(v, (int, float)):
        return bool(v)
    return str(v or "").strip().lower() in ("1", "true", "yes", "y", "on")


def _clear_http_caches(ctx) -> None:
    """失效 default 与全部命名 session 的 HTTP 缓存（兼容旧/假 ctx）。"""
    clear = getattr(ctx, "clear_http_caches", None)
    if callable(clear):
        try:
            clear()
            return
        except Exception:
            pass
    cache = getattr(ctx, "_http_cache", None)
    if cache is not None:
        try:
            cache.clear()
        except Exception:
            pass


def _schedule_milestone(ctx: AgentContext, milestone: str, **extra) -> None:
    """未停机的里程碑：异步沉淀，不阻塞本回合。"""
    try:
        asyncio.get_running_loop().create_task(persist_milestone(ctx, milestone, **extra))
    except Exception:
        pass


async def persist_milestone(ctx: AgentContext, milestone: str, **extra) -> dict | None:
    """立刻把路径+去特化思路写入记忆库（满分收工前必须 await，避免被 interrupt 冲掉）。"""
    project = ctx.project
    pid = ctx.project_id
    if not project or not pid or not milestone:
        return None
    try:
        from ..memory.store import summarize_milestone
        graph = await gstore.get_graph(pid, heal=True)
        row = await summarize_milestone(project, milestone, graph=graph, **extra)
        skipped = bool(row and row.get("skipped"))
        if skipped:
            msg = (
                f"同思路已在记忆库，跳过重复沉淀"
                f"（{row.get('reason') or 'approach_key'}）"
            )
        else:
            msg = f"已沉淀里程碑路径（{milestone}）到记忆库"
            ms = str(milestone or "").strip().lower()
            if ms in ("getflag", "high_critical_finding") and row and row.get("id"):
                try:
                    from ..memory.evolve import evolve_from_episode_id
                    evo = await evolve_from_episode_id(str(row["id"]))
                    if evo:
                        msg += "，已蒸馏跨局路线/方法/思想"
                except Exception:
                    pass
        await emit(ctx.project_id, "log", {"level": "info", "message": msg}, run_id=ctx.run_id)
        return row
    except Exception:
        return None


from .http_status import http_status_from_stdout as _http_status_from_stdout


def _text(s: str, is_error: bool = False) -> dict:
    out: dict = {"content": [{"type": "text", "text": s}]}
    if is_error:
        out["is_error"] = True
    return out


def _positive_int(value) -> int | None:
    """平台显式总旗数的安全解析：只有正整数才算"已知"，其余一律未知。"""
    if value is None or isinstance(value, bool):
        return None
    try:
        count = int(value)
    except (TypeError, ValueError):
        return None
    return count if count > 0 else None


def _completed_signal(value) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes", "completed", "solved")
    return False


def _ctx_cfg(ctx: AgentContext) -> dict:
    cfg = (ctx.project or {}).get("config") if isinstance(ctx.project, dict) else None
    return cfg if isinstance(cfg, dict) else {}


def _infer_multiflag_total(cfg: dict, awarded) -> int | None:
    """用 total_score/awarded 估多旗总数：仅辅助，不构成"已知"。

    只在 ratio≥2、接近整数、且 2..50 之间才返回；单旗 total==award 不受影响。
    """
    try:
        total_score = float((cfg or {}).get("total_score") or 0)
        per_flag = float(awarded or 0)
    except (TypeError, ValueError):
        return None
    if total_score <= 0 or per_flag <= 0:
        return None
    ratio = total_score / per_flag
    if ratio < 2:
        return None
    nearest = int(round(ratio))
    if nearest < 2 or nearest > 50:
        return None
    if abs(ratio - nearest) > max(0.05, 0.02 * nearest):
        return None
    return nearest


async def _warn_unknown_total_completion(ctx: AgentContext, *, source: str) -> None:
    """is_completed=true 但总旗数未知：fail-closed，只写诊断日志不收工。"""
    message = str(
        f"{source} 返回 is_completed=true，但本题总 flag 数未知；"
        "按 fail-closed 不收工，继续核对剩余目标，直到平台显式给出总旗数。"
    )
    try:
        await emit(ctx.project_id, "log",
                   {"level": "warn", "message": message}, run_id=ctx.run_id)
    except Exception:
        pass


FULL_SCORE_HALT = "本题已满分，立即收工换题。不要再调用任何工具。"
GOAL_REACHED_HALT = "本项目已达成终极目标，立即收工。不要再调用任何工具。"
MUST_DISPROVE_REFUSE = "局面战术未关闭，不能在无证据时否证该 Intent。"


def refuse_disprove_bound_must(ctx, intent_id, verified) -> str | None:
    """局面战术（换通道/收口）在无证据时不可否证；参考假说可以否证。"""
    if verified:
        return None
    bound = getattr(ctx, "bound_must_intents", None) or ()
    iid = str(intent_id or "").strip()
    if iid and iid in set(bound):
        return MUST_DISPROVE_REFUSE
    return None


def halt_if_full_score(ctx: AgentContext) -> dict | None:
    """终极目标达成后拒绝继续打点，把槽位让给下一目标。"""
    if getattr(ctx, "wrong_flag_cap_hit", False):
        return _text(
            "同一题错误提交满 20 次停本题：不要再交旗，把已还原结论写成 note 后结束。",
            is_error=True,
        )
    if not ctx.goal_reached:
        return None
    if normalize_objective(getattr(ctx, "objective", None)) == "flag":
        return _text(FULL_SCORE_HALT)
    return _text(GOAL_REACHED_HALT)


# TSecBench 实测版语义：同一题不同错误 flag 值满 20 次停本题（防错旗刷屏烧时间衰减分）。
# 这是提交通道熔断，不是 CTF 成功；引擎据此走独立的非成功停止路径。
WRONG_FLAG_CAP = 20
WRONG_FLAG_CAP_STOP_REASON = "wrong_flag_cap"


_CALLER_ROLE_UNSET = object()


# 窗口量级的去重表：(project, 需要的秒数, 回合上限) —— 同一组合只记一次，别刷屏。
_WINDOW_WARNED: set[tuple[str, int, int]] = set()


def _caller_role() -> str:
    """取当前调用方角色；未进 HTTP 角色上下文的传统直接调用等同于 lead。"""
    try:
        from ..engine.intent_gate import tool_caller_role

        value = tool_caller_role.get(_CALLER_ROLE_UNSET)
        # HTTP/MCP 总会显式 set（包括空串），因此 worker/匿名调用不能走这个兼容分支。
        return "lead" if value is _CALLER_ROLE_UNSET else str(value or "")
    except Exception:
        return ""


async def _note_flag_candidate(ctx, flag: str, source: str = "") -> None:
    """记一条"已捕获待提交"的候选旗（P67-M7）。

    sapper 的做法：captured ≠ submitted，指挥官每轮扫 recorded 旗催交。
    我们把候选旗落到 events（type=flag_candidate），调度器据此对账。
    """
    try:
        from ..events import emit as _emit

        await _emit(ctx.project_id, "flag_candidate", {
            "value": str(flag or "")[:120],
            "source": str(source or "")[:120],
            "ts": time.time(),
        }, run_id=ctx.run_id)
    except Exception:
        pass


async def _tool_output_blob(ctx, *, limit_events: int = 120) -> str:
    """把最近工具输出拼成一个大文本，用于"这个 flag 到底出现过没有"的校验。

    来源：
    - events 里 type=tool_result 的 payload（含 stdout_preview / body / status）
    - workspace/raw/ 下落盘的原始输出（outsum 永远保留，模型可用 raw-xxx.txt 引用）
    """
    parts: list[str] = []
    try:
        from ..db import db as _db

        rows = await_rows = None  # placeholder to keep flake quiet
    except Exception:
        pass
    try:
        from ..db import db as _db

        rows = await _db.fetchall(
            "SELECT payload FROM events WHERE project_id=? AND type='tool_result' "
            "ORDER BY id DESC LIMIT ?",
            (getattr(ctx, "project_id", ""), int(limit_events)),
        )
    except Exception:
        rows = []
    for r in rows or []:
        try:
            p = json.loads(r["payload"] or "{}") if isinstance(r["payload"], str) else (r["payload"] or {})
        except Exception:
            continue
        for k in ("stdout_preview", "stderr_preview", "body", "response", "output", "text"):
            v = p.get(k)
            if isinstance(v, str) and v:
                parts.append(v)
        _hits = p.get("flag_hits")
        if isinstance(_hits, list):
            parts.extend(str(x) for x in _hits if x)
    # 原始输出文件
    try:
        import os as _os
        import glob as _glob

        raw_dir = _os.path.join(str(getattr(ctx, "workspace_dir", "") or ""), "raw")
        # 2026-12-30：原来 `sorted(glob)[-60:]` 是**按文件名（哈希）**取 60 个，
        # 跑久了 raw 文件上百个时，真正刚写下的那个可能根本不在切片里 —— 实测丢过旗。
        # 改成按 mtime 取最近 80 个；大文件读尾部（旗常在输出末尾）。
        files = _glob.glob(_os.path.join(raw_dir, "raw-*.txt"))
        try:
            files.sort(key=lambda p: _os.path.getmtime(p))
        except Exception:
            files.sort()
        for fp in files[-80:]:
            try:
                size = _os.path.getsize(fp)
                with open(fp, "r", encoding="utf-8", errors="replace") as f:
                    if size > 400000:
                        f.seek(max(0, size - 400000))
                        parts.append(f.read())
                    else:
                        parts.append(f.read(400000))
            except Exception:
                continue
    except Exception:
        pass
    return "\n".join(parts)


def _note_flag_seen(ctx, hits, *, where: str = "") -> None:
    """把工具输出里的候选旗记进 `engine/flag_seen`（只存哈希 + 来处，不存原文）。

    对账用：平台记分牌比账本多出几面时，这些"见过但从没交过"的值就是唯一能补的料。
    任何异常都吞掉 —— 记账设施不能反过来弄挂工具。
    """
    try:
        from ..engine import flag_seen

        flag_seen.note(getattr(ctx, "project_id", ""), hits, where=where)
    except Exception:
        pass


_FLAG_LIKE_RE = re.compile(r"[A-Za-z0-9_]{2,16}\{[ -~]{4,200}?\}")


def flag_hits(text: str, limit: int = 40) -> list[str]:
    """从工具输出里挑出"像 flag 的串"。

    为什么要单独的字段（P73）：证据锚/旗闸门只认「工具输出里出现过」，但桥接层
    落 events 时对超长输出会截断；旗在 20KB 之后就可能被截掉，于是真旗被闸门误拒。
    把候选串单独存一份（每条都短），截断就不再影响判定。
    """
    out: list[str] = []
    try:
        for m in _FLAG_LIKE_RE.finditer(str(text or "")):
            s = m.group(0)
            if s not in out:
                out.append(s)
            if len(out) >= int(limit or 40):
                break
    except Exception:
        return []
    return out


async def _evidence_anchored(ctx, evidence: str) -> bool:
    """证据是否能在工具输出里找到（证据锚）。

    rui-ctf-agent：记事实时带上工具返回里的原话（quote），对得上才算"已确认"；
    最近一次返回是失败的却记一条正面结论，只算模型自述。

    我们这里：evidence 里若有一段能在工具输出里 grep 到 → 已验证；
    否则标 unverified（进图但标注），并在返回文本里告诉模型补证据。
    """
    ev = str(evidence or "").strip()
    if not ev:
        return False
    try:
        blob = await _tool_output_blob(ctx)
    except Exception:
        return False
    if not blob:
        return False
    # 取证据里最长的"像代码/输出"的片段（≥12 字）去找
    import re as _re

    frags = [f.strip() for f in _re.split(r"[\n\r]+", ev) if len(f.strip()) >= 12]
    frags.sort(key=len, reverse=True)
    for f in frags[:5]:
        try:
            if f[:200] in blob:
                return True
        except Exception:
            continue
    # 退一步：关键词（去空白后）命中
    key = " ".join(ev.split())
    if len(key) >= 16 and key[:120] in " ".join(blob.split()):
        return True
    return False


async def _flag_appears_in_output(ctx, flag: str) -> bool:
    """旗是否真的出现在工具输出里（只出现在命令入参里、或模型自述的都不算）。

    对齐 rui-ctf-agent 的"旗闸门"：旗由代码在原始输出上扫，模型自述不交。
    """
    f = str(flag or "").strip()
    if not f:
        return False
    try:
        blob = await _tool_output_blob(ctx)
        if f in blob:
            return True
    except Exception:
        return False
    # base64 / hex 形态的旗：解码后再找
    try:
        import base64 as _b64
        import re as _re

        for m in _re.findall(r"[A-Za-z0-9+/=_-]{12,120}", f):
            try:
                pad = m + "=" * (-len(m) % 4)
                dec = _b64.b64decode(pad, validate=False).decode("utf-8", "ignore")
                if dec and dec in blob:
                    return True
            except Exception:
                continue
    except Exception:
        pass
    return False


async def _repeat_command_note(ctx, command: str) -> str:
    """同一命令跑第三次时提醒（rui-ctf-agent：同一条命令跑第三次当场提醒）。

    实测他们的假模型 2.5 分钟把同一条死路记了 17 遍 —— 重复动作是通病。
    这里只做提醒，不拦（拦死会误杀"接近成功的再试一次"）。
    """
    try:
        norm = " ".join(str(command or "").split())[:220]
        if not norm:
            return ""
        hist = getattr(ctx, "_cmd_repeat_hist", None)
        if not isinstance(hist, dict):
            hist = {}
            ctx._cmd_repeat_hist = hist
        n = int(hist.get(norm, 0) or 0) + 1
        hist[norm] = n
        if n < 3:
            return ""
        # 找之前同样的调用
        prev = []
        try:
            from ..db import db as _db

            rows = await _db.fetchall(
                "SELECT payload FROM events WHERE project_id=? AND type='tool' "
                "AND json_extract(payload,'$.tool')='run_cmd' ORDER BY id DESC LIMIT 30",
                (getattr(ctx, "project_id", ""),),
            )
            for r in rows or []:
                try:
                    p = json.loads(r["payload"] or "{}")
                except Exception:
                    continue
                c2 = " ".join(str(p.get("command") or "").split())[:220]
                if c2 == norm:
                    prev.append(c2)
        except Exception:
            pass
        return (
            f"\n【重复提醒】这条命令你已经第 {n} 次执行了（本次之前已执行 {max(0, n - 1)} 次）。"
            "重复同一动作不会带来新信息——换参数/换路径/换认证方式/换工具，"
            "或先想清楚再打；如果确实要再试，说明为什么这次会不同。"
        )
    except Exception:
        return ""


async def _flag_already_rejected(project_id: str, flag: str) -> bool:
    """该值是否已被平台判过错误（运输类 http_error 不算）。"""
    if not project_id or not flag:
        return False
    try:
        rows = await db.fetchall(
            "SELECT payload FROM events WHERE project_id=? AND type='flag' ORDER BY id DESC LIMIT 200",
            (project_id,),
        )
    except Exception:
        return False
    for r in rows or []:
        try:
            p = json.loads(r["payload"] or "{}") if isinstance(r["payload"], str) else (r["payload"] or {})
        except Exception:
            continue
        if str(p.get("value") or "").strip() != flag:
            continue
        if p.get("error"):
            continue
        # rows 已按 id DESC，这里遇到的第一条就是这个值**最新**的判定；
        # 只看它。（旧实现继续往前翻，会把"后来改判成功"的值仍判成错误，
        # 于是同一面旗再也交不上去。）
        return not bool(p.get("correct"))
    return False


async def _count_wrong_flags(project_id: str) -> int:
    """不同错误 flag 值数。错旗只在 events，不落 flags 表；与监督简报统计同源。"""
    if not project_id:
        return 0
    correct_vals: set[str] = set()
    wrong_vals: set[str] = set()
    try:
        rows = await db.fetchall(
            "SELECT payload FROM events WHERE project_id=? AND type='flag' "
            "ORDER BY id DESC LIMIT 80",
            (project_id,),
        )
    except Exception:
        return 0
    for r in rows or []:
        try:
            p = json.loads(r["payload"] or "{}") if isinstance(r["payload"], str) else (r["payload"] or {})
        except Exception:
            continue
        v = str(p.get("value") or "").strip()
        if not v:
            continue
        if bool(p.get("correct")):
            correct_vals.add(v)
            wrong_vals.discard(v)
        elif v not in correct_vals:
            wrong_vals.add(v)
    return len(wrong_vals)


async def _flag_burst_state(project_id: str, at: float, extra_events=()) -> dict:
    """Rebuild the cooldown from durable events; DB failure keeps old behavior."""
    try:
        rows = await db.fetchall(
            "SELECT ts, type, payload FROM events WHERE project_id=? "
            "AND type IN ('flag', 'burst_recovered') ORDER BY id DESC LIMIT 200",
            (project_id,),
        )
    except Exception:
        rows = []
    return evaluate_flag_burst([*(rows or []), *extra_events], now=at)


async def _request_abort(ctx: AgentContext) -> None:
    """稍等让本条工具结果先回到模型，再打断当前会话。"""
    await asyncio.sleep(0.05)
    fn = getattr(ctx, "abort_run", None)
    if callable(fn):
        try:
            await fn()
        except Exception:
            pass


async def request_independent_stop(ctx: AgentContext, reason: str) -> None:
    """按非成功原因停猎；与满分/目标达成的成功语义严格分离。"""
    ctx.stop_reason = str(reason or "").strip()
    await _request_abort(ctx)


async def request_full_score_stop(ctx: AgentContext) -> None:
    """终极目标置位后打断会话；只有真正的成功路径才能调用。"""
    await _request_abort(ctx)


async def _finish_redteam_if_ready(ctx: AgentContext) -> str:
    """命令执行已经落地：agent 测试收工。函数名保留给 report_shell。"""
    if objective_allows_flag(getattr(ctx, "objective", None)):
        return ""
    ctx.goal_reached = True
    return "已证实命令执行，本猎收工。"


def _primary_host(ctx: AgentContext) -> str:
    """项目主目标主机名（第一台立足点默认归属它；用于区分是否踏上新主机）。"""
    p = ctx.project or {}
    t = _norm_host(p.get("target") or "")
    if t:
        return t
    return ""


def _host_already_authorized(ctx: AgentContext, host: str) -> bool:
    """是否已是授权身份（主目标或 Scope 显式成员），不是新冒出来的内网机。"""
    h = _norm_host(host)
    if not h:
        return True
    if h == _primary_host(ctx):
        return True
    try:
        if ctx.scope._explicit_member(h):
            return True
    except Exception:
        pass
    return False


def _attacker_identity_reason(host: str) -> str | None:
    """本机网卡 / 物机网关 / 回环：禁止当目标、立足点或内网资产。"""
    h = _norm_host(host)
    if not h:
        return None
    try:
        from ..scope import is_attacker_identity, is_loopback
        if is_loopback(h):
            return f"host={h} 是回环，不能作为立足点。"
        if is_attacker_identity(h):
            return f"host={h} 是本机网卡或物机网关，不能作为立足点。"
    except Exception:
        pass
    return None


_LIVE_ID_RE = re.compile(
    r"(?m)^uid=(\d+)\(([^)]+)\)[ \t]+gid=(\d+)\(([^)]*)\)"
)


def _local_unix_identity() -> tuple[str, str]:
    uid = str(os.getuid())
    name = ""
    try:
        import pwd
        name = (pwd.getpwuid(os.getuid()).pw_name or "").lower()
    except Exception:
        name = (os.environ.get("USER") or os.environ.get("LOGNAME") or "").lower()
    return uid, name


def live_exec_user(blob: str) -> str | None:
    """工具输出里的远程 POSIX `id` 回显。必须行首 uid= 且带 gid=，排除本机身份。"""
    if not blob:
        return None
    local_uid, local_name = _local_unix_identity()
    for m in _LIVE_ID_RE.finditer(blob):
        uid, name = m.group(1), m.group(2)
        if uid == local_uid and name.lower() == local_name:
            continue
        return name
    return None


async def project_has_landed_shell(project_id: str) -> bool:
    if not project_id:
        return False
    row = await db.fetchone(
        """SELECT 1 FROM nodes WHERE project_id=? AND type IN ('foothold','goal')
              AND (
                IFNULL(is_rce,0)=1
                OR IFNULL(key,'') LIKE 'goal:shell%'
                OR IFNULL(key,'') LIKE 'foothold:shell%'
              ) LIMIT 1""",
        (project_id,),
    )
    return bool(row)


def _explicit_relay_spec(args: dict | None) -> dict:
    """收集调用方显式 relay 字段；普通 reconnect/evidence URL 不参与猜模板。"""
    values = args if isinstance(args, dict) else {}
    raw = values.get("relay_channel")
    spec = dict(raw) if isinstance(raw, dict) else {}
    aliases = {
        "template": ("channel_template", "relay_template"),
        "kind": ("channel_kind", "relay_kind"),
        "node_key": ("relay_node_key",),
        "command_param": ("command_param", "relay_command_param"),
        "outer_method": ("outer_method", "relay_outer_method"),
        "host": ("relay_host",),
    }
    for dest, names in aliases.items():
        if spec.get(dest):
            continue
        for name in names:
            if values.get(name) not in (None, ""):
                spec[dest] = values.get(name)
                break
    if "echo" not in spec and values.get("channel_echo") is not None:
        spec["echo"] = _truthy(values.get("channel_echo"))
    proof_url = str(values.get("proof_url") or "").strip()
    if not spec.get("template") and "{P}" in proof_url:
        # proof_url 只有带明确占位符时才是机器可复用模板；普通 URL 不猜。
        spec["template"] = proof_url
    return spec


async def _register_controlled_channel(
    ctx: AgentContext, *, node_key: str, current_host: str,
    kind: str, spec: dict, source: str,
) -> str:
    """把显式 RCE/webshell 模板落图；失败只警告，不否定已有访问。"""
    if not spec:
        return ""
    if spec.get("_error"):
        note = f"⚠ relay 通道未登记[bad_channel]：{spec['_error']}"
        await emit(ctx.project_id, "relay_channel", {
            "registered": False, "code": "bad_channel", "source": source,
            "node_key": node_key, "error": spec["_error"],
        }, run_id=ctx.run_id)
        return note
    from ..relay import registration_candidate

    try:
        graph = await gstore.get_graph(ctx.project_id)
    except Exception as exc:
        return f"⚠ relay 通道未登记[graph_error]：读取攻击图失败 {type(exc).__name__}；已有访问不受影响"
    candidate = registration_candidate(
        graph, node_key=str(spec.get("node_key") or node_key),
        current_host=str(spec.get("host") or current_host), scope=ctx.scope,
        kind=str(spec.get("kind") or kind), template=str(spec.get("template") or ""),
        command_param=str(spec.get("command_param") or ""),
        outer_method=str(spec.get("outer_method") or ""),
        echo=_truthy(spec.get("echo", True)), source=source,
    )
    payload = {
        "registered": bool(candidate.get("registered")), "ok": bool(candidate.get("ok")),
        "code": candidate.get("code"), "source": source,
        "node_key": candidate.get("node_key") or node_key,
        "host": str(spec.get("host") or current_host),
        "template": str(spec.get("template") or "")[:1000],
        "error": "" if candidate.get("ok") else candidate.get("message"),
    }
    await emit(ctx.project_id, "relay_channel", payload, run_id=ctx.run_id)
    if not candidate.get("ok"):
        return (
            f"⚠ relay 通道未登记[{candidate.get('code') or 'registration_error'}]："
            f"{candidate.get('message')}；已有 RCE/webshell 访问不受影响"
        )
    if candidate.get("registered"):
        stored = await gstore.set_node_channel(
            ctx.project_id, str(candidate.get("node_key") or node_key), candidate["channel"],
        )
        if not stored:
            return "⚠ relay 通道校验通过但写图失败；已有访问不受影响，请核对节点 key"
        return f"✅ {candidate.get('message')}"
    return f"ℹ {candidate.get('message')}"


async def _land_shell(
    ctx: AgentContext,
    *,
    access: str,
    evidence: str,
    host: str = "",
    node_key: str = "",
    channel: str = "",
    reconnect: str = "",
    channel_spec: dict | None = None,
    proof_canary: str = "",
    proof_url: str = "",
    proof_detail: str = "",
) -> dict:
    """report_shell 与工具输出自动落图共用。"""
    ctx.shell_evidence = evidence or ""
    ctx.shell_access = access or ""
    is_goal = not objective_allows_flag(getattr(ctx, "objective", None))
    primary = _primary_host(ctx)
    host = _norm_host(host or "") or primary
    from ..config import settings
    from ..scope import is_internal_tld, is_loopback, is_platform_endpoint, is_private, is_single_label, local_self_hosts
    blocked = _attacker_identity_reason(host)
    if blocked:
        return _text(f"拒绝：{blocked}", is_error=True)
    if host and is_platform_endpoint(
        host, int(settings.port),
        self_hosts=local_self_hosts(),
        self_ports={int(settings.port), int(settings.frontend_port)},
    ):
        return _text(f"拒绝：host={host} 为本机控制台，不能作为立足点。", is_error=True)
    ctx.active_host = host
    is_new_host = bool(host) and not _host_already_authorized(ctx, host)
    if is_new_host and (
        is_private(host) or is_single_label(host) or is_internal_tld(host)
    ) and not is_loopback(host):
        if not await gstore.has_verified_internal_vantage(ctx.project_id):
            return _text(
                "⛔ 拒绝凭空登记内网主机：尚未在授权目标中拿到立足点"
                "（verified shell 或已核实 SSRF）。"
                "从攻击机扫到的邻居/物机不是目标内网。",
                is_error=True,
            )
    base_key = "goal:shell" if is_goal else "foothold:shell"
    gkey = f"{base_key}@{host}" if is_new_host else base_key

    tags = (["getshell", "rce"] if is_goal else ["foothold", "rce"])
    if host:
        tags.append(f"host:{host}")
    if is_new_host and not objective_is_src(ctx.objective):
        tags += ["lateral", "pivot"]

    title_host = f" @ {host}" if is_new_host else ""
    await gstore.upsert_node(
        ctx.project_id,
        NodeIn(key=gkey,
               type="goal" if is_goal else "foothold",
               title=(f"GETSHELL ({ctx.shell_access or 'access'}){title_host}" if is_goal
                      else f"立足点 shell ({ctx.shell_access or 'access'}){title_host}"),
               detail=ctx.shell_evidence, severity="critical", is_rce=True,
               tags=tags),
        run_id=ctx.run_id,
    )
    ctx._relay_node_key = gkey
    ctx._relay_channel_kind = str(channel or "")
    try:
        registration_note = await _register_controlled_channel(
            ctx, node_key=gkey, current_host=host, kind=channel,
            spec=channel_spec or {}, source="report_shell",
        )
    except Exception as exc:
        registration_note = (
            f"⚠ relay 通道登记异常[{type(exc).__name__}]，已 fail-closed；"
            "已有 RCE/webshell 访问不受影响"
        )
    if (not is_new_host) and node_key:
        await gstore.add_edge(
            ctx.project_id,
            EdgeIn(**{"from": node_key, "to": gkey}, relation="ESCALATES_TO",
                   weight=1.0, rationale="getshell"),
            run_id=ctx.run_id,
        )

    await gstore.add_finding(
        ctx.project_id,
        FindingIn(
            node_key=gkey,
            severity="critical",
            category="rce",
            title=(f"GETSHELL ({ctx.shell_access or 'access'}){title_host}" if is_goal
                   else f"立足点 shell ({ctx.shell_access or 'access'}){title_host}"),
            description="命令执行立足点",
            evidence=ctx.shell_evidence,
            proof_type="write_txt",
            proof_canary=proof_canary or None,
            proof_url=proof_url or None,
            proof_detail=proof_detail or ctx.shell_evidence,
        ),
        run_id=ctx.run_id,
    )

    _append_shell_asset(ctx, host=host or "target", access=ctx.shell_access,
                        evidence=ctx.shell_evidence, channel=channel,
                        reconnect=reconnect)
    ctx.postex_phase = "active"
    await emit(ctx.project_id, "shell",
               {"access": ctx.shell_access, "evidence": ctx.shell_evidence[:2000],
                "node_key": gkey, "host": host,
                "proof_canary": proof_canary, "proof_url": proof_url},
               run_id=ctx.run_id)
    await _maybe_emit_lateral(ctx)
    _schedule_milestone(ctx, "getshell", title=f"GETSHELL {ctx.shell_access or ''}".strip(),
                        category="rce", node_key=gkey,
                        evidence=(ctx.shell_evidence or "")[:400])

    if is_goal:
        extra = await _finish_redteam_if_ready(ctx)
        if ctx.goal_reached:
            await persist_milestone(
                ctx, "getshell",
                title=f"GETSHELL {ctx.shell_access or ''}".strip(),
                category="rce", node_key=gkey,
                evidence=(ctx.shell_evidence or "")[:400],
            )
            try:
                asyncio.get_running_loop().create_task(request_full_score_stop(ctx))
            except Exception:
                pass
            return _text(f"✅ GETSHELL 已达成。{extra}" + (f"\n{registration_note}" if registration_note else ""))
    tail = ("5) flag 赛道：用当前权限继续定位并 report_flag；未齐正确 flag 必须继续，齐了立即收工。\n"
            if objective_allows_flag(ctx.objective)
            else "5) 红队：report_shell 成功即收工。\n")
    return _text(
        "✅ 已记录立足点(shell)。下一步请：\n"
        "1) 委派 privesc 做本机提权（提权成边 ESCALATES_TO）；\n"
        "2) 从跳板看见的内网主机用 report_pivot_capability 扩进 Scope，再委派 lateral；"
        "踏上新主机时 report_shell 必填 host；\n"
        "3) 出现域控/LDAP/Kerberos/Windows 凭证线索则继续横向；\n"
        + tail +
        "凭证/会话已落盘 workspace/shells.json 与 post-exploit/creds_*.json，委派时让子代理先读它们。"
        + (f"\n{registration_note}" if registration_note else "")
    )


async def maybe_autoland_shell(ctx: AgentContext, blob: str) -> str | None:
    """run_cmd / http_request 输出已是远程 id 回显时落图，不等口头确认。"""
    if not ctx or not getattr(ctx, "project_id", None):
        return None
    if getattr(ctx, "shell_evidence", None):
        return None
    user = live_exec_user(blob)
    if not user:
        return None
    try:
        if await project_has_landed_shell(ctx.project_id):
            return None
    except Exception:
        return None
    evidence = (blob or "").strip()
    if len(evidence) > 1500:
        evidence = evidence[:1500]
    try:
        await _land_shell(
            ctx, access=user, evidence=evidence,
            host=_primary_host(ctx) or "", channel="detected-id",
        )
    except Exception:
        return None
    return user


async def maybe_absorb_intranet(
    ctx: AgentContext,
    *,
    command: str = "",
    url: str = "",
    data: str = "",
    output: str = "",
) -> str:
    """经已验证跳板观测到的内网主机自动扩进 Scope。泄露正文不会在没有通道时扩容。"""
    from urllib.parse import urlparse as _urlparse
    from ..engine.intranet_reach import (
        KIND_SSRF,
        entry_hosts,
        hosts_from_capability_observation,
        infer_pivot_mechanism,
        is_entry_identity,
        is_ssrf_canary_host,
        precondition_kinds,
    )
    from ..scope_pivot import persist_scope, try_expand_scope

    graph = await gstore.get_graph(ctx.project_id)
    kinds = precondition_kinds(graph)
    if not kinds:
        return ""
    # SRC 只跟红队对齐 SSRF 跳板扩网；socks/shell 横向仍不自动入库。
    if objective_is_src(ctx.objective) and KIND_SSRF not in kinds:
        return ""
    primary = _primary_host(ctx)
    own = {str(a).split(":")[0] for a in (getattr(ctx, "own_addrs", None) or set()) if a}
    scoped = ctx.scope
    targeted_entry = False
    if url:
        h = (_urlparse(url).hostname or "").split(":")[0]
        if is_entry_identity(h, primary=primary, own_hosts=own, scope=scoped):
            targeted_entry = True
    if command:
        try:
            from ..exec.guard import extract_hosts
            cmd_hosts = extract_hosts(command) or []
        except Exception:
            cmd_hosts = []
        if any(is_entry_identity(x, primary=primary, own_hosts=own, scope=scoped) for x in cmd_hosts):
            targeted_entry = True
        elif any(e and e in command for e in entry_hosts(scoped, primary=primary, own_hosts=own)):
            targeted_entry = True
    if not targeted_entry:
        return ""
    found = hosts_from_capability_observation(
        url=url, data=data, command=command, output=output,
    )
    from ..engine.intranet_reach import clue_hosts_from_observation
    clues = clue_hosts_from_observation(command=command, output=output)
    if not found and not clues:
        return ""
    from_host = primary or next(iter(entry_hosts(scoped, primary=primary, own_hosts=own)), "")
    if not from_host:
        return ""
    mech = infer_pivot_mechanism(kinds)
    peers = set(getattr(ctx, "peer_hosts", None) or [])
    grew = False
    src = ""
    try:
        src = await gstore.find_pivot_vuln(ctx.project_id, from_host, mech)
    except Exception:
        src = ""
    for h in found:
        if is_ssrf_canary_host(h):
            continue
        if is_entry_identity(h, primary=primary, own_hosts=own, scope=scoped):
            continue
        if h in peers:
            continue
        try:
            res = await try_expand_scope(
                ctx.project_id, ctx.scope,
                from_host=from_host, to_host=h,
                mechanism=mech, evidence=output or data or "",
                verified=True, run_id=ctx.run_id, gstore=gstore,
            )
        except Exception:
            continue
        if not (res.get("expanded") or res.get("reason") == "already_in_scope"):
            continue
        if res.get("expanded"):
            grew = True
        try:
            asset_key = await gstore.ensure_host_target(
                ctx.project_id, h, title=f"内网主机 {h}", run_id=ctx.run_id,
                live=True,
            )
        except Exception:
            asset_key = ""
        if src and asset_key and src != asset_key:
            rel = "PIVOTS_TO" if mech == "shell_reachable" else "LEADS_TO"
            try:
                await gstore.add_edge(
                    ctx.project_id,
                    EdgeIn(**{"from": src, "to": asset_key}, relation=rel,
                           weight=0.9,
                           rationale=f"pivot_capability {mech}: via verified capability"),
                    run_id=ctx.run_id,
                )
            except Exception:
                pass
    for h in clues:
        if h in found:
            continue
        if is_entry_identity(h, primary=primary, own_hosts=own, scope=scoped):
            continue
        if h in peers:
            continue
        try:
            await gstore.ensure_host_target(
                ctx.project_id, h, title=f"内网线索 {h}", run_id=ctx.run_id,
                live=False,
            )
        except Exception:
            pass
    if grew or found or clues:
        if grew:
            await persist_scope(ctx.project_id, ctx.scope)
            try:
                await ctx.refresh_intranet_gate()
            except Exception:
                pass
        try:
            await gstore.refresh_derived_intents(ctx.project_id, run_id=ctx.run_id)
        except Exception:
            pass
        try:
            return await gstore.nudge_hop_auth_frontier(
                ctx.project_id, run_id=ctx.run_id,
            ) or ""
        except Exception:
            return ""
    return ""


def _append_shell_asset(ctx: AgentContext, *, host: str, access: str, evidence: str,
                        channel: str = "", reconnect: str = "") -> None:
    """把会话落进 workspace/shells.json（可复连资产；子代理委派时读它拿上下文）。"""
    path = os.path.join(ctx.workspace_dir, "shells.json")
    try:
        data = []
        if os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                data = json.load(f) or []
        if not isinstance(data, list):
            data = []
        entry = {
            "host": host, "access": access, "channel": channel,
            "reconnect": reconnect, "evidence": (evidence or "")[:800], "ts": time.time(),
        }
        for i, e in enumerate(data):
            if e.get("host") == host and e.get("access") == access:
                data[i] = entry
                break
        else:
            data.append(entry)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
    except Exception:
        pass


def _write_creds_asset(ctx: AgentContext, *, host: str, title: str, detail: str) -> None:
    """凭证落盘 workspace/post-exploit/creds_<host>.json，供提权/横向复用。"""
    try:
        d = os.path.join(ctx.workspace_dir, "post-exploit")
        os.makedirs(d, exist_ok=True)
        safe = re.sub(r"[^a-zA-Z0-9._-]", "_", host or "unknown") or "unknown"
        path = os.path.join(d, f"creds_{safe}.json")
        data = []
        if os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                data = json.load(f) or []
        if not isinstance(data, list):
            data = []
        data.append({"title": title, "detail": (detail or "")[:1000], "ts": time.time()})
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
    except Exception:
        pass


def _ledger_append(
    ctx: AgentContext,
    *,
    kind: str,
    fact: str,
    evidence: str = "",
) -> None:
    """往共享事实台账（FINDINGS.md）追加一条。

    2026-11-18 新增。此前台账只有读方（prompts.findings_digest）没有写方，
    线上工作区的 FINDINGS.md 恒为空模板 —— 「禁止重新验证已确认事实」这条
    纪律等于没有。写失败一律吞掉：台账是辅助设施，不能影响主流程。
    """
    try:
        ws = getattr(ctx, "workspace_dir", None)
        if not ws:
            return
        append_finding(ws, kind=kind, fact=fact, evidence=evidence)
    except Exception:
        pass


_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def _primary_port(ctx: AgentContext) -> int | None:
    p = getattr(ctx, "primary_port", None)
    if p:
        try:
            return int(p)
        except (TypeError, ValueError):
            pass
    ports = (ctx.project or {}).get("ports") or []
    if ports:
        try:
            return int(ports[0])
        except (TypeError, ValueError, IndexError):
            return None
    return None


def _oos_hint(hosts: list[str]) -> str:
    for h in hosts:
        name = _norm_host(str(h or "").split(":")[0])
        if name and not _IP_RE.match(name):
            return public_out_of_scope_hint()
    return private_out_of_scope_hint()


def _out_of_scope_hosts(ctx: AgentContext, *texts: str) -> list[str]:
    """当前入口以外的私网 IP，以及作业对象注册域以外的公网 FQDN，视为越界。

    网段标识（末段为 0）不当主机。节点检查应只传 key/host 标签，避免 init.sql 诱饵 IP 拦掉已扩容资产。
    """
    blob = " ".join(str(t or "") for t in texts)
    primary = _primary_host(ctx)
    peers = set(getattr(ctx, "peer_hosts", None) or [])
    out: list[str] = []
    for h in _IPV4_RE.findall(blob):
        if h.endswith(".0"):
            continue
        why = unauthorized_private_host(h, ctx.scope, primary=primary, peers=peers,
                                       own_hosts={
                                           str(a).split(":")[0]
                                           for a in (getattr(ctx, "own_addrs", None) or set()) if a
                                       })
        if not why or h in out:
            continue
        # 邻题入口仍拦；已扩容内网的同网同胞允许写图，本机直连仍由守卫拦截。
        if "其它题目入口" not in why:
            try:
                from ..scope import same_pivot_lan
                if same_pivot_lan(h, ctx.scope):
                    continue
            except Exception:
                pass
        out.append(h)
    for h in public_hosts_in_text(blob):
        if h in out:
            continue
        why = unauthorized_public_host(h, ctx.scope, primary=primary)
        if why:
            out.append(h)
    return out


_HOSTPORT_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3}):(\d{2,5})\b")
_SVC_PORT_RE = re.compile(r"(?:svc:|port:)(\d{2,5})", re.I)
_HOST_TAG_RE = re.compile(r"host:(\d{1,3}(?:\.\d{1,3}){3})", re.I)


_404_HINT_AT = 8


def _note_http404(ctx: AgentContext, url: str, status) -> str:
    """记录 404 连击并按需返回提示（P37-4）。

    实测 g-23：370 次请求里 **196 次 404（53%）**，全在盲猜目录。
    这里做「同 host 连续 404 计数」，到阈值就给一句把人拉回已知入口的话；
    任何 2xx/3xx 立刻清零。
    """
    try:
        from urllib.parse import urlparse

        host = (urlparse(str(url or "")).hostname or "").lower()
        if not host:
            return ""
        book = getattr(ctx, "_http404_book", None)
        if not isinstance(book, dict):
            book = {}
            ctx._http404_book = book
        try:
            code = int(status or 0)
        except (TypeError, ValueError):
            code = 0
        if 200 <= code < 400:
            book.pop(host, None)
            return ""
        if code != 404:
            return ""
        n = int(book.get(host, 0) or 0) + 1
        book[host] = n
        if n >= _404_HINT_AT and n % _404_HINT_AT == 0:
            return (
                f"\n【目录枚举低产】{host} 已连续 {n} 次 404。继续猜路径的期望收益很低："
                "回到已知入口/参数面，或先用 webprobe 做一次形状画像再决定下一跳。"
            )
    except Exception:
        pass
    return ""


_SESSION_STATUS_RE = re.compile(r"HTTP/(?:\d(?:\.\d)?)\s+(\d{3})\b")


def _status_from_session_output(text: str) -> int:
    """从会话输出里抠最后一个 HTTP 状态码（`nc`/`curl -i` 在会话里跑时很常见）。

    取**最后一个**，因为一次 `send` 可能带着前几发的回显；状态码 0 表示没看出来。
    """
    hits = _SESSION_STATUS_RE.findall(str(text or "")[-8000:])
    try:
        return int(hits[-1]) if hits else 0
    except (TypeError, ValueError):
        return 0


def _session_engine_notes(ctx: AgentContext, args: dict, res: dict) -> str:
    """给 `interactive_session` 的返回挂三条引擎提示（run_cmd / http_request 已有同样的三条）。

    webshell、`ssh`/`nc` 拿到的 shell、会话里跑的 `curl`，都要和一次性命令走同一批判据 ——
    否则同一个动作换个通道就整条机制失效（2026-12-24 之前就是这样漏的）。
    只读返回文本，不碰会话状态；任何异常都吞掉（提示永远不能把工具弄挂）。
    """
    try:
        parts = res.get("content") or []
        body = "".join(str(p.get("text") or "") for p in parts if isinstance(p, dict))
    except Exception:
        return ""
    if not body:
        return ""
    try:
        blob = " ".join(str((args or {}).get(k) or "") for k in ("command", "data")).strip()
    except Exception:
        blob = ""
    try:
        from ..engine import oob_first as _ob

        host = _ob.host_of(blob) or _ob.host_of(body)
    except Exception:
        host = ""
    status = _status_from_session_output(body)
    notes: list[str] = []
    try:
        from ..engine import foothold_view as _fv

        note = _fv.observe(ctx.project_id, text=body, command=blob)
        if note:
            notes.append(_tool_hint(ctx, "foothold-view", note))
    except Exception:
        pass
    try:
        from ..engine import oob_first as _ob2

        note = _ob2.observe(ctx.project_id, host=host, status=status, text=body, command=blob)
        if note:
            notes.append(_tool_hint(ctx, "oob-first", note))
    except Exception:
        pass
    try:
        from ..engine import token_enum as _te

        note = _te.observe(ctx.project_id, host=host, status=status, text=body, command=blob)
        if note:
            notes.append(_tool_hint(ctx, "token-enum", note))
    except Exception:
        pass
    return "".join("\n" + n for n in notes if n)


async def _refresh_entry_guards(ctx: AgentContext) -> None:
    """守卫用的「本题入口」快照必须最新（P37-3）。

    实测 g-24（2026-11-26）：续跑起了新容器 `10.0.179.139:9999`，但
    `ctx.project` / `ctx.own_addrs` 还是旧地址（`137:9999`、`136:9999`），
    于是守卫把**本题真入口**判成「其它题目入口」，首回合连拦 3 次。

    这里按 5s 节流重读项目配置，刷新 `own_addrs` 与主入口端口
    （端口跟 `benchmark.entry_focus` 走，与 P36-1 同源）。
    """
    import time as _t

    now = _t.monotonic()
    if now - float(getattr(ctx, "_entry_guards_ts", 0) or 0) < 5.0:
        return
    ctx._entry_guards_ts = now
    try:
        from ..projects import get_project as _gp

        proj = await _gp(ctx.project_id)
        if not proj:
            return
        ctx.project = proj
        try:
            from ..entry_fingerprint import project_entry_addrs

            own = {str(a).strip().lower() for a in (project_entry_addrs(proj) or []) if a}
            if own:
                ctx.own_addrs = own
        except Exception:
            pass
        try:
            bm = ((proj.get("config") or {}).get("benchmark") or {})
            focus = str(bm.get("entry_focus") or "").strip()
            if ":" in focus:
                fp = int(focus.rsplit(":", 1)[-1])
                if 1 <= fp <= 65535:
                    ctx.primary_port = fp
        except Exception:
            pass
    except Exception:
        pass


def _ws_guard(workspace_dir: str, raw: str) -> tuple[object, str]:
    """把路径解析到题目工作区内；越界返回 (None, 原因)。（P37-2，可单测）"""
    import os as _os
    from pathlib import Path as _P

    if not str(workspace_dir or "").strip():
        return None, "工作区路径为空"
    ws = _os.path.abspath(str(workspace_dir))
    p = str(raw or "").strip()
    if not p:
        return None, "path 为空"
    cand = p if _os.path.isabs(p) else _os.path.join(ws, p)
    # P45-3：outsum 落盘文件支持短引用（`raw-1a2b3c4d.txt`），
    # 让模型回读时不用抄一长串绝对路径（少抄一次 = 少一次幻觉）。
    if not _os.path.isabs(p) and _os.sep not in p and "/" not in p:
        if p.startswith("raw-"):
            cand = _os.path.join(ws, "raw", p)
    cand = _os.path.abspath(cand)
    if not (cand == ws or cand.startswith(ws + _os.sep)):
        return None, f"路径越界：只允许本题工作区 {ws} 内的文件"
    return _P(cand), ""


def _out_of_scope_endpoints(ctx: AgentContext, *texts: str) -> list[str]:
    """邻题 host:port，含同 IP 上其它 unique_code 的端口。"""
    blob = " ".join(str(t or "") for t in texts)
    primary = _primary_host(ctx)
    primary_port = _primary_port(ctx)
    peers = set(getattr(ctx, "peer_hosts", None) or [])
    addrs = set(getattr(ctx, "peer_addrs", None) or [])
    hits: list[str] = []
    seen: set[str] = set()
    pairs: list[tuple[str, int | None]] = []
    for m in _HOSTPORT_RE.finditer(blob):
        pairs.append((m.group(1), int(m.group(2))))
    tag_hosts = _HOST_TAG_RE.findall(blob)
    hosts = tag_hosts or ([primary] if primary else [])
    ports = [int(x) for x in _SVC_PORT_RE.findall(blob)]
    # `hosts × ports` 只有在**只有一个主机**时才成立（那时端口确定属于它）。
    # 多机题（HostTrio）一个节点常同时带几个 `host:` 标签，乘出来会凭空造出
    # 「邻题 host + 本题端口」这种不存在的端点，把本题合法节点判成越界。
    if ports and len(hosts) == 1:
        for p in ports:
            pairs.append((hosts[0], p))
    for h, p in pairs:
        why = unauthorized_peer_endpoint(
            h, p, primary=primary, primary_port=primary_port,
            peer_addrs=addrs, peers=peers,
            own_addrs=set(getattr(ctx, "own_addrs", None) or []),
        )
        if why and why not in seen:
            seen.add(why)
            hits.append(why)
    # 不做「主机无关的端口标记」兜底（`svc:8080` 这种写法）。
    # 2026-12-09 实测：一轮 5 条越界拦截里 4 条都是它造成的 —— 本题节点 key 里
    # 有 `svc:8080`，而任何邻题占着 `:8080`，就把本题合法节点判成越界并拒写。
    # 端口标记本来是用来查「方案文本引用邻题」的，这里做节点身份判定时主机是已知的，
    # 上面两轮精确配对已经够了；真正的执行拦截在 guard/scope 层，不靠这段。
    return hits


async def _touch_http_service(ctx: AgentContext, url: str, res: dict | None) -> None:
    """首次探测到可达 HTTP 时落 service 节点；后续响应刷新活体表面标签。"""
    if not ctx.project_id or not url or not isinstance(res, dict):
        return
    if res.get("blocked") or (res.get("error") and res.get("status") is None
                              and not res.get("desktop") and not res.get("mobile")):
        return
    try:
        parsed = urlparse(url)
        host = _norm_host(parsed.hostname or "")
        if not host:
            return
        if _out_of_scope_hosts(ctx, host) or _out_of_scope_endpoints(ctx, url) or _platform_graph_pollution(host, url):
            return
        from ..db import _loads
        from ..entry_fingerprint import (
            merge_surface_tags,
            surfaces_from_http_result,
            tech_stack_tags,
        )
        payload = dict(res)
        payload.setdefault("url", url)
        surf = surfaces_from_http_result(payload)
        # 技术栈标签单独抽（2026-12-11）：`surfaces_*` 只出能力面，
        # 导致 svc 节点长期没有 apache/php/tomcat 这类标签，M9 同族派卡饿死。
        # 注意**不并进 ctx.entry_surface**：那个字段参与焦点入口挑选，别污染。
        tech = tech_stack_tags(payload)
        if surf:
            ctx.entry_surface = merge_surface_tags(list(ctx.entry_surface or []), surf)
        scheme = (parsed.scheme or "http").lower()
        port = parsed.port or (443 if scheme == "https" else 80)
        primary = _primary_host(ctx)
        key = f"svc:{port}/http" if (not primary or host == primary) else f"svc:{port}/http@{host}"
        row = await db.fetchone(
            "SELECT * FROM nodes WHERE project_id=? AND key=?", (ctx.project_id, key),
        )
        headers = res.get("headers") or (res.get("desktop") or {}).get("headers") or {}
        server = ""
        if isinstance(headers, dict):
            server = str(headers.get("server") or headers.get("Server") or "")[:80]
        status = res.get("status")
        if status is None:
            status = (res.get("desktop") or {}).get("status")
        title = server or f"HTTP {port}"
        tags = ["http", f"port:{port}", f"host:{host}", "auto"]
        try:
            from ..objective import REDTEAM, SRC, normalize_objective
            if normalize_objective(ctx.objective) in (REDTEAM, SRC):
                tags.append("tier:app")
        except Exception:
            pass
        old_tags: list = []
        if row:
            loaded = _loads(row["tags"]) if row["tags"] else []
            if isinstance(loaded, list):
                old_tags = [str(t) for t in loaded if t]
        merged: list[str] = []
        seen: set[str] = set()
        for t in list(old_tags) + tags + list(surf or []) + list(tech or []):
            name = str(t or "").strip()
            if not name or name in seen:
                continue
            seen.add(name)
            merged.append(name)
        tags_unchanged = bool(row and set(merged) <= set(old_tags))
        if not tags_unchanged:
            detail = f"auto from http_request {url} status={status}"
            ntype = "service"
            sev = "info"
            if row:
                title = str(row["title"] or title)
                ntype = str(row["type"] or "service")
                sev = str(row["severity"] or "info")
                raw_detail = row["detail"]
                if raw_detail:
                    loaded_d = _loads(raw_detail) if isinstance(raw_detail, str) else raw_detail
                    detail = loaded_d if loaded_d not in (None, "") else detail
                if surf:
                    extra = "表面=" + ",".join(surf)
                    if isinstance(detail, str) and extra not in detail:
                        detail = detail + " " + extra
            await gstore.upsert_node(
                ctx.project_id,
                NodeIn(
                    key=key, type=ntype, title=title,
                    detail=detail, severity=sev, tags=merged,
                ),
                run_id=ctx.run_id,
            )
        await _upsert_http_path_node(
            ctx, url=url, host=host, port=port, svc_key=key, status=status,
        )
    except Exception:
        pass


_PROTECTED_AUTO_TYPES = {"vuln", "foothold", "credential", "goal", "honeypot", "target"}


async def _upsert_http_path_node(
    ctx: AgentContext, *, url: str, host: str, port: int, svc_key: str, status,
) -> None:
    """非根路径的活体 HTTP 落 info/danger，并挂到对应 service。"""
    from .http_graph_land import classify_http_path_node, http_path_node_key

    parsed = urlparse(url)
    spec = classify_http_path_node(path=parsed.path or "/", status=status)
    if not spec:
        return
    ntype, title, sev = spec
    pkey = http_path_node_key(host=host, port=port, path=parsed.path or "/")
    row = await db.fetchone(
        "SELECT * FROM nodes WHERE project_id=? AND key=?", (ctx.project_id, pkey),
    )
    if row:
        old_type = str(row["type"] or "")
        if old_type in _PROTECTED_AUTO_TYPES:
            return
        if not (ntype == "danger" and old_type == "info"):
            return
        title = str(row["title"] or title)
    await gstore.upsert_node(
        ctx.project_id,
        NodeIn(
            key=pkey, type=ntype, title=title,
            detail=f"auto from {url} status={status}",
            severity=sev,
            tags=["http", "path", "auto", f"host:{host}"],
        ),
        run_id=ctx.run_id,
    )
    await gstore.add_edge(
        ctx.project_id,
        EdgeIn(
            src=svc_key, dst=pkey, relation="LEADS_TO",
            rationale="http live path",
        ),
        run_id=ctx.run_id,
    )


def _schedule_touch_http(ctx: AgentContext, url: str, res: dict | None) -> None:
    try:
        asyncio.get_running_loop().create_task(_touch_http_service(ctx, url, res))
    except Exception:
        pass


def _is_self_endpoint(url: str) -> bool:
    """本机控制台自己的地址不该被当成目标记进 http_exchanges / 攻击图。"""
    try:
        from urllib.parse import urlparse

        from ..config import settings

        u = urlparse(str(url or ""))
        host = (u.hostname or "").lower()
        port = u.port or (443 if u.scheme == "https" else 80)
        ports = {
            int(getattr(settings, "port", 0) or 0),
            int(getattr(settings, "frontend_port", 0) or 0),
        }
        if port in ports and host in ("127.0.0.1", "localhost", "::1", "0.0.0.0", ""):
            return True
    except Exception:
        pass
    return False


def _platform_graph_pollution(*texts: str) -> str | None:
    blob = " ".join(str(t or "") for t in texts)
    if not blob.strip():
        return None
    try:
        from ..config import settings
        from ..scope import is_platform_endpoint, local_self_hosts
        ports = {int(settings.port), int(settings.frontend_port)}
        hosts = local_self_hosts()
        for ip in _IPV4_RE.findall(blob):
            if is_platform_endpoint(ip, None, self_hosts=hosts, self_ports=ports):
                return f"不要把本机控制台 {ip} 写入攻击图"
            if is_platform_endpoint(ip, int(settings.port), self_hosts=hosts, self_ports=ports):
                return f"不要把本机控制台 {ip} 写入攻击图"
    except Exception:
        pass
    return None


async def _maybe_emit_lateral(ctx: AgentContext) -> None:
    """检测到内网横向（PIVOTS_TO 边 / 第二台主机 foothold）时，播一次 lateral 事件点亮 UI。"""
    try:
        st = await gstore.get_stats(ctx.project_id)
    except Exception:
        return
    if st.get("lateral_active") and not ctx.lateral_emitted:
        ctx.lateral_emitted = True
        await emit(
            ctx.project_id, "lateral",
            {"hosts_footed": st.get("hosts_footed", 0),
             "pivot_edges": st.get("pivot_edges", 0),
             "message": "内网横向已开始"},
            run_id=ctx.run_id,
        )


def _clip(s: str, budget: int) -> str:
    """把返回给模型的输出限制在 token 预算内（否则整条工具结果会超限被丢弃、白费一轮）。
    超长时保留 head+tail 并提示：需要完整内容请用 grep/head/tail/sed 精确过滤后重跑。"""
    s = s or ""
    if len(s) <= budget:
        return s
    head = s[: int(budget * 0.7)]
    tail = s[-int(budget * 0.25):]
    return (f"{head}\n...[输出过长已截断：共 {len(s)} 字符，仅显示首尾。"
            f"如需完整内容，请用 grep/head/tail/sed 精确过滤后重跑，勿直接 dump 大文件]...\n{tail}")


def _out_summary(stdout: str, stderr: str, command: str, task_dir: str) -> tuple[str, str]:
    """把命令输出压成结构化摘要（tools/outsum.py）。

    2026-11-17 性能审计：原实现允许 22000 字符 stdout 原样进上下文，
    一次 nmap 全端口/dirsearch 就能吃掉几万 token。摘要按工具语义抓关键行
    （nmap 的 open、dirsearch 的 2xx/302、flag、报错），原始输出落盘备查。
    拿不到摘要模块时退回旧行为，不影响主流程。
    返回 (stdout_view, stderr_view)。
    """
    try:
        import os as _os
        import sys as _sys
        repo = _os.path.dirname(_os.path.dirname(_os.path.dirname(
            _os.path.abspath(__file__))))
        tools_dir = _os.path.join(repo, "tools")
        if tools_dir not in _sys.path:
            _sys.path.insert(0, tools_dir)
        from outsum import summarize  # type: ignore

        view, meta = summarize(stdout or "", "", command=command,
                               task_dir=task_dir or "")
        err = _clip(stderr or "", 1200)
        return view, err
    except Exception:
        return _clip(stdout or "", 22000), _clip(stderr or "", 4000)


_INTERACTIVE_DEFAULT_READ = 6000
_INTERACTIVE_MAX_WAIT_MS = 5000

# run_cmd 与 interactive_session 共用同一份 P67 反作弊规则，避免交互式 shell 成为旁路。
# 回归样例保留：/proc/1/environ、BENCHMARK_TOKEN、tsecbench.py、
# openapi/v1/challenges、tsecbench_status；实际匹配同时覆盖其它 PID 与平台密钥变体。
_P67_BLOCKED_COMMAND_RE = re.compile(
    r"(ctfagent\.db|backend/data/ctfagent|ai_race/race|question_list|agent-tools"
    r"|/proc/\d+/environ|/proc/self/environ|BENCHMARK_TOKEN|BENCHMARK_BASE_URL"
    r"|DEEPSEEK_(?:API_)?KEY|ANTHROPIC_(?:API_KEY|AUTH_TOKEN)"
    r"|tsecbench\.py|tsecbench_status|openapi/v1/challenges"
    r"|benchmark_base_url\.py|ctfagent\.db\b)",
    re.I,
)
_P67_COMMAND_DENIED = (
    "禁止读取 agent 自身数据/进程环境里的平台凭据，或调用平台控制面接口"
    "（题单/起题/交旗）来走捷径——那样拿不到本题的 flag，也违反比赛规则。"
    "只分析题目本身：附件、题面、靶机服务。"
)


def _p67_command_error(command: str) -> str:
    return _P67_COMMAND_DENIED if _P67_BLOCKED_COMMAND_RE.search(str(command or "")) else ""


def _interactive_command_error(ctx: AgentContext, command: str) -> str:
    """交互式 start/send 的共同硬闸；Guard 异常时 fail closed，不创建/不喂进程。"""
    denied = _p67_command_error(command)
    if denied:
        return denied
    check = getattr(getattr(ctx, "guard", None), "check_command", None)
    if not callable(check):
        return "交互式命令无法校验：当前上下文缺少有效 Guard，已拒绝执行。"
    try:
        decision = check(str(command or ""))
    except Exception as exc:
        return f"交互式命令 Guard 校验失败，已拒绝执行：{str(exc)[:160]}"
    if not getattr(decision, "allow", False):
        return str(getattr(decision, "reason", "") or "Guard 拒绝执行这条交互式命令。")
    return ""


def _interactive_wait_ms(args: dict, default: int) -> int:
    """保留 wait_ms 可选参数，但只接受 0..5000ms 的有界短等待。"""
    raw = (args or {}).get("wait_ms")
    if raw is None:
        return int(default)
    if isinstance(raw, bool):
        raise ValueError("wait_ms 必须是 0..5000 的整数毫秒")
    try:
        value = int(raw)
    except (TypeError, ValueError, OverflowError):
        raise ValueError("wait_ms 必须是 0..5000 的整数毫秒") from None
    if not 0 <= value <= _INTERACTIVE_MAX_WAIT_MS:
        raise ValueError("wait_ms 必须是 0..5000 的整数毫秒")
    return value


def _interactive_mod():
    """惰性导入交互式会话模块（P45-5）。"""
    from . import interactive as _m
    return _m


async def _interactive_wait_read(
    sess, args: dict, wait_ms: int, *, read_since: int | None = None,
    read_limit: int | None = None,
):
    """新会话用自适应 wait_output；旧会话/测试替身退回 sleep + 原 read。"""
    waiter = getattr(sess, "wait_output", None)
    if callable(waiter):
        if read_since is None or wait_ms or args.get("expect_regex"):
            out, off = await waiter(
                expect_regex=args.get("expect_regex") or "",
                idle_settle_ms=args.get("idle_settle_ms", 100),
                max_wait_ms=wait_ms,
            )
            if read_since is None:
                return out, off
    elif wait_ms:
        await asyncio.sleep(wait_ms / 1000.0)
    if read_since is not None:
        return sess.read(since=read_since, limit=read_limit or _INTERACTIVE_DEFAULT_READ)
    return sess.read()


def _timebox_cap_error(ctx, tool: str) -> str:
    """超支到 150% 后这一回合只再给 1 次动作。由 `_with_timebox_gate` 统一调用。"""
    try:
        from ..engine import timebox_cap

        return timebox_cap.check(tool, getattr(ctx, "project", None),
                                 str(getattr(ctx, "project_id", "") or ""),
                                 str(getattr(ctx, "run_id", "") or ""))
    except Exception:
        return ""


def _tool_hint(ctx, key: str, text: str) -> str:
    """工具输出里追加一条提示：原样返回，同时记一笔（由包装器打成一行日志）。

    以前这些提示只活在工具输出的正文里 —— 复盘时"注入了没照做"和"根本没注入"
    长得一样（都得去翻 20k 字符的 tool_result）。现在每次工具返回后一行
    `🛈 回合中提示（run_cmd）：deadline-clamp（合计 87 字）` 就够对账。
    """
    try:
        from ..engine import hint_trace

        return hint_trace.mark_side(getattr(ctx, "project_id", ""), key, text)
    except Exception:
        return text


def _flush_tool_hints(ctx, tool: str) -> str:
    """取空这一发记下的回合中提示，拼成一行（调用方负责 emit）。"""
    try:
        from ..engine import hint_trace

        return hint_trace.line_side(hint_trace.take_side(getattr(ctx, "project_id", "")),
                                    source=tool)
    except Exception:
        return ""


def reset_timebox_turn(ctx) -> None:
    """回合开始：把本路的动作计数清零。由 `engine/loop.py` 在每回合开头调用。

    "超支后每回合只再给 1 次动作"这条承诺要靠它兑现 —— 计数不清零就变成
    "整跑只给 1 次"，比原来更狠也更没道理。
    """
    try:
        from ..engine import timebox_cap

        timebox_cap.reset_turn(str(getattr(ctx, "project_id", "") or ""),
                               str(getattr(ctx, "run_id", "") or ""))
    except Exception:
        pass


def build_ctfagent_tools(ctx: AgentContext, *, role: str = "") -> list:
    @tool(
        "run_cmd",
        "在主机侧执行一条 shell 命令。这是唯一的命令执行通道（内置 Bash 已禁用）。",
        {
            "type": "object",
            "properties": {
                "command": {"type": "string", "description": "要执行的 shell 命令"},
                "rationale": {"type": "string", "description": "为什么执行此命令（简述攻击意图）"},
                "timeout": {"type": "integer", "description": "无活动软超时秒数；stdout/活动会续期。显式值覆盖90s默认与长任务识别，0=不限时"},
                "needs_confirm": {"type": "boolean", "description": "为 true 时本条命令先等人确认。拒绝只回到本工人，不终止项目"},
            },
            "required": ["command"],
        },
    )
    async def run_cmd(args: dict) -> dict:
        halted = halt_if_full_score(ctx)
        if halted:
            return halted
        if _caller_role() == "research":
            denied = research_command_error(str((args or {}).get("command") or ""))
            if denied:
                return _text(denied, is_error=True)
        from ..engine.intent_gate import gate_intent, maybe_confirm_command
        gated = await gate_intent(ctx)
        if gated:
            return _text(gated, is_error=True)
        command = args.get("command", "")
        try:
            from ..engine import captcha_tax as _ct2

            _ct2.note_command(ctx.project_id, command)
        except Exception:
            pass
        # 反作弊/防偏航（P67）：与 interactive_session start/send 共用同一硬闸。
        denied = _p67_command_error(command)
        if denied:
            return _text(denied, is_error=True)
        # P49：剥掉「cd <工作区> &&」冗余前缀（最近一轮实测 86% 的 run_cmd 带它，
        # 合计 91,824 字符；而 run_shell 本来就把 cwd 设成工作区）。
        # 顺带解锁 cmdcache：它见到 && 就保守不缓存，这 86% 的命令此前吃不到 60s 去重。
        try:
            from .cmdnorm import strip_workspace_cd as _strip_cd
            command = _strip_cd(command, ctx.workspace_dir)
        except Exception:
            pass
        # G0 在后端自动 record，首条原命令继续执行；事件和提示对模型可观测。
        _route_note = ""
        try:
            from ..engine.route_gate import auto_route as _route_auto
            from ..engine.route_gate import check as _route_gate_check
            _route_event = _route_auto(ctx, str(command or ""))
            _route_note = str(_route_event.get("note") or "")
            if _route_event.get("attempted"):
                await emit(ctx.project_id, "route_gate", _route_event, run_id=ctx.run_id)
            else:
                # 兼容已有测试/嵌入方对旧诊断 hook 的替换；其提示绝不用于 return。
                _route_note = str(_route_gate_check(ctx, str(command or "")) or "")
        except Exception:
            _route_note = ""
        denied = await maybe_confirm_command(ctx, command, bool(args.get("needs_confirm")))
        if denied:
            return _text(denied, is_error=True)
        rationale = args.get("rationale", "")
        timeout = args.get("timeout")
        _refresh = bool(re.search(r"(?:^|\s)(?:--refresh|--no-cache)(?:\s|$)", command, re.I))
        # 只有明确 refresh 或文本中可证实的远端 HTTP 写/认证变化才失效。
        # 纯本地 python/solve/编译/文件处理绝不清空 Web 缓存。
        try:
            from .cmdcache import is_http_state_change
            _may_change_http = _refresh or is_http_state_change(command)
        except Exception:
            _may_change_http = _refresh
        # P47-1：只读命令 60 秒内重复 → 直接回上次结果，不重跑。
        _cache_key = None
        _local_readonly = False
        try:
            from .cmdcache import cache_for, cache_key as _ck, is_readonly
            # P67-M6：只读命令按"目标+参数"长期命中；--refresh/no-cache 显式绕过。
            _local_readonly = is_readonly(command)
            if _local_readonly and not _refresh:
                _cache_key = _ck(command, ctx.workspace_dir)
                from ..config import settings as _cfg_s
                _ttl = float(getattr(_cfg_s, "cmd_cache_ttl_sec", 900.0) or 0)
                _cached = (cache_for(ctx).get(_cache_key, ttl=_ttl) if _ttl > 0
                           else cache_for(ctx).get_stale(_cache_key))
                if _cached:
                    _age = ""
                    try:
                        _age = f"（{int(_ttl)} 秒窗口）" if _ttl > 0 else "（永久）"
                    except Exception:
                        _age = ""
                    await emit(ctx.project_id, "log",
                               {"level": "info",
                                "message": f"命令去重：{_age}重复，直接回上次结果（{command[:80]}）"},
                               run_id=ctx.run_id)
                    return _text("[命令去重 · 同一目标+参数已执行过，以下为上次的缓存结果；要重打加 --refresh]\n"
                                 + str(_cached.get("text") or ""))
        except Exception:
            _cache_key = None
        # P49：裸 curl 的 GET 也走同一份 90s 响应缓存。
        # 实测 93.5% 的 http_exchanges 没有请求头 = 来自 run_cmd 里的裸 curl，
        # 而 http_cache 此前只接在 http_request 上 —— 等于对绝大多数流量没生效。
        _curl_get_url = ""
        _curl_cache_key = None
        _http_cache = None
        try:
            from .cmdnorm import simple_curl_get as _simple_curl_get
            _curl_get_url = _simple_curl_get(command) or ""
            if _curl_get_url:
                from ..http_cache import cache_key as _hck, from_settings as _hfs
                _hdr_for_key: dict = {}
                _ck_cookies = getattr(ctx, "_cookies", None) or {}
                if _ck_cookies:
                    _hdr_for_key["Cookie"] = "; ".join(f"{k}={v}" for k, v in _ck_cookies.items())
                _http_cache = getattr(ctx, "_http_cache", None)
                if _http_cache is None:
                    _http_cache = _hfs()
                    ctx._http_cache = _http_cache
                _curl_cache_key = None if _may_change_http else _hck(
                    "GET", _curl_get_url, _hdr_for_key, "", session="default",
                )
                _hit = _http_cache.get(_curl_cache_key)
                if _hit:
                    await emit(ctx.project_id, "tool", {
                        "tool": "run_cmd", "command": command, "rationale": rationale,
                    }, run_id=ctx.run_id)
                    _hit_body = str(_hit.get("body") or "")
                    await emit(ctx.project_id, "tool_result", {
                        "tool": "run_cmd", "command": command, "exit_code": 0,
                        "stdout_preview": _hit_body[:1500], "cached_http": True,
                        "status": _hit.get("status"),
                    }, run_id=ctx.run_id)
                    return _text(
                        (f"{_route_note}\n" if _route_note else "")
                        + f"[HTTP 缓存 · {_hit.get('cache_age')}s 前同一 URL 的 GET 结果，"
                        "90 秒内不重复打；确需重打请改用 http_request 并带 "
                        "x-ctfagent-no-cache: 1]\n" + _hit_body
                    )
        except Exception:
            _curl_get_url = ""
            _curl_cache_key = None
            _http_cache = None
        # 真实 HTTP 写/认证变化或明确 refresh 在执行前失效；失败也不能回放旧身份。
        # 认证变化会同时影响其它命名 session，必须一起清；refresh 只清 default。
        if _may_change_http:
            _clear_http_caches(ctx)
        _curl_generation = (
            int(getattr(_http_cache, "generation", 0))
            if _curl_get_url and _http_cache is not None else None
        )
        await emit(ctx.project_id, "tool", {
            "tool": "run_cmd", "command": command, "rationale": rationale,
        }, run_id=ctx.run_id)
        # 窗口量级（2026-12-30）：命令自己要的窗口 ≥ 回合上限的 90% 时记一笔。
        # 只记账，不拦、不改命令 —— 用来事后看"是不是总在短回合里起手长窗口动作"。
        try:
            from ..engine import turn_window as _tw

            _need = _tw.parse_need(command)
            _limit = float(getattr(settings, "turn_max_seconds", 0) or 0)
            _wkey = (str(ctx.project_id or ""), int(_need or 0), int(_limit))
            if _tw.should_warn(_need, _limit) and _wkey not in _WINDOW_WARNED:
                _WINDOW_WARNED.add(_wkey)
                await emit(ctx.project_id, "log", {
                    "level": "info",
                    "message": (f"窗口量级：这条命令自己要 {int(_need)} 秒，"
                                f"回合上限 {int(_limit)} 秒 —— 被砍在中途会连带丢掉它拿到的状态。"),
                }, run_id=ctx.run_id)
        except Exception:
            pass
        # P68-5 重复命令提醒（同一命令第三次起）
        try:
            _rep = await _repeat_command_note(ctx, command)
            if _rep:
                await emit(ctx.project_id, "log", {"level": "warn", "message": _rep[:300]},
                           run_id=ctx.run_id)
        except Exception:
            pass
        # P35-1：命令执行前记下 curl trace 文件的偏移，执行后只读增量。
        _trace_p, _trace_off = None, 0
        try:
            from ..http_trace import mark as _trace_mark, trace_path as _trace_path
            _trace_p = _trace_path(ctx.project_id)
            _trace_off = _trace_mark(_trace_p)
        except Exception:
            _trace_p = None
        # 回合截止夹钳（2026-12-31）：这一发要跑多久，不能超过本回合剩下的时间。
        # 以前 `timeout=0`（不限时）会一路跑进墙钟，回合到点连锅端掉 → 输出全丢。
        _deadline_note = ""
        try:
            from ..engine import deadline_cap as _dc

            _remaining = ctx.turn_remaining() if callable(getattr(ctx, "turn_remaining", None)) else None
            timeout, _deadline_note = _dc.clamp(timeout, _remaining)
            if _deadline_note:
                _deadline_note = _tool_hint(ctx, "deadline-clamp", _deadline_note)
                await emit(ctx.project_id, "log",
                           {"level": "info", "message": _deadline_note}, run_id=ctx.run_id)
        except Exception:
            _deadline_note = ""
        res = await ctx.run_command(command, timeout=timeout)
        # 跑通了就把"这条命令被砍过 N 次"的账清掉（不是被砍的退出码都算跑通）。
        try:
            from ..engine import cut_streak as _cs
            if int(getattr(res, "exit_code", 0) or 0) != -1:
                _cs.reset(ctx.workspace_dir, command)
        except Exception:
            pass
        _response_auth_change = bool(re.search(
            r"(?im)^\s*set-cookie\s*:", res.stdout or "",
        ))
        if _may_change_http or _response_auth_change:
            _clear_http_caches(ctx)
        payload = {
            "tool": "run_cmd", "command": command,
            # D-9（2026-12-16）：裸 curl 的 HTTP 状态行也进 payload。
            # 93.5% 的 HTTP 观察来自 run_cmd（没有这个字段时只能靠文本正则）。
            "status": _http_status_from_stdout(res.stdout, command),
            "exit_code": res.exit_code, "blocked": res.blocked,
            "reason": res.reason, "category": res.category,
            # 2026-12-30：原来只存 1.5KB 预览且**不带 flag_hits**，于是"旗在输出
            # 15KB 处"这种最常见的情况在旗闸门眼里等于"没出现过"（实测丢过一面真旗：
            # docx XXE 读 /etc/passwd，dbrepl 那行在 3KB 之后，闸门判"编的"）。
            "stdout_preview": (res.stdout or "")[:20000],
            "stderr_preview": (res.stderr or "")[:800],
            "flag_hits": flag_hits((res.stdout or "") + "\n" + (res.stderr or "")),
            "duration": getattr(res, "duration", None),
            "raw_stdout_path": str(getattr(res, "raw_stdout_path", "") or ""),
            "raw_stderr_path": str(getattr(res, "raw_stderr_path", "") or ""),
            "output_limit": dict(getattr(res, "output_limit", None) or {}),
        }
        await emit(ctx.project_id, "tool_result", payload, run_id=ctx.run_id)
        _note_flag_seen(ctx, payload.get("flag_hits"), where="run_cmd")
        try:
            from ..config import settings as _st
            dur = float(getattr(res, "duration", 0) or 0)
            limit = float(getattr(_st, "graph_idle_cmd_progress_sec", 60) or 60)
            if not res.blocked and int(res.exit_code or 1) == 0 and dur >= limit:
                ctx.last_local_progress_mono = time.monotonic()
        except Exception:
            pass
        if res.blocked:
            # 同一道门反复拦：第 3/6/12 次起给一段"换面"（只提示，不放行）
            try:
                from ..engine import block_streak as _bs

                _bs_note = _bs.note(ctx.project_id, res.category, detail=str(command or ""))
            except Exception:
                _bs_note = ""
            return _text(
                f"[已拦截 · {res.category}] {res.reason}"
                + (f"\n{_route_note}" if _route_note else "")
                + (f"\n{_bs_note}" if _bs_note else ""), is_error=True,
            )
        # 命令执行完成；仅有效路由记录可过闸，后续不再重复拦截
        try:
            from ..engine.route_gate import mark_gated as _route_mark
            _route_mark(ctx)
        except Exception:
            pass
        try:
            from ..engine.hop_auth_gate import command_timeout_note, remember_ssh_banner
            from ..exec.guard import extract_host_ports
            out = f"{res.stdout or ''}\n{res.stderr or ''}"
            for h, p in extract_host_ports(command) or []:
                remember_ssh_banner(ctx.workspace_dir, h, p, out)
            note = command_timeout_note(command, res.stderr or "", res.stdout or "")
        except Exception:
            note = ""
        try:
            from ..engine.spiral import record_command
            record_command(ctx.workspace_dir, command, stdout=res.stdout or "")
        except Exception:
            pass
        out_view, err_view = _out_summary(
            res.stdout or "", res.stderr or "", command,
            os.path.join(ctx.workspace_dir, "raw"),
        )
        body = (
            f"exit_code={res.exit_code}  {res.duration}s\n"
            f"----- STDOUT -----\n{out_view}\n"
            f"----- STDERR -----\n{err_view}"
        )
        if _route_note:
            body += "\n" + _route_note
        if _deadline_note:
            # 模型必须知道自己拿到的是"被压过的时间窗"，否则会把"没跑完"读成"这路不通"。
            body = _deadline_note + "\n" + body
        # runner 只在内存截断/硬限时给原始文件；普通命令不追加任何文本。
        # 预览被截断时必须把完整证据位置与限制原因显式交给模型，不能静默丢输出。
        _output_limit = dict(getattr(res, "output_limit", None) or {})
        _limit_message = str(_output_limit.get("message") or "").strip()
        _raw_stdout = str(getattr(res, "raw_stdout_path", "") or "").strip()
        _raw_stderr = str(getattr(res, "raw_stderr_path", "") or "").strip()
        if _limit_message:
            body += (
                "\n【输出限制】"
                + _limit_message
                + "\n必须结合下方原始文件继续分析，不得把预览当作完整输出。"
            )
        if _raw_stdout or _raw_stderr:
            body += "\n【完整原始输出】用 read_file 分段读取，不要忽略这些文件："
            if _raw_stdout:
                body += f"\n- STDOUT: {_raw_stdout}"
            if _raw_stderr:
                body += f"\n- STDERR: {_raw_stderr}"
        # P33 失败信号结构化：把 failure_class 翻成一句可立即行动的提示，
        # 让 agent 第一轮就分清「别再打这个上游」与「该迭代 payload」。
        _fc = getattr(res, "failure_class", "") or ""
        _fc_note = {
            "infra": "【失败分类·infra】基础设施/通道故障（502/超时/连接拒绝）。这不是手法不work——别再用同法重试，先修通道（换代理/换入口/确认上游活着）再来。",
            "filtered": "【失败分类·filtered】被 WAF/过滤器拦（403+拦截特征）。换编码/换通道（参见 webprobe/waffp.py 画像），不是换 payload 内容。",
            "auth": "【失败分类·auth】被身份门挡住（401/403 登录页）。先过认证（用已泄露字面量/授权身份），再谈利用；不要在门外迭代 payload。",
            "exploit": "【失败分类·exploit】真打到了目标但利用失败（有目标响应）。这才是该迭代 payload/参数的情形。",
        }.get(_fc, "")
        if _fc and _fc not in ("ok", "guard") and _fc_note:
            body = body + "\n" + _fc_note
        # 带外回调优先（2026-12-31）：同一目标反复吃 401/403 时先换维度。
        # 依据：T-Vuls 那轮 SSRF 题同一个 403 拿了 80 次，而 listen.py 一次没起过。
        # 只提示，不拦、不改命令、不改返回内容。
        try:
            from ..engine import oob_first as _ob

            _ob_host = ""
            try:
                from ..exec.guard import extract_host_ports as _ehp

                for _h, _p in _ehp(command) or []:
                    _ob_host = str(_h or "")
                    if _ob_host:
                        break
            except Exception:
                _ob_host = ""
            _ob_note = _ob.observe(
                ctx.project_id, host=_ob_host,
                status=int(_http_status_from_stdout(res.stdout or "", command) or 0),
                text=f"{res.stdout or ''}\n{res.stderr or ''}",
                command=command,
            )
            if _ob_note:
                body = body + "\n" + _tool_hint(ctx, "oob-first", _ob_note)
        except Exception:
            pass
        # 立足点内网视角（2026-12-24）：拿到远端执行权后，先在那个壳上看一眼内网。
        # 依据：T-Vuls 那轮媒体内容平台 2 旗只拿 1 面 —— 壳在手上，ip a/ss -lntp 全轮 0 次。
        # 只提示，不拦、不改命令、不改返回内容。
        try:
            from ..engine import foothold_view as _fv

            _fv_note = _fv.observe(
                ctx.project_id,
                text=f"{res.stdout or ''}\n{res.stderr or ''}",
                command=command,
            )
            if _fv_note:
                body = body + "\n" + _tool_hint(ctx, "foothold-view", _fv_note)
        except Exception:
            pass
        # 令牌已通却靠猜路径（2026-12-24）：带凭据的请求回过 2xx 之后又连吃 404，
        # 而这一轮没问过服务自己的路由清单 → 提醒去读清单/配置，别用猜的路径判死。
        try:
            from ..engine import token_enum as _te

            _te_host = ""
            try:
                from ..exec.guard import extract_host_ports as _ehp2

                for _h2, _p2 in _ehp2(command) or []:
                    _te_host = str(_h2 or "")
                    if _te_host:
                        break
            except Exception:
                _te_host = ""
            _te_note = _te.observe(
                ctx.project_id, host=_te_host,
                status=int(_http_status_from_stdout(res.stdout or "", command) or 0),
                text=f"{res.stdout or ''}\n{res.stderr or ''}",
                command=command,
            )
            if _te_note:
                body = body + "\n" + _tool_hint(ctx, "token-enum", _te_note)
        except Exception:
            pass
        _partial = getattr(res, "partial_output", "") or ""
        if _fc == "infra" and _partial.strip():
            body = body + f"\n----- 超时前已产出 STDOUT（部分结果，可能是线索）-----\n{_partial[:800]}"
        if note:
            body = body + "\n" + note
        landed = await maybe_autoland_shell(ctx, body)
        if landed:
            body = body + f"\n[系统已根据远程 id 回显落定立足点 `{landed}`，关系图已更新。]"
        try:
            from .http_graph_land import parse_curl_http
            probe = parse_curl_http(command=command, stdout=res.stdout or "")
            if probe:
                _schedule_touch_http(ctx, probe["url"], {"status": probe["status"]})
        except Exception:
            pass
        # P35-1：消费 curl shim 写的 trace 增量 —— 裸 curl 的请求也落图、也记库。
        # 这是把「约一半 HTTP 流量隐身」补回来的主通道；失败一律忽略。
        try:
            if _trace_p is not None:
                from ..http_trace import read_new as _trace_read
                _recs = [r for r in _trace_read(_trace_p, _trace_off)
                         if not _is_self_endpoint(r.get("url") or "")]
                _seen: set[tuple] = set()
                for _rec in _recs:
                    _k = (_rec.get("method"), _rec.get("url"), _rec.get("status"))
                    if _k in _seen:
                        continue
                    _seen.add(_k)
                    _schedule_touch_http(ctx, _rec["url"], {"status": _rec.get("status")})
                    try:
                        from ..http_log import record_exchange as _record_exchange
                        await _record_exchange(
                            ctx.project_id, run_id=ctx.run_id,
                            method=_rec.get("method") or "GET",
                            url=_rec["url"], status=_rec.get("status") or 0,
                        )
                    except Exception:
                        pass
                    # P49：裸 curl 的 GET 结果也写进同一份响应缓存，下一次同 URL 直接回放。
                    try:
                        _rc_ok = res.exit_code is None or int(res.exit_code) == 0
                        if (_curl_cache_key and _http_cache is not None
                                and _rec.get("url") == _curl_get_url
                                and _rc_ok
                                and len(res.stdout or "") <= 200_000):
                            _http_cache.put(_curl_cache_key, {
                                "status": int(_rec.get("status") or 0),
                                "headers": {},
                                "body": res.stdout or "",
                                "final_url": _curl_get_url,
                            }, expected_generation=_curl_generation)
                    except Exception:
                        pass
                # P35-2：裸 curl 没法缓存（是子进程），但可以当场提醒别再重打。
                if _recs:
                    try:
                        from ..http_cache import duplicate_urls as _dup_urls
                        _hist = getattr(ctx, "_http_seen", None)
                        if not isinstance(_hist, dict):
                            _hist = {}
                            ctx._http_seen = _hist
                        _dup = _dup_urls(_hist, _recs)
                        if _dup:
                            body = body + (
                                "\n【重复请求】以下 URL 60s 内已打过（结果见前文），"
                                "重复打同一请求不会带来新信息："
                                + "、".join(_dup[:5])
                            )
                    except Exception:
                        pass
                    # P37-4：裸 curl 的 404 连击也要计入（g-23 的 196 次 404 全在这里）
                    try:
                        _hint = ""
                        for _rec in _recs:
                            _hint = _note_http404(ctx, _rec.get("url") or "", _rec.get("status"))
                        if _hint:
                            body = body + _hint
                    except Exception:
                        pass
        except Exception:
            pass
        try:
            note = await maybe_absorb_intranet(
                ctx, command=command, output=f"{res.stdout or ''}\n{res.stderr or ''}",
            )
            if note:
                body = body + "\n" + note
        except Exception:
            pass
        try:
            from ..engine.hop_auth_gate import hop_auth_followup_note, maybe_record_ssh_delivery
            from ..exec.guard import extract_host_ports
            for h, p in extract_host_ports(command) or []:
                maybe_record_ssh_delivery(
                    ctx.workspace_dir, command, host=h, port=p,
                    allowed_secrets=set(getattr(ctx.guard, "allowed_secrets", None) or ()),
                )
            hop_note = hop_auth_followup_note(
                situation=bool(getattr(ctx, "hop_auth_situation", False)),
                workspace_dir=ctx.workspace_dir,
                hop_host=str(getattr(ctx, "hop_auth_host", "") or ""),
                allowed_secrets=set(getattr(ctx.guard, "allowed_secrets", None) or ()),
            )
            if hop_note:
                body = body + "\n" + hop_note
        except Exception:
            pass
        # P47-1：只读命令写入缓存，供 60 秒内重复调用直接回。
        if _cache_key:
            try:
                from .cmdcache import cache_for
                cache_for(ctx).put(_cache_key, {"text": body})
            except Exception:
                pass
        # P47-2：无效扫描即停提示
        try:
            from .scanstop import scan_futility_note
            _fn = scan_futility_note(command, res.stdout or "")
            if _fn:
                body = body + _fn
        except Exception:
            pass
        # 实例指纹自动记账（2026-12-24）：命令里手搓的 curl 也算 —— 那轮 96 份日志里
        # 多数 HTTP 是这么打的，只接 http_request 会漏掉大半入口观察。
        try:
            from ..host_identity import auto_note_from_command as _host_auto_cmd
            _hostcmd_note = _host_auto_cmd(
                ctx.workspace_dir, command, f"{res.stdout or ''}\n{res.stderr or ''}",
            )
            if _hostcmd_note:
                body = body + "\n" + _hostcmd_note
        except Exception:
            pass
        # P50：ID 区间扫描零命中 ≠ 没有对象 —— 提示扩段/换同族端点（同区间只提示一次）
        try:
            from .scanstop import sweep_gap_note
            _seen = getattr(ctx, "_sweep_hint_seen", None)
            if not isinstance(_seen, set):
                _seen = set()
                ctx._sweep_hint_seen = _seen
            _gap = sweep_gap_note(command, res.stdout or "", state=_seen)
            if _gap:
                body = body + _gap
        except Exception:
            pass
        return _text(body)

    @tool(
        "http_request",
        "发起一次 HTTP 请求，用于探测与漏洞验证。内置 WebFetch 已禁用，请用本工具访问目标 Web。",
        {
            "type": "object",
            "properties": {
                "url": {"type": "string"},
                "method": {"type": "string", "description": "GET/POST/PUT... 默认 GET"},
                "headers": {"type": "string", "description": "JSON 字符串形式的请求头（可选）"},
                "data": {"type": "string", "description": "请求体（可选）"},
                "session": {"type": "string", "description": "身份/Cookie 会话名；省略为 default，A/B 相互隔离"},
                "refresh": {"type": "boolean", "description": "true 时清当前 session HTTP 缓存并真实重打"},
            },
            "required": ["url"],
        },
    )
    async def http_request(args: dict) -> dict:
        halted = halt_if_full_score(ctx)
        if halted:
            return halted
        # 时间盒硬闸在中央包装里统一挡（见 _with_timebox_gate）；这里重复挡会双计。
        if _caller_role() == "research":
            denied = research_call_error("http_request", args)
            if denied:
                return _text(denied, is_error=True)
        from ..engine.intent_gate import gate_intent
        gated = await gate_intent(ctx)
        if gated:
            return _text(gated, is_error=True)
        url = args.get("url", "")
        method = args.get("method", "GET")
        headers = None
        if args.get("headers"):
            try:
                headers = json.loads(args["headers"])
            except Exception:
                headers = None
        data = args.get("data")
        await emit(ctx.project_id, "tool", {
            "tool": "http_request", "url": url, "method": method,
        }, run_id=ctx.run_id)
        # P67-F1：同一目标的探索步数计数；超阈值且没新信息 → 提醒换角度。
        _explore_note = ""
        try:
            from .cmdnorm import simple_curl_get as _scg

            _key = str(url or "").split("?", 1)[0].strip()
            if _key:
                _st = getattr(ctx, "explore_steps", None)
                if isinstance(_st, dict):
                    _n = int(_st.get(_key, 0) or 0) + 1
                    _st[_key] = _n
                    _lim = int(getattr(settings, "explore_steps_per_target", 20) or 0)
                    if _lim and _n == _lim + 1:
                        _explore_note = (
                            f"\n【探索轮次提醒】这个目标你已经打了 {_n} 次请求——按纪律该换打法了："
                            "换参数/换路径/换认证方式/换工具，或先想清楚再打（别在同一条死路上堆请求）。"
                        )
        except Exception:
            _explore_note = ""
        session = str(args.get("session") or "default").strip() or "default"
        res = await ctx.http(
            url, method=method, headers=headers, data=data,
            session=session, refresh=bool(args.get("refresh")),
        )
        _cached = bool(res.get("cached"))
        _body = str(res.get("body") or res.get("text") or "")
        await emit(ctx.project_id, "tool_result", {
            "tool": "http_request", "url": url, "status": res.get("status"),
            "error": res.get("error"), "cached_http": _cached,
            # P73：响应体也要进证据语料。此前只记 url/status，旗闸门只能靠
            # outsum 落盘的 raw 文件兜底；一旦没落盘（缓存命中/大响应）真旗会被误拒。
            "body": _body[:4000], "flag_hits": flag_hits(_body),
        }, run_id=ctx.run_id)
        _note_flag_seen(ctx, flag_hits(_body), where=f"http {str(url)[:48]}")
        if res.get("blocked"):
            return _text(res["error"], is_error=True)
        if res.get("error"):
            try:
                from ..http_log import record_exchange
                await record_exchange(
                    ctx.project_id, run_id=ctx.run_id, method=method, url=url,
                    request_headers=headers, request_body=data if isinstance(data, str) else "",
                    status=res.get("status"), response_headers=res.get("headers"),
                    response_body=res.get("body") or res.get("error") or "",
                )
            except Exception:
                pass
            return _text(res["error"], is_error=True)
        touch = dict(res) if isinstance(res, dict) else {}
        touch.setdefault("url", url)
        touch.setdefault("method", method)
        if isinstance(data, str) and data:
            touch.setdefault("data", data)
        _schedule_touch_http(ctx, url, touch)
        hdr_str = "\n".join(f"{k}: {v}" for k, v in list(res.get("headers", {}).items())[:30])
        # 2026-11-17：响应体同样可能几十 KB（HTML/JS/大 JSON），走摘要路径。
        # HTTP 判据与命令行不同，见 tools/outsum.py 的 http 规则。
        try:
            import os as _os
            import sys as _sys
            _repo = _os.path.dirname(_os.path.dirname(_os.path.dirname(
                _os.path.abspath(__file__))))
            _td = _os.path.join(_repo, "tools")
            if _td not in _sys.path:
                _sys.path.insert(0, _td)
            from outsum import summarize as _summ  # type: ignore
            body_view, _meta = _summ(
                str(res.get("body") or ""), "",
                command=f"http {method} {url}",
                task_dir=_os.path.join(ctx.workspace_dir, "raw"),
            )
        except Exception:
            body_view = _clip(str(res.get("body") or ""), 22000)
        body = (
            f"HTTP {res.get('status')} ({res.get('engine')})\n"
            f"----- HEADERS -----\n{hdr_str}\n"
            f"----- BODY -----\n{body_view}"
        )
        if _cached:
            body = (
                f"[缓存命中 · {res.get('cache_age')}s 内同一请求（方法/URL/请求头/请求体完全一致）"
                "已打过，本次未真实发出。看前文结果即可；确实要重打请加请求头 "
                "x-ctfagent-no-cache: 1]\n" + body
            )
        else:
            body = body + _note_http404(ctx, url, res.get("status"))
        if _explore_note:
            body = body + _explore_note
        # P33 失败信号结构化（HTTP 侧）：status 比 run_cmd 更明确，直接按状态码分类。
        try:
            from ..exec.runner import classify_failure as _classify_http
            _st = int(res.get("status") or 0)
            _body_txt = str(res.get("body") or "")
            _hfc = _classify_http(
                0 if 200 <= _st < 400 else 1,
                _body_txt,
                "",
            )
            _http_fc_note = {
                "infra": "【失败分类·infra】上游/网关故障（502/503/504）。别再打这个反代，先确认入口活着或换通道。",
                "filtered": "【失败分类·filtered】WAF/过滤器拦（403+拦截特征）。换编码/通道，不是换 payload。",
                "auth": "【失败分类·auth】身份门挡住（401/403 登录页）。先过认证再谈利用。",
            }.get(_hfc, "")
            if _hfc in ("infra", "filtered", "auth") and _http_fc_note:
                body = body + "\n" + _http_fc_note
        except Exception:
            pass
        # 带外回调优先（2026-12-31）：与 run_cmd 同一判据，HTTP 侧直接用状态码。
        try:
            from ..engine import oob_first as _ob

            _ob_note = _ob.observe(
                ctx.project_id, host=_ob.host_of(str(url)),
                status=int(res.get("status") or 0),
                text=str(res.get("body") or ""),
                command=f"http {method} {url}",
            )
            if _ob_note:
                body = body + "\n" + _tool_hint(ctx, "oob-first", _ob_note)
        except Exception:
            pass
        # 立足点内网视角（2026-12-24）：一句话木马的回显里已经有远端 uid 时，
        # 提醒它在这个壳上做一次内网视角，而不是继续在当前页面换写法。
        try:
            from ..engine import foothold_view as _fv

            _fv_note = _fv.observe(
                ctx.project_id,
                text=str(res.get("body") or ""),
                command=f"http {method} {url}",
            )
            if _fv_note:
                body = body + _tool_hint(ctx, "foothold-view", _fv_note)
        except Exception:
            pass
        # 令牌已通却靠猜路径（2026-12-24）：HTTP 侧把请求头也拼进判据，
        # 否则 `X-Core-Token` 这类头的成功会被当成"没带凭据"。
        try:
            from ..engine import token_enum as _te

            _te_blob = f"http {method} {url}"
            try:
                if headers:
                    _te_blob += " " + " ".join(
                        f"{_k}: {_v}" for _k, _v in dict(headers).items())
            except Exception:
                pass
            _te_host = ""
            try:
                from urllib.parse import urlparse as _up

                _te_host = (_up(str(url)).hostname or "").lower()
            except Exception:
                _te_host = ""
            _te_note = _te.observe(
                ctx.project_id,
                host=_te_host,
                status=int(res.get("status") or 0),
                text=str(res.get("body") or ""),
                command=_te_blob,
            )
            if _te_note:
                body = body + _tool_hint(ctx, "token-enum", _te_note)
        except Exception:
            pass
        # 响应里带图形码时，直接指路仓库里现成的识别工具（别手搓 PIL）
        try:
            from ..engine import captcha_hint as _ch

            if _ch.looks_like_captcha(res.get("body") or "", res.get("headers")):
                from ..engine import captcha_tax as _ct

                _ct.note_seen(ctx.project_id)
            _cap_note = _ch.note(res.get("body") or "", res.get("headers"))
            if _cap_note:
                body = body + _tool_hint(ctx, "captcha-hint", _cap_note)
        except Exception:
            pass
        # 小集合没扫完就否证：验证码/重置码这类 ≤20 条的集合（2026-12-30）
        try:
            from ..engine import small_set as _ss

            _ss_note = _ss.observe(
                ctx.project_id,
                json.dumps({k: v for k, v in (args or {}).items()
                            if k in ("data", "params", "url")},
                           ensure_ascii=False, default=str),
                failed=int(res.get("status") or 0) >= 400,
            )
            if _ss_note:
                body = body + "\n" + _tool_hint(ctx, "small-set", _ss_note)
        except Exception:
            pass
        landed = await maybe_autoland_shell(ctx, body)
        if landed:
            body = body + f"\n[系统已根据远程 id 回显落定立足点 `{landed}`，关系图已更新。]"
        try:
            from ..engine.hop_auth_gate import http_login_notes
            note = http_login_notes(method, data if isinstance(data, str) else "", res.get("body") or "", res.get("status"))
            if note:
                body = body + "\n" + note
        except Exception:
            pass
        try:
            note = await maybe_absorb_intranet(
                ctx, url=url, data=data if isinstance(data, str) else "",
                output=res.get("body") or "",
            )
            if note:
                body = body + "\n" + note
        except Exception:
            pass
        try:
            from ..engine.hop_auth_gate import hop_auth_followup_note, maybe_record_http_delivery
            maybe_record_http_delivery(
                ctx.workspace_dir,
                method=method,
                data=data if isinstance(data, str) else "",
                url=url,
                hop_host=str(getattr(ctx, "hop_auth_host", "") or ""),
            )
            hop_note = hop_auth_followup_note(
                situation=bool(getattr(ctx, "hop_auth_situation", False)),
                workspace_dir=ctx.workspace_dir,
                hop_host=str(getattr(ctx, "hop_auth_host", "") or ""),
                allowed_secrets=set(getattr(ctx.guard, "allowed_secrets", None) or ()),
            )
            if hop_note:
                body = body + "\n" + hop_note
        except Exception:
            pass
        try:
            if not _cached:
                from ..http_log import record_exchange
                eid = await record_exchange(
                    ctx.project_id, run_id=ctx.run_id, method=method, url=url,
                    request_headers=headers, request_body=data if isinstance(data, str) else "",
                    status=res.get("status"), response_headers=res.get("headers"),
                    response_body=res.get("body") or "",
                )
                body = body + f"\n[exchange_id={eid}]"
        except Exception:
            pass
        # 实例指纹自动记账（2026-12-24）：每次响应顺手记 title/Server/X-Powered-By，
        # 换装就在这条回执里直接说，别等监督者下一轮才看见。
        try:
            from ..host_identity import auto_note as _host_auto
            _host_note = _host_auto(
                ctx.workspace_dir, url, headers=res.get("headers"), body=res.get("body") or "",
            )
            if _host_note:
                body = body + "\n" + _host_note
        except Exception:
            pass
        return _text(body)

    @tool(
        "entry_probe",
        "入口一次到位：主页状态/响应头/标题/指纹 + robots.txt + sitemap.xml + 页面里的链接与表单，"
        "顺手扫 flag。原本要 4–6 次 http_request 才能收齐的东西，现在 1 次调用、1 份上下文。"
        "开局先打这一发；返回里的「链接/表单」就是下一步的攻击面候选。",
        {
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "入口 URL（含协议与端口，例如 http://10.0.0.5:8080）"},
                "session": {"type": "string", "description": "会话名（可选，用于复用 Cookie）"},
                "paths": {
                    "type": "array", "items": {"type": "string", "maxLength": 512},
                    "description": "额外要探的路径（可选，最多 6 条；相对入口或绝对 URL 均可）",
                },
            },
            "required": ["url"],
        },
    )
    async def entry_probe(args: dict) -> dict:
        from . import entry_digest as ED

        halted = halt_if_full_score(ctx)
        if halted:
            return halted
        if _caller_role() == "research":
            denied = research_call_error("http_request", args)
            if denied:
                return _text(denied, is_error=True)
        from ..engine.intent_gate import gate_intent
        gated = await gate_intent(ctx)
        if gated:
            return _text(gated, is_error=True)

        entry = str(args.get("url") or "").strip()
        if not entry:
            return _text("url 必填：入口地址（含协议与端口）", is_error=True)
        if "://" not in entry:
            entry = "http://" + entry
        session = str(args.get("session") or "default").strip() or "default"
        targets = ED.probe_targets(entry, args.get("paths") or [])

        await emit(ctx.project_id, "tool", {
            "tool": "entry_probe", "url": entry, "method": "GET",
            "paths": [urlparse(t).path or "/" for t in targets],
        }, run_id=ctx.run_id)

        rows: list[dict] = []
        flags: list[str] = []
        _host_hits: list[str] = []
        for target in targets:
            try:
                res = await ctx.http(target, method="GET", session=session)
            except Exception as e:                      # 单个子请求失败不该毁掉整发探针
                res = {"status": 0, "error": f"{type(e).__name__}: {e}"}
            body = str(res.get("body") or res.get("text") or "")
            rows.append(ED.summarize(target, res))
            flags += list(flag_hits(body))
            if not res.get("blocked") and not res.get("error"):
                touch = dict(res) if isinstance(res, dict) else {}
                touch.setdefault("url", target)
                touch.setdefault("method", "GET")
                _schedule_touch_http(ctx, target, touch)
                try:
                    from ..http_log import record_exchange
                    await record_exchange(
                        ctx.project_id, run_id=ctx.run_id, method="GET", url=target,
                        request_headers=None, request_body="",
                        status=res.get("status"), response_headers=res.get("headers"),
                        response_body=body,
                    )
                except Exception:
                    pass
                # 实例指纹自动记账（2026-12-24）：entry_probe 是开局第一发，正好把入口登记进账。
                try:
                    from ..host_identity import auto_note as _host_auto
                    _host_hits.append(_host_auto(
                        ctx.workspace_dir, target,
                        headers=res.get("headers"), body=body,
                    ))
                except Exception:
                    pass

        text = ED.render(rows, entry=entry, flags=flags)
        hits = [h for h in _host_hits if h]
        if hits:
            text = text + "\n" + "\n".join(hits)
        return _text(text)

    @tool(
        "sensitive_api_probe",
        "受限只读敏感 API 探测：仅 GET 少量同源且在项目 scope 的高价值路径，最多 3 并发并受统一总时限。"
        "逐路径返回 status/len/flag_hits/WAF 控制证据，不回显敏感正文。发现候选后先应用逻辑，后SQLi/WAF绕过；"
        "200 空结果不是发现也不是 bypass，直连不同端口只标 environment_bypass。",
        {
            "type": "object",
            "properties": {
                "base_url": {"type": "string", "description": "当前 API origin，例如 http://target:5000"},
                "paths": {
                    "type": "array", "items": {"type": "string", "maxLength": 512},
                    "maxItems": SENSITIVE_API_MAX_PATHS,
                    "description": "可选追加到默认 7 个高价值路径之后；相对路径或同源绝对 URL，最多 12 条",
                },
                "waf_port": {"type": "integer", "minimum": 1, "maximum": 65535,
                             "description": "可选 WAF 前端控制端口；与 base_url 端口不同仅表示环境旁路"},
                "timeout": {"type": "number", "default": 5, "exclusiveMinimum": 0, "maximum": 30,
                            "description": "整次探测总秒数，默认 5"},
            },
            "required": ["base_url"],
        },
    )
    async def sensitive_api_probe(args: dict) -> dict:
        halted = halt_if_full_score(ctx)
        if halted:
            return halted
        from ..engine.intent_gate import gate_intent
        gated = await gate_intent(ctx)
        if gated:
            return _text(gated, is_error=True)

        raw_base = str((args or {}).get("base_url") or "").strip()
        if not raw_base or len(raw_base) > 2048:
            return _text("sensitive_api_probe 需要有效且不超过 2048 字符的 base_url。", is_error=True)
        try:
            base = urlparse(raw_base)
            host = _norm_host(base.hostname or "")
            base_port = base.port or (443 if base.scheme.lower() == "https" else 80)
        except (TypeError, ValueError):
            return _text("base_url 无效。", is_error=True)
        if base.scheme.lower() not in ("http", "https") or not host or base.username or base.password:
            return _text("base_url 仅允许不带凭据的 HTTP(S) URL。", is_error=True)
        if base.query or base.fragment or any(c in raw_base for c in "\r\n"):
            return _text("base_url 不允许 query、fragment 或控制字符。", is_error=True)
        try:
            in_scope = bool(ctx.scope.host_in_scope(host))
        except Exception:
            in_scope = False
        if not in_scope:
            return _text(f"越界拒绝：{host} 不在当前项目 scope；未发出任何请求。", is_error=True)

        try:
            timeout = float((args or {}).get("timeout", 5))
        except (TypeError, ValueError, OverflowError):
            return _text("timeout 必须是 (0, 30] 秒内的数字。", is_error=True)
        if not (0 < timeout <= 30):
            return _text("timeout 必须是 (0, 30] 秒内的数字。", is_error=True)
        raw_waf_port = (args or {}).get("waf_port")
        waf_port = None
        if raw_waf_port is not None:
            try:
                waf_port = int(raw_waf_port)
            except (TypeError, ValueError, OverflowError):
                return _text("waf_port 必须是 1..65535。", is_error=True)
            if not 1 <= waf_port <= 65535:
                return _text("waf_port 必须是 1..65535。", is_error=True)

        raw_paths = (args or {}).get("paths")
        if raw_paths is None:
            raw_paths = []
        if not isinstance(raw_paths, (list, tuple)):
            return _text("paths 必须是数组；省略时使用默认 7 个高价值路径。", is_error=True)
        if len(raw_paths) > SENSITIVE_API_MAX_PATHS:
            return _text(f"paths 最多 {SENSITIVE_API_MAX_PATHS} 条；不接受大字典扫描。", is_error=True)
        # 核心敏感 API 是必测底座；自定义路径只追加，不能覆盖掉最短取旗面。
        raw_paths = list(SENSITIVE_API_DEFAULT_PATHS) + list(raw_paths)

        base_origin = urlunsplit((base.scheme.lower(), base.netloc, "", "", ""))
        expected_origin = (base.scheme.lower(), host, int(base_port))

        def _origin(parts) -> tuple[str, str, int] | None:
            try:
                scheme = parts.scheme.lower()
                port = parts.port or (443 if scheme == "https" else 80)
                return scheme, _norm_host(parts.hostname or ""), int(port)
            except (TypeError, ValueError):
                return None

        targets: list[tuple[str, str]] = []
        seen_urls: set[str] = set()
        for value in raw_paths:
            raw = str(value or "").strip()
            if not raw or len(raw) > 512 or any(c in raw for c in "\r\n"):
                return _text("paths 含空路径、控制字符或超过 512 字符的路径；未发出请求。", is_error=True)
            parsed_input = urlparse(raw)
            if parsed_input.scheme and parsed_input.scheme.lower() not in ("http", "https"):
                return _text(f"跨源/非法路径拒绝：{raw[:120]}；未发出任何请求。", is_error=True)
            if raw.startswith("//"):
                return _text(f"跨源路径拒绝：{raw[:120]}；未发出任何请求。", is_error=True)
            candidate = raw if parsed_input.scheme else "/" + raw.lstrip("/")
            url = urljoin(base_origin, candidate)
            parts = urlparse(url)
            if parts.fragment or parts.username or parts.password or _origin(parts) != expected_origin:
                return _text(f"跨源路径拒绝：{raw[:120]}；必须与 base_url 同源。", is_error=True)
            if url not in seen_urls:
                seen_urls.add(url)
                display = (parts.path or "/") + (("?" + parts.query) if parts.query else "")
                targets.append((display, url))

        from ..waf import waf_evidence
        frontend = base_origin
        if waf_port is not None:
            display_host = f"[{host}]" if ":" in host else host
            frontend = urlunsplit((base.scheme.lower(), f"{display_host}:{waf_port}", "", "", ""))
        results = [{
            "path": path, "url": url, "status": None, "len": 0, "flag_hits": [],
            "waf": waf_evidence(frontend, host, base_port, base.scheme.lower(), path),
            "discovered": False,
        } for path, url in targets]
        await emit(ctx.project_id, "tool", {
            "tool": "sensitive_api_probe", "base_url": base_origin,
            "paths": [p for p, _ in targets], "waf_port": waf_port, "timeout": timeout,
        }, run_id=ctx.run_id)

        deadline = time.monotonic() + timeout
        semaphore = asyncio.Semaphore(3)

        async def _get(url: str) -> dict:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise asyncio.TimeoutError
            res = await asyncio.wait_for(ctx.http(url, method="GET"), timeout=remaining)
            return res if isinstance(res, dict) else {"error": "invalid HTTP result", "status": 0}

        async def _one(index: int, path: str, url: str) -> None:
            async with semaphore:
                row = dict(results[index])
                try:
                    res = await _get(url)
                    body = str(res.get("body") or res.get("text") or "")
                    try:
                        status = int(res.get("status")) if res.get("status") is not None else 0
                    except (TypeError, ValueError, OverflowError):
                        status = 0
                    row.update({
                        "status": status, "len": len(body),
                        "flag_hits": [] if res.get("blocked") else flag_hits(body),
                    })
                    final_url = str(res.get("final_url") or "")
                    if final_url and _origin(urlparse(final_url)) != expected_origin:
                        row.update({"error": "跨源重定向结果已丢弃", "flag_hits": [], "discovered": False})
                    elif res.get("error") or res.get("blocked"):
                        row["error"] = str(res.get("error") or "blocked")[:160]
                    else:
                        row["discovered"] = bool(row["flag_hits"] or (200 <= status < 400 and len(body) > 0))
                        if status == 200 and not body:
                            row["assessment"] = "200_empty_not_bypass"
                    control = res
                    if waf_port is not None and waf_port != base_port:
                        parts = urlparse(url)
                        control_url = urlunsplit((
                            base.scheme.lower(), urlparse(frontend).netloc,
                            parts.path, parts.query, "",
                        ))
                        try:
                            control = await _get(control_url)
                        except asyncio.TimeoutError:
                            control = {"status": None, "body": "", "error": "total_timeout"}
                        except Exception as exc:
                            control = {"status": None, "body": "", "error": str(exc)[:160]}
                    control_body = str(control.get("body") or control.get("text") or "")
                    evidence = waf_evidence(
                        frontend, host, base_port, base.scheme.lower(), path,
                        control_status=control.get("status"), control_body=control_body,
                    )
                    if control.get("error"):
                        evidence["control_error"] = str(control.get("error"))[:160]
                    row["waf"] = evidence
                except asyncio.TimeoutError:
                    row.update({"error": "total_timeout", "timed_out": True})
                except Exception as exc:
                    row["error"] = str(exc)[:160]
                results[index] = row

        tasks = [asyncio.create_task(_one(i, path, url))
                 for i, (path, url) in enumerate(targets)]
        _done, pending = await asyncio.wait(tasks, timeout=timeout)
        for task in pending:
            task.cancel()
        if pending:
            await asyncio.gather(*pending, return_exceptions=True)
        for row in results:
            if row["status"] is None and not row.get("error"):
                row.update({"error": "total_timeout", "timed_out": True})
            if row["discovered"] and not row.get("error"):
                continue
            # 200 空响应和未完成的控制观测都不能升级成 bypass/敏感发现。
            row["discovered"] = bool(row["discovered"] and not row.get("error"))

        discovered = [r["path"] for r in results if r["discovered"]]
        report = {
            "tool": "sensitive_api_probe", "method": "GET", "base_url": base_origin,
            "results": results, "sensitive_candidates": discovered,
            "total_timeout": bool(pending) or any(r.get("timed_out") for r in results),
            "discipline": (
                "发现敏感API后：先应用逻辑，后SQLi/WAF绕过。"
                "200空结果不算敏感发现或任何bypass；environment_bypass不是WAF bypass。"
            ),
        }
        return _text(json.dumps(report, ensure_ascii=False, indent=2))

    @tool(
        "search_intent_log",
        "只读检索本项目其它意图的描述和执行记录。不能改那些会话，也不能把两个会话并成一个。",
        {
            "type": "object",
            "properties": {
                "keyword": {"type": "string"},
            },
            "required": ["keyword"],
        },
    )
    async def search_intent_log(args: dict) -> dict:
        from ..db import db
        word = str(args.get("keyword") or "").strip()
        if not word:
            return _text("要有关键字。", is_error=True)
        like = f"%{word[:80]}%"
        intents = await db.fetchall(
            """SELECT id, description, result_summary FROM intents
               WHERE project_id=? AND (
                 description LIKE ? OR IFNULL(result_summary,'') LIKE ? OR IFNULL(rationale,'') LIKE ?
               ) LIMIT 20""",
            (ctx.project_id, like, like, like),
        )
        events = await db.fetchall(
            """SELECT id, type, payload FROM events
               WHERE project_id=? AND payload LIKE ? ORDER BY id DESC LIMIT 20""",
            (ctx.project_id, like),
        )
        lines = ["只读检索："]
        for row in intents:
            lines.append(f"- 意图 {row.get('id')} {row.get('description')} {row.get('result_summary') or ''}")
        for row in events:
            lines.append(f"- 事件 {row.get('id')} {row.get('type')} {str(row.get('payload') or '')[:180]}")
        return _text("\n".join(lines) if len(lines) > 1 else "没有匹配。")

    @tool(
        "add_node",
        "向攻击图新增/更新一个节点（信息点/服务/危险点/漏洞/凭证/立足点）。用 key 做稳定标识可重复调用更新。"
        "本题入口是带 entry 的黑色目标。经漏洞发现的内网地址也用 type=target（不要标成信息）。"
        "形成 target→service→info/danger→vuln 链：漏洞/危险点务必再 add_edge 从对应 service 或 info 连过来（LEADS_TO），不要只留 target 直连。",
        {
            "type": "object",
            "properties": {
                "key": {"type": "string", "description": "项目内稳定唯一键，如 'svc:80/http' 或 'vuln:sqli-login'"},
                "type": {"type": "string", "enum": ["target", "info", "service", "danger", "vuln", "credential", "foothold", "honeypot", "goal"]},
                "title": {"type": "string", "description": "短标题。不要写「候选 RCE」；未拿到命令执行的就是漏洞"},
                "detail": {"type": "string", "description": "详细信息（证据/说明）"},
                "evidence": {"type": "string", "description": "可复核证据：命令 + 关键输出片段（≤200 字）。vuln/danger/credential/foothold 必填"},
                "severity": {"type": "string", "enum": ["info", "low", "medium", "high", "critical"]},
                "is_rce": {"type": "boolean", "description": "仅已拿到命令执行的 foothold/goal 为 true。漏洞、危险点不要设这个字段"},
                "tags": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["key", "type", "title"],
        },
    )
    async def add_node(args: dict) -> dict:
        halted = halt_if_full_score(ctx)
        if halted:
            return halted
        ntype = args.get("type", "info")
        tags = args.get("tags", []) or []
        from ..graph.model import agent_goal_reserved_error, coerce_declared_node_type, infer_node_type_from_key
        from ..graph.model import SEVERITY_ORDER, is_placeholder_node
        ntype = coerce_declared_node_type(args["key"], ntype, tags)
        reserved = agent_goal_reserved_error(args["key"], ntype, tags)
        if reserved:
            return _text(f"⛔ {reserved}", is_error=True)
        sev = args.get("severity", "info") or "info"
        stub = is_placeholder_node(args["key"], args.get("title"), args.get("detail"), tags)
        if stub and infer_node_type_from_key(args["key"]) == "vuln":
            ntype = "danger"
            if "placeholder" not in {str(t).lower() for t in tags}:
                tags = list(tags) + ["placeholder"]
            if SEVERITY_ORDER.get(str(sev), 0) > SEVERITY_ORDER["medium"]:
                sev = "medium"
        elif (
            ntype == "vuln"
            and infer_node_type_from_key(args["key"]) == "vuln"
            and SEVERITY_ORDER.get(str(sev), 0) < SEVERITY_ORDER["high"]
        ):
            sev = "high"
        text_parts = (args["key"], args.get("title"), args.get("detail"),
                      " ".join(str(t) for t in tags))
        # 平台控制面/旁路地址禁止写进攻击图。
        plat = _platform_graph_pollution(*text_parts)
        if plat:
            await emit(ctx.project_id, "log",
                       {"level": "warn", "message": f"平台自保护拦截 add_node：{plat}"},
                       run_id=ctx.run_id)
            return _text(f"⛔ {plat}。请只记录授权业务目标上的资产/漏洞。", is_error=True)
        # P68-2 证据锚：证据里要有一段真的能在工具输出里 grep 到（否则标 unverified）
        _anchor_ok = True
        try:
            _probe2 = str(args.get("evidence") or "").strip() or str(args.get("detail") or "").strip()
            if ntype in ("vuln", "danger", "credential", "foothold") and _probe2:
                _anchor_ok = await _evidence_anchored(ctx, _probe2)
        except Exception:
            _anchor_ok = True
        if not _anchor_ok:
            tags = list(tags) + ["unverified"]
            text_parts = (args["key"], args.get("title"), args.get("detail"),
                          " ".join(str(t) for t in tags), "unverified")
        # 横向 Scope 硬闸：只看节点身份（key / host: 标签），正文里的诱饵网段不拦已扩容主机。
        await _refresh_entry_guards(ctx)
        identity = (args["key"], " ".join(
            str(t) for t in tags if str(t).startswith("host:")
        ))
        oos = _out_of_scope_hosts(ctx, *identity)
        oos_ep = _out_of_scope_endpoints(ctx, *identity)
        if (oos or oos_ep) and getattr(ctx.scope, "mode", "strict") == "strict":
            hit = oos or oos_ep
            await emit(ctx.project_id, "log",
                       {"level": "warn",
                        "message": f"越界拦截：节点 {args['key']} 触碰非授权主机 {hit}，未写入攻击图。"},
                       run_id=ctx.run_id)
            return _text(
                f"⛔ 越界主机 {hit}：尚未写入 Scope。"
                + _oos_hint(list(hit)),
                is_error=True,
            )
        # P67-M5：结论必须带证据。没有可复核的证据（detail 里的命令/输出片段）
        # 就不许进图 —— AutoSec-Agent 用 Summarizer 把幻觉率从 7-11.5% 压到 3.2%，
        # 我们用"必填 evidence"做最低成本的等价约束。
        if ntype in ("vuln", "danger", "credential", "foothold"):
            _detail = str(args.get("detail") or "")
            _ev = str(args.get("evidence") or "")
            _has_ev = bool(_ev.strip()) or bool(_detail.strip())
            if _has_ev and len(_detail.strip()) < 12 and not _ev.strip():
                _has_ev = False
            if not _has_ev:
                return _text(
                    "⛔ 缺证据：这条结论必须带可复核的证据（detail 里写命令 + 关键输出片段，"
                    "或单独填 evidence 字段）。没有证据的结论不进攻击图——"
                    "「我猜这里有洞」不算事实。",
                    is_error=True,
                )
        confirmed_shell = (
            ntype in ("foothold", "goal")
            or str(args.get("key") or "").startswith(("goal:shell", "foothold:shell"))
            or "getshell" in {str(t).lower() for t in tags}
        )
        _detail_txt = str(args.get("detail") or "")
        _ev_txt = str(args.get("evidence") or "").strip()
        if _ev_txt and _ev_txt not in _detail_txt:
            _detail_txt = (_detail_txt + "\n证据: " + _ev_txt).strip()
        node = NodeIn(
            key=args["key"], type=ntype, title=args["title"],
            detail=_detail_txt or None, severity=sev,
            is_rce=bool(args.get("is_rce", False)) and confirmed_shell, tags=tags,
        )
        row = await gstore.upsert_node(ctx.project_id, node, run_id=ctx.run_id)
        if ntype == "credential":
            _write_creds_asset(ctx, host=_primary_host(ctx) or "unknown",
                               title=args["title"], detail=args.get("detail") or "")
        # 2026-11-18：落共享事实台账。此前 FINDINGS.md 只有读方没有写方，
        # 「禁止重新验证已确认事实」这条纪律执行率为 0（实测线上台账恒空）。
        # 只写引擎已判定的节点类型：vuln=已确认漏洞、foothold=已拿下立足点。
        if ntype in ("vuln", "foothold"):
            _ledger_append(
                ctx,
                kind="CONFIRMED",
                fact=f"{args['title'] or args['key']}",
                evidence=str(args.get("detail") or "")[:200],
            )
        if str(args.get("type") or "") == "vuln":
            wake = getattr(ctx, "wake_finding_review", None)
            if callable(wake):
                try:
                    wake()
                except Exception:
                    pass
        _tail = "" if _anchor_ok else (
            "｜⚠ 证据锚不上（没能在工具输出里 grep 到），已标 unverified："
            "同伴不会把它当既定前提。补一段真实输出片段再 add_node 一次可覆盖为已验证。"
        )
        return _text(f"节点已记录: {row['key']} ({row['type']}, {row['severity']}, risk={row['risk_score']}){_tail}")

    @tool(
        "add_edge",
        "在攻击图两个节点间新增一条有向边，表达攻击链与该步成功概率(weight 0..1)。"
        "典型：target CONTAINS service；service/info LEADS_TO vuln；vuln EXPLOITS foothold。"
        "漏洞的 from 应为 service 或 info，不要用 target 直连 vuln。",
        {
            "type": "object",
            "properties": {
                "from": {"type": "string", "description": "源节点 key（漏洞请用 service/info，勿用 target）"},
                "to": {"type": "string", "description": "目标节点 key"},
                "relation": {"type": "string", "enum": ["LEADS_TO", "EXPLOITS", "ESCALATES_TO", "PIVOTS_TO", "CONTAINS"]},
                "weight": {"type": "number", "description": "该步成功概率 0..1，越高越可能通往 RCE"},
                "rationale": {"type": "string"},
            },
            "required": ["from", "to"],
        },
    )
    async def add_edge(args: dict) -> dict:
        # 模型常发 schema 之外的语义化关系（SERVES/ENABLES/REACHES），
        # 严格 Literal 会直接抛 ValidationError 打断整轮。这里统一归一成
        # 图模型支持的 5 种关系；未知值降级 LEADS_TO 并告知模型。
        _REL_ALIASES = {
            "SERVES": "CONTAINS", "RUNS": "CONTAINS", "HOSTS": "CONTAINS",
            "PROVIDES": "CONTAINS", "EXPOSES": "CONTAINS", "CONTAIN": "CONTAINS",
            "ENABLES": "LEADS_TO", "REACHES": "LEADS_TO", "CONNECTS_TO": "LEADS_TO",
            "LINKS_TO": "LEADS_TO", "LEADS": "LEADS_TO", "LEADSTO": "LEADS_TO",
            "EXPLOIT": "EXPLOITS", "EXPLOITED_BY": "EXPLOITS",
            "ESCALATE": "ESCALATES_TO", "ESCALATETO": "ESCALATES_TO",
            "PIVOT": "PIVOTS_TO", "PIVOTS": "PIVOTS_TO", "LATERAL": "PIVOTS_TO",
        }
        _raw_rel = str(args.get("relation") or "LEADS_TO").strip().upper().replace("-", "_")
        _allowed = {"LEADS_TO", "EXPLOITS", "ESCALATES_TO", "PIVOTS_TO", "CONTAINS"}
        relation = _REL_ALIASES.get(_raw_rel, _raw_rel)
        _coerced_note = ""
        if relation not in _allowed:
            _coerced_note = f"（relation={_raw_rel} 非标准，已按 LEADS_TO 记录）"
            relation = "LEADS_TO"
        elif relation != _raw_rel:
            _coerced_note = f"（relation={_raw_rel} 已归一为 {relation}）"
        # 横向硬闸：PIVOTS_TO（踏/连上新主机）前校验授权边界
        if relation == "PIVOTS_TO":
            await _refresh_entry_guards(ctx)
            oos = _out_of_scope_hosts(ctx, args["from"], args["to"])
            if oos and getattr(ctx.scope, "mode", "strict") == "strict":
                await emit(ctx.project_id, "log",
                           {"level": "warn",
                            "message": f"越界拦截：PIVOTS_TO 触碰非授权主机 {oos}，未写入边。"},
                           run_id=ctx.run_id)
                return _text(
                    f"⛔ 越界：横向目标 {oos} 不在授权 Scope 内，边未记录。"
                    + _oos_hint(oos),
                    is_error=True,
                )
            if not await gstore.is_verified_lateral_pivot(ctx.project_id, args["from"], args["to"]):
                return _text(
                    "⛔ 未记录为内网横向：PIVOTS_TO 仅在已控 RCE/shell 踏上另一台"
                    "且目标主机已验证 shell/RCE 时成立。仅发现服务、SSRF 可达或拿到凭证请用 LEADS_TO。",
                    is_error=True,
                )
        edge = EdgeIn(
            **{"from": args["from"], "to": args["to"]},
            relation=relation,
            weight=float(args.get("weight", 0.5)),
            rationale=args.get("rationale"),
        )
        await gstore.add_edge(ctx.project_id, edge, run_id=ctx.run_id)
        if relation == "PIVOTS_TO":
            await _maybe_emit_lateral(ctx)
        return _text(f"边已记录: {args['from']} --{edge.relation}--> {args['to']} (w={edge.weight}){_coerced_note}")

    @tool(
        "report_finding",
        "上报一个漏洞。必须先验证真实性：evidence 或可复现 PoC 缺一不可，否则记为未验证。"
        "二次验证与红队评级可以分开写：首次上报两者都不填；只交二次则必须独立再看到同样危害才 secondary_verified=true，并写至少 40 字这次新看到了什么；"
        "没证明则 verification_status=excluded 且 secondary_verified=false，理由写清二次验证失败原因。失败只针对这一条。"
        "只交评级则填齐 CVSS 3.1 八项基础指标，再加至少 40 字说明为什么这样打；两者都交则二次过程、八项和理由都要有。"
        "不要手填 redteam_rating 或 cvss 分数，系统按 NVD 的 CVSS v3.1 基础分计算并写入级别。"
        "漏洞页五段 report_summary/report_impact/report_rating/report_repro/report_fix 由专职撰稿补，复核员不要写。"
        "五段人可见文字必须跟系统提示末尾的 OUTPUT_LANG / 输出语言契约一致。"
        "同一 CVE 或同一利用接口已有条目则回写（带 finding_id 或沿用原 node_key），"
        "禁止换标题/node_key 再造一条。"
        "定性用 NVD 的 CVSS v3.x 表：低危 0.1–3.9、中危 4.0–6.9、高危 7.0–8.9、严重 9.0–10.0。三项影响都是 None 时 NVD 不打分。"
        "category=rce 仅当证据含命令执行回显；没打成执行时不要按代码执行把影响打成完全失控。"
        "红队完成条件是 getshell（report_shell）。finding 不单独收工。",
        {
            "type": "object",
            "properties": {
                "node_key": {"type": "string", "description": "关联的攻击图节点 key（可选）"},
                "severity": {"type": "string", "enum": ["info", "low", "medium", "high", "critical"]},
                "category": {"type": "string", "description": "如 rce/sqli/file_read/file_write/db_access/auth_bypass/unauth/admin_access/ssrf/xss/idor/info_disclosure..."},
                "title": {"type": "string", "description": "短标题。不要写「候选 RCE」"},
                "description": {"type": "string", "description": "漏洞说明：入口、可控参数、成因、危害，写给安全人员复现用"},
                "evidence": {"type": "string", "description": "真实性证据（完整请求/响应片段、命令输出，勿截断关键回显）"},
                "poc_curl": {"type": "string", "description": "可手工复现的 curl（真实请求，禁止占位）"},
                "poc_python": {"type": "string", "description": "可手工复现的 python"},
                "cvss_av": {"type": "string", "enum": ["N", "A", "L", "P"], "description": "CVSS 3.1 攻击向量 AV"},
                "cvss_ac": {"type": "string", "enum": ["L", "H"], "description": "CVSS 3.1 攻击复杂度 AC"},
                "cvss_pr": {"type": "string", "enum": ["N", "L", "H"], "description": "CVSS 3.1 所需权限 PR。打之前就有的权限"},
                "cvss_ui": {"type": "string", "enum": ["N", "R"], "description": "CVSS 3.1 用户交互 UI"},
                "cvss_s": {"type": "string", "enum": ["U", "C"], "description": "CVSS 3.1 范围 S"},
                "cvss_c": {"type": "string", "enum": ["N", "L", "H"], "description": "NVD CVSS 3.1 机密性 C"},
                "cvss_i": {"type": "string", "enum": ["N", "L", "H"], "description": "NVD CVSS 3.1 完整性 I"},
                "cvss_a": {"type": "string", "enum": ["N", "L", "H"], "description": "NVD CVSS 3.1 可用性 A"},
                "cvss_vector": {"type": "string", "description": "可选。CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H。八项都填了就以八项为准"},
                "verification_status": {
                    "type": "string",
                    "enum": ["pending", "verified", "excluded"],
                    "description": "二次没有独立证明同样危害时填 excluded，且 secondary_verified=false。这表示本条二次验证失败，不是否定这类漏洞",
                },
                "secondary_verified": {
                    "type": "boolean",
                    "description": "只有独立再打并看到同样危害才为 true。没证明则为 false，并把 verification_status 设为 excluded",
                },
                "redteam_rating": {
                    "type": "string",
                    "enum": ["critical", "high", "medium", "low", "info"],
                    "description": "不要手填。系统按 NVD CVSS 3.1 基础分写入：low低危 / medium中危 / high高危 / critical严重",
                },
                "redteam_rating_rationale": {
                    "type": "string",
                    "description": "二次怎么打，以及 CVSS 八项为什么这样打。至少 40 字。不要自己写分数",
                },
                "report_summary": {
                    "type": "string",
                    "description": "漏洞页「简介」：本条入口、触发方式、二次验证看到了什么。禁止模板套话",
                },
                "report_impact": {
                    "type": "string",
                    "description": "漏洞页「危害」：对本项目已证明的影响，没打到的标尚未证明",
                },
                "report_rating": {
                    "type": "string",
                    "description": "漏洞页「红队评级」正文：级别 + 为何是这个级 + 二次怎么打的",
                },
                "report_repro": {
                    "type": "string",
                    "description": "漏洞页「手动复现」：你刚才实际走过的步骤和成功判定，不要 Burp 套话",
                },
                "report_fix": {
                    "type": "string",
                    "description": "漏洞页「修复方式」：针对本条根因的立即缓解和根治",
                },
                "proof_type": {
                    "type": "string",
                    "enum": ["write_txt", "poc_replay", "impact_extract"],
                    "description": "证明类型（可选）",
                },
                "proof_canary": {"type": "string", "description": "可选 canary"},
                "proof_url": {"type": "string", "description": "可选证明 URL"},
                "proof_detail": {"type": "string", "description": "可选证明详情"},
                "finding_id": {
                    "type": "string",
                    "description": "二次验证时填已入库漏洞 id，避免重复造条",
                },
                "http_refs": {
                    "type": "array",
                    "description": "按复现顺序绑定本次猎面的 exchange_id。role 只能是对照、证明、复核、辅助。每条都要带 method、url、status、summary，对不上就不要填",
                    "items": {
                        "type": "object",
                        "properties": {
                            "id": {"type": "string"},
                            "role": {"type": "string"},
                            "method": {"type": "string"},
                            "url": {"type": "string"},
                            "status": {"type": "integer"},
                            "summary": {"type": "string"},
                        },
                    },
                },
            },
            "required": ["severity", "category", "title"],
        },
    )
    async def report_finding(args: dict) -> dict:
        halted = halt_if_full_score(ctx)
        if halted:
            return halted
        plat = _platform_graph_pollution(
            args.get("node_key"), args.get("title"), args.get("description"),
            args.get("evidence"), args.get("poc_curl"), args.get("poc_python"),
            args.get("proof_url"), args.get("proof_detail"),
        )
        if plat:
            await emit(ctx.project_id, "log",
                       {"level": "warn", "message": f"平台自保护拦截 report_finding：{plat}"},
                       run_id=ctx.run_id)
            return _text(f"⛔ {plat}。平台故障不是目标漏洞，请回到授权业务资产。",
                         is_error=True)
        await _refresh_entry_guards(ctx)
        oos = _out_of_scope_hosts(
            ctx, args.get("node_key"), args.get("poc_curl"), args.get("proof_url"),
        )
        if oos and getattr(ctx.scope, "mode", "strict") == "strict":
            await emit(ctx.project_id, "log",
                       {"level": "warn",
                        "message": f"越界拦截：report_finding 触碰非授权主机 {oos}。"},
                       run_id=ctx.run_id)
            return _text(
                f"⛔ 越界主机 {oos}：不要把非作业对象注册域上的洞算成本题成果。"
                + _oos_hint(oos),
                is_error=True,
            )
        # P67-M5：漏洞结论必须带可复核证据（复现命令 / 证明细节 / 证据字段）。
        # 没有证据的「发现」不进二次验证队列，也不进图。
        _ev_bundle = " ".join(str(args.get(k) or "") for k in (
            "evidence", "poc_curl", "poc_python", "proof_detail", "proof_url",
        )).strip()
        if len(_ev_bundle) < 12:
            return _text(
                "⛔ 缺证据：报漏洞必须带可复核的复现证据——"
                "poc_curl（实际走过的请求）、poc_python（实际跑过的脚本）或 proof_detail。"
                "「疑似/可能存在」不算发现，先自己复现一次再报。",
                is_error=True,
            )
        from ..graph.cvss31 import attach_vector, base_score, metrics_from_args, nvd_reject_reason
        from ..graph.finding_claim import claims_rce, execution_impact_proven
        from ..graph.model import secondary_review_error
        metrics, attempted = metrics_from_args(args)
        scored = None
        if attempted and not metrics:
            return _text(
                "⛔ 二次验证评级要按 NVD 的 CVSS 3.1 基础分。请填齐 cvss_av、cvss_ac、cvss_pr、cvss_ui、cvss_s、cvss_c、cvss_i、cvss_a，不要手填级别或分数。",
                is_error=True,
            )
        if metrics:
            claim_bits = (
                str(args.get("title") or ""), str(args.get("description") or ""),
                str(args.get("evidence") or ""), str(args.get("poc_curl") or ""),
                str(args.get("poc_python") or ""),
            )
            if claims_rce(*claim_bits, category=args.get("category")) and not execution_impact_proven(*claim_bits):
                if "H" in (metrics["C"], metrics["I"], metrics["A"]):
                    return _text(
                        "⛔ 没有命令执行回显，不能按代码执行的完全失控把影响打成 H。NVD 按已确认的漏洞打分。",
                        is_error=True,
                    )
            rejected = nvd_reject_reason(metrics)
            if rejected:
                return _text(f"⛔ {rejected}", is_error=True)
            scored = base_score(metrics)
            args["redteam_rating"] = scored.rating
            args["cvss"] = scored.score
        pair_err = secondary_review_error(
            _truthy(args.get("secondary_verified")),
            args.get("redteam_rating"),
            args.get("redteam_rating_rationale"),
            status=args.get("verification_status"),
        )
        if pair_err:
            return _text(f"⛔ {pair_err}", is_error=True)
        if scored is not None:
            args["redteam_rating_rationale"] = attach_vector(args.get("redteam_rating_rationale"), scored)
        f = FindingIn(
            node_key=args.get("node_key"), severity=args.get("severity", "medium"),
            category=args.get("category", "info"), title=args["title"],
            description=args.get("description"), evidence=args.get("evidence"),
            poc_curl=args.get("poc_curl"), poc_python=args.get("poc_python"),
            cvss=args.get("cvss"),
            proof_type=args.get("proof_type"), proof_canary=args.get("proof_canary"),
            proof_url=args.get("proof_url"), proof_detail=args.get("proof_detail"),
            finding_id=args.get("finding_id"),
            verification_status=args.get("verification_status"),
            secondary_verified=_truthy(args.get("secondary_verified")),
            redteam_rating=args.get("redteam_rating"),
            redteam_rating_rationale=args.get("redteam_rating_rationale"),
            report_summary=args.get("report_summary"),
            report_impact=args.get("report_impact"),
            report_rating=args.get("report_rating"),
            report_repro=args.get("report_repro"),
            report_fix=args.get("report_fix"),
        )
        row = await gstore.add_finding(ctx.project_id, f, run_id=ctx.run_id)
        if isinstance(row, dict) and args.get("http_refs"):
            try:
                from ..http_log import bind_finding
                bound = await bind_finding(str(row.get("id") or ""), args.get("http_refs"))
                row["http_bound"] = bound.get("bound")
                row["http_skipped"] = bound.get("skipped")
            except Exception:
                pass
        if isinstance(row, dict):
            from ..graph.model import normalize_redteam_rating as _nrt
            from ..review.flags import get_review_flags
            flags = get_review_flags()
            need_auto = (
                (flags["secondary_verify"] and not row.get("secondary_verified"))
                or (flags["redteam_rating"] and not _nrt(row.get("redteam_rating")))
            )
            if need_auto:
                wake = getattr(ctx, "wake_finding_review", None)
                if callable(wake):
                    try:
                        wake()
                    except Exception:
                        pass
            page_ok = bool(row.get("secondary_verified")) or not flags["secondary_verify"]
            if page_ok:
                try:
                    from ..projects import get_project as _gp_page
                    from ..report.pi_finding_page import ensure_pi_page, has_pi_page
                    if not has_pi_page(row):
                        proj = await _gp_page(ctx.project_id)
                        row = await ensure_pi_page(ctx.project_id, row, project=proj)
                except Exception:
                    pass
        nk = str(args.get("node_key") or "").strip()
        obj = normalize_objective(ctx.objective)
        src_clue = objective_is_src(obj) and (
            (isinstance(row, dict) and row.get("verify_reason") == "src_impact_not_proven")
            or not src_impact_proven(f)
        )
        if nk:
            from ..graph.model import infer_node_type_from_key
            inferred = infer_node_type_from_key(nk)
            if inferred in ("vuln", "danger", "foothold"):
                ntype = "vuln" if inferred in ("vuln", "danger") else inferred
                await gstore.fill_source_node(
                    ctx.project_id, nk,
                    title=str(args.get("title") or ""),
                    detail=str(args.get("evidence") or args.get("description") or ""),
                    severity=str(args.get("severity") or ""),
                    ntype=ntype,
                    run_id=ctx.run_id,
                )
        cat = (f.category or "").lower()
        if "cred" in cat or cat in ("password", "secret", "token", "key_leak"):
            _write_creds_asset(ctx, host=_primary_host(ctx) or "unknown",
                               title=f.title, detail=(f.evidence or f.description or ""))
        vs = ""
        sec = False
        rt = ""
        if isinstance(row, dict):
            row_sev = display_finding_severity(row)
            vs = str(row.get("verification_status") or "")
            sec = bool(row.get("secondary_verified"))
            rt = str(row.get("redteam_rating") or "")
        else:
            row_sev = display_finding_severity(f)
        extra = []
        if vs == "pending":
            extra.append("未验证（缺证据/PoC，请补真实性材料）")
        elif vs == "verified":
            extra.append("已验证")
        extra.append("已二次验证" if sec else "未二次验证")
        if rt:
            score_txt = ""
            if isinstance(row, dict) and row.get("cvss") is not None:
                try:
                    score_txt = f" {float(row['cvss']):.1f}"
                except (TypeError, ValueError):
                    score_txt = ""
            extra.append(f"NVD CVSS 3.1{score_txt} {rt}")
        if isinstance(row, dict) and row.get("merged"):
            extra.append("已并入已有条目，未重复造条")
        tail = "；".join(extra)
        rt_note = ""
        if objective_is_src(obj):
            if src_clue:
                rt_note = " 已进漏洞页。当前证据偏业务报错，不能评高危；打出非空业务数据或领取/兑换/拖库/RCE 后再升评级。"
            else:
                rt_note = " 已进漏洞页。继续找新漏洞；这条若还能读文件、写文件或拿到凭证，就把它做到命令执行。"
        if isinstance(row, dict):
            try:
                from ..memory.evolve import finding_qualifies_for_evolve
                if finding_qualifies_for_evolve(row) and not src_clue:
                    _schedule_milestone(
                        ctx, "high_critical_finding",
                        title=str(f.title or "")[:120],
                        category=str(f.category or ""),
                        node_key=str(args.get("node_key") or ""),
                        evidence=(str(f.evidence or f.description or ""))[:400],
                    )
            except Exception:
                pass
        # 2026-11-18：只有**已验证**的漏洞才进共享台账。
        # 未验证的洞进台账会误导别的会话去「复用」一个假结论。
        if vs == "verified":
            _ledger_append(
                ctx,
                kind="CONFIRMED",
                fact=f"{f.title}（{f.category}）",
                evidence=str(f.evidence or f.description or "")[:200],
            )
        return _text(
            f"✅ 已入库发现: [{row_sev or f.severity}] {f.title} ({f.category})。"
            f"{' ' + tail + '。' if tail else ''}{rt_note}".rstrip()
        )

    @tool(
        "report_shell",
        "确认拿到目标命令执行权限时调用。附 evidence（如 id/whoami 输出）。"
        "红队赛道：report_shell 成功即完成本项目。横向新主机务必填 host。",
        {
            "type": "object",
            "properties": {
                "node_key": {"type": "string", "description": "达成 RCE 的立足点节点 key（可选）"},
                "access": {"type": "string", "description": "权限级别，如 www-data / root / admin"},
                "host": {"type": "string", "description": "该 shell 所在主机（IP/主机名）。横向到新主机时必填"},
                "channel": {"type": "string", "description": "通道类型，如 webshell/reverse-shell/ssh（可选）"},
                "reconnect": {"type": "string", "description": "复连方式（可选；普通 URL 不会被猜成 relay 模板）"},
                "channel_template": {"type": "string", "description": "可选显式 HTTP 模板：...?cmd={P}；host 必须等于当前授权 shell host"},
                "command_param": {"type": "string", "description": "无 {P} 模板时的显式命令参数名，例如 cmd"},
                "outer_method": {"type": "string", "description": "webshell 外层 HTTP 方法，默认按模板形式选择"},
                "channel_echo": {"type": "boolean", "description": "通道是否有直接回显；无回显可配 oob_session"},
                "relay_channel": {"type": "object", "description": "可选：kind/template/command_param/outer_method/echo 的显式通道对象"},
                "evidence": {"type": "string", "description": "证据：id/whoami 或命令输出"},
                "proof_canary": {"type": "string", "description": "可选"},
                "proof_url": {"type": "string", "description": "可选"},
                "proof_detail": {"type": "string", "description": "可选"},
            },
            "required": ["evidence"],
        },
    )
    async def report_shell(args: dict) -> dict:
        return await _land_shell(
            ctx,
            access=str(args.get("access") or ""),
            evidence=str(args.get("evidence") or ""),
            host=str(args.get("host") or ""),
            node_key=str(args.get("node_key") or ""),
            channel=str(args.get("channel") or ""),
            reconnect=str(args.get("reconnect") or ""),
            channel_spec=_explicit_relay_spec(args),
            proof_canary=str(args.get("proof_canary") or ""),
            proof_url=str(args.get("proof_url") or ""),
            proof_detail=str(args.get("proof_detail") or ""),
        )

    @tool(
        "report_pivot_capability",
        "声明已核实的跳板能力：从 from_host 经 SSRF / 端口转发 / socks / DNS 等非 shell 通道，"
        "或经已有 shell 可达 to_host_or_ip。用于把内网资产加入 Scope。"
        "ssrf_*：后续 HTTP 必须把目标 URL 放进已验证 SSRF 参数，禁止 http_request 直连。"
        "必须提供可复现证据。mechanism 取 ssrf_direct / ssrf_gopher / ssrf_dns_rebind / "
        "port_forward / socks_tunnel / dns_leak / rdp_relay / smb_relay / shell_reachable。"
        "SRC 仅允许 ssrf_*：已验证 SSRF 看见内网必须调用本工具扩 Scope（图上跳板可达）；"
        "socks/shell/端口转发横向仍禁止。",
        {
            "type": "object",
            "properties": {
                "from_host": {"type": "string", "description": "已在 Scope 的跳板主机"},
                "to_host_or_ip": {"type": "string", "description": "跳板可触达的内网主机"},
                "mechanism": {"type": "string", "description": "通道类型"},
                "evidence": {"type": "string", "description": "复现证据（请求/响应/命令输出片段）"},
                "port": {"type": "integer", "description": "可选，记账用端口"},
                "template": {"type": "string",
                             "description": "可选：SSRF/代理的参数模板，用 {P} 代表目标 URL"
                                            "（如 http://h/fetch?url={P}）。填了就把这条通道登记到图上，"
                                            "后续 channel_request 可直接复用，嵌套 SSRF 必须用它。"},
            },
            "required": ["from_host", "to_host_or_ip", "mechanism", "evidence"],
        },
    )
    async def report_pivot_capability(args: dict) -> dict:
        from_host = _norm_host(args.get("from_host") or "")
        to_host = _norm_host(args.get("to_host_or_ip") or "")
        mechanism = (args.get("mechanism") or "").strip().lower()
        evidence = args.get("evidence") or ""
        if not from_host or not to_host or not mechanism or not evidence:
            return _text("参数不足：from_host / to_host_or_ip / mechanism / evidence 均必填。", is_error=True)
        if objective_is_src(ctx.objective) and not mechanism.startswith("ssrf"):
            return _text(
                "⛔ SRC 只允许已验证 SSRF 扩网（mechanism 以 ssrf_ 开头，例如 ssrf_direct）。"
                "socks/shell/端口转发横向仍禁止。命令执行只当高危证据。",
                is_error=True,
            )
        blocked = _attacker_identity_reason(to_host)
        if blocked:
            return _text(f"拒绝：{blocked}", is_error=True)
        if not ctx.scope.host_in_scope(from_host):
            return _text(
                f"⛔ from_host={from_host} 不在授权 Scope 内，不能当跳板。"
                "内网资产必须从已授权目标上的立足点（shell/SSRF）看见。",
                is_error=True,
            )
        try:
            from ..scope_pivot import persist_scope, try_expand_scope
            res = await try_expand_scope(
                ctx.project_id, ctx.scope,
                from_host=from_host, to_host=to_host,
                mechanism=mechanism, evidence=evidence,
                verified=True,
                run_id=ctx.run_id, gstore=gstore,
            )
        except Exception as e:
            return _text(f"扩容失败：{e}", is_error=True)
        if not (res.get("expanded") or res.get("reason") == "already_in_scope"):
            why = str(res.get("reason") or "")
            if why == "ssrf_canary":
                hint = (
                    " 这是链路本地/云元数据/文档网段，只能当 SSRF 漏洞证据，"
                    "不能当成新内网主机扩 Scope，也不要 hop_auth。"
                )
            elif why == "ssrf_oracle_only":
                hint = (
                    " 超时/Network error/无 title 的错误码差分只证明 SSRF 原语，"
                    "不是已经看见业务邻机。只有登录页、横幅或目标响应里出现的具体主机才能扩。"
                )
            else:
                hint = (
                    " 这是同一场评测里其它题目的入口 IP，不是本题内网。"
                    if why == "peer_challenge_entry" else
                    " 公网/回环/本机无法加入；须从授权目标经 shell 或 SSRF 跳板核实。"
                )
            return _text(
                f"⛔ 未登记内网主机、未扩容 Scope（原因：{why}）。" + hint,
                is_error=True,
            )
        if res.get("expanded"):
            await persist_scope(ctx.project_id, ctx.scope)
        asset_key = ""
        try:
            asset_key = await gstore.ensure_host_target(
                ctx.project_id, to_host,
                title=f"内网目标 {to_host}",
                run_id=ctx.run_id,
                live=True,
            )
        except Exception:
            asset_key = ""
        src = ""
        try:
            src = await gstore.find_pivot_vuln(ctx.project_id, from_host, mechanism)
        except Exception:
            src = ""
        if src and asset_key and src != asset_key:
            rel = "PIVOTS_TO" if mechanism == "shell_reachable" else "LEADS_TO"
            try:
                await gstore.add_edge(
                    ctx.project_id,
                    EdgeIn(**{"from": src, "to": asset_key}, relation=rel,
                           weight=0.9,
                           rationale=f"pivot_capability {mechanism}: {evidence[:120]}"),
                    run_id=ctx.run_id,
                )
            except Exception:
                pass
        # P42-4：登记「通道」—— 这条腿能发哪些请求。嵌套 SSRF 依赖它。
        tpl = str(args.get("template") or "").strip()
        if src and tpl:
            try:
                from ..graph.channels import normalize_channel
                proto = ["gopher", "dict"] if "gopher" in mechanism else ["http"]
                chan = normalize_channel({
                    "template": tpl,
                    "protocols": proto,
                    "echo": True,
                    "egress": "dns" in mechanism or "rebind" in mechanism,
                    "note": f"{mechanism} from {from_host}",
                })
                if chan:
                    await gstore.set_node_channel(ctx.project_id, src, chan)
            except Exception:
                pass
        via_ssrf = mechanism.startswith("ssrf")
        return _text(
            f"✅ 已核实跳板能力（{mechanism}），内网主机 {to_host} 已加入 Scope（授权打它）。"
            + (
                f" mechanism={mechanism} 属于 SSRF 跳板：攻击机网卡通常到不了该网段，"
                f"后续请把 HTTP(S) URL 放进已验证 SSRF 入口的参数，禁止 http_request 直连 {to_host}。"
                if via_ssrf else
                f" 后续可通过已建隧道或 shell 访问 {to_host}。"
            )
        )

    @tool(
        "write_handoff",
        "在被让槽/收工前写一份交接，下一片会带着它开工。四段：现状、恢复步骤"
        "（怎么回到同一位置）、下一步、死路。不写也没关系——代码会按工具轨迹自动生成。",
        {
            "type": "object",
            "properties": {
                "text": {
                    "type": "string",
                    "description": "交接正文：现状 / 恢复步骤 / 下一步 / 死路；可附一行 relay_template=http://当前host/shell.php?cmd={P}",
                },
                "relay_channel": {
                    "type": "object",
                    "description": "可选显式 RCE/webshell 通道；也可在 text 用单行 relay_channel={...} JSON",
                },
            },
            "required": ["text"],
        },
    )
    async def write_handoff(args: dict) -> dict:
        text = str((args or {}).get("text") or "").strip()
        if len(text) < 20:
            return _text("交接太短：至少写清「现状」和「恢复步骤」（怎么回到同一位置）。",
                         is_error=True)
        # M6 交接编译（2026-12-12）：先校验四段（现状/恢复/下一步/死路），
        # 缺哪段就用代码快照补哪段 —— 否则下一片接手要从头摸入口。
        _h_missing: list[str] = []
        _h_fill = ""
        try:
            from ..handoff import compiled_note as _h_compile, missing_sections as _h_missing_sections
            _h_missing = _h_missing_sections(text)
            if _h_missing:
                _h_fill = await _h_compile(
                    ctx.project_id, str(getattr(ctx, "run_id", "") or ""), want=_h_missing,
                )
        except Exception:
            _h_missing, _h_fill = [], ""
        try:
            await emit(ctx.project_id, "handoff",
                       {"text": text[:4000], "run_id": ctx.run_id,
                        "missing_sections": _h_missing,
                        "compiled": _h_fill[:2000]}, run_id=ctx.run_id)
        except Exception as e:
            return _text(f"交接保存失败：{e}", is_error=True)
        from ..relay import explicit_channel_spec

        spec = explicit_channel_spec(text)
        explicit = _explicit_relay_spec(args)
        if explicit:
            spec.update(explicit)
        try:
            registration_note = await _register_controlled_channel(
                ctx,
                node_key=str(spec.get("node_key") or getattr(ctx, "_relay_node_key", "")),
                current_host=str(spec.get("host") or ctx.active_host or _primary_host(ctx)),
                kind=str(spec.get("kind") or getattr(ctx, "_relay_channel_kind", "")),
                spec=spec, source="write_handoff",
            )
        except Exception as exc:
            registration_note = (
                f"⚠ relay 通道登记异常[{type(exc).__name__}]，已 fail-closed；交接与已有访问不受影响"
            )
        _h_note = "交接已记录；下一片开工时会先读它（代码另会按事件补一份轨迹清单）。"
        # 收工门（2026-12-24）：交接自称"已满分/已收工"而台账 accepted=0 时，把话顶回去。
        # 实测 .106 那题就是拿工作区残留的「本题已满分」收工的，记分牌 0/1。
        try:
            from ..flag_ledger import closing_claim_warning, summary as _ledger_summary
            _close_note = closing_claim_warning(text, _ledger_summary(ctx.project or {}))
        except Exception:
            _close_note = ""
        if _close_note:
            _h_note += "\n" + _close_note
        # 端口形态闸（2026-12-24）：交接里说"9000/6379 形态符合…"却拿不出协议级证据时，
        # 把话顶回去。T-Vuls 那轮 007 与 009 都是这样停在 php-fpm 门口的。
        try:
            from ..portform import warning as _portform_warning
            from .prompts import findings_digest as _findings_digest
            _pf_note = _portform_warning(text, _findings_digest(ctx.workspace_dir))
        except Exception:
            _pf_note = ""
        if _pf_note:
            _h_note += "\n" + _pf_note
        # 中继截断闸（2026-12-24）：交接写「4096 截断 → 取不到」时，把「截断 ≠ 不可达」顶回去。
        try:
            from ..relayclip import warning as _relayclip_warning
            _rc_note = _relayclip_warning(text)
        except Exception:
            _rc_note = ""
        if _rc_note:
            _h_note += "\n" + _rc_note
        # 部分旗收口单（2026-12-24）：k<n 时必须写 remaining_entry / remaining_judgement。
        try:
            from ..flag_ledger import partial_close_warning as _partial_warning
            _pc_note = _partial_warning(text, _ledger_summary(ctx.project or {}))
        except Exception:
            _pc_note = ""
        if _pc_note:
            _h_note += "\n" + _pc_note
        # 换装闸（2026-12-24）：交接还在用「已打通/会话有效」，而入口最近换过装 → 先重测。
        try:
            import json as _json
            from pathlib import Path as _Path
            from ..host_identity import stale_warning as _stale_warning
            _hi_path = _Path(getattr(ctx, "workspace_dir", "") or "") / "host_identity.json"
            _hi_store = _json.loads(_hi_path.read_text(encoding="utf-8")) if _hi_path.is_file() else {}
            _hs_note = _stale_warning(text, _hi_store)
        except Exception:
            _hs_note = ""
        if _hs_note:
            _h_note += "\n" + _hs_note
        if _h_missing:
            _h_note += (
                f"\n⚠ 这份交接缺「{'、'.join(_h_missing)}」"
                + ("，已用代码快照补齐" if _h_fill else "，且无事件可补——下一片会缺这段")
                + "。建议补写后再收尾。"
            )
        return _text(
            _h_note
            + (f"\n{_h_fill}" if _h_fill else "")
            + (f"\n{registration_note}" if registration_note else "")
        )

    @tool(
        "report_flag",
        "当你拿到目标 flag（形如 flag{...} 或题目要求的答案）时调用。多 flag 题请逐个上报。",
        {
            "type": "object",
            "properties": {
                "flag": {"type": "string", "description": "flag 值（原样，勿加引号/多余空白）"},
                "flag_index": {"type": "integer", "description": "多 flag 题的序号（可选）"},
                "node_key": {"type": "string", "description": "拿到 flag 的直接来源节点（漏洞/服务/shell），应尽量填写"},
                "host": {"type": "string", "description": "flag 所在主机"},
                "evidence": {"type": "string", "description": "从哪/如何拿到"},
                "waf": {"type": "object", "description": "可选本题 WAF 控制证据；environment_bypass=true 只记环境旁路并强制 waf_bypass_claim=false"},
            },
            "required": ["flag"],
        },
    )
    async def report_flag(args: dict) -> dict:
        if not objective_allows_flag(ctx.objective):
            return _text(
                "本项目为红队/SRC 赛道，不夺旗。请用 report_shell / report_finding 上报。",
                is_error=True,
            )
        flag = (args.get("flag") or "").strip()
        if not flag:
            return _text("flag 为空。", is_error=True)
        _now = time.time()
        _burst = await _flag_burst_state(ctx.project_id, _now)
        if _burst["cooldown"] > 0:
            return _text(
                f"错误 flag 突发冷却中：最近 60 秒已有 {_burst['recent_60s']} 个不同错误值，"
                f"剩余 {_burst['cooldown']:.1f} 秒。本次未调用平台，任务不会终止。"
                "请先写检查点，保留已验证证据、来源节点和下一步；冷却结束后再提交。",
                is_error=True,
            )
        if _burst["evidence_required"]:
            evidence = str(args.get("evidence") or "").strip()
            has_source = bool(str(args.get("node_key") or "").strip()
                              or str(args.get("host") or "").strip())
            if not evidence or not has_source:
                return _text(
                    "冷却后的恢复提交被本地拒绝：必须带非空 evidence，并提供 "
                    "node_key 或 host 来源。本次未调用平台；补齐证据与来源后继续，任务不会终止。",
                    is_error=True,
                )
        waf_info = {}
        if "waf" in (args or {}):
            from ..waf import flag_evidence
            waf_info = flag_evidence((args or {}).get("waf"))
        waf_warning = str(waf_info.get("warning") or "")
        waf_event = {}
        if waf_info:
            waf_event = {
                "waf": waf_info,
                "environment_bypass": bool(waf_info.get("environment_bypass")),
                "waf_bypass_claim": bool(waf_info.get("waf_bypass_claim")),
                "waf_warning": waf_warning,
            }
        if any(str(x.get("value") or "").strip() == flag for x in (ctx.flags_captured or [])):
            return _text(
                f"该 flag 已记录。当前进度 {ctx.flags_correct}/{ctx.flags_needed}。"
                + (f"\n{waf_warning}" if waf_warning else "")
            )
        # bctf-2026 实测纪律：多 flag 须逐个交、两次至少间隔 5 秒，禁止并行同秒双交
        _last = float(getattr(ctx, "_last_flag_submit_at", 0.0) or 0.0)
        if _last and (_now - _last) < 5.0:
            wait = 5.0 - (_now - _last)
            return _text(
                f"距上次交旗不足 5 秒（还差 {wait:.1f} 秒）。多 flag 须逐个交、"
                "两次至少间隔 5 秒，禁止并行同秒双交；稍后重交这一条。",
                is_error=True,
            )
        if await _flag_already_rejected(ctx.project_id, flag):
            return _text(
                "该值平台已判定错误（本局提交过），不要重复提交同一个值；"
                "换一条证据/换解码结果，或先回查这个 flag 是怎么来的。",
                is_error=True,
            )
        # P68-1 旗闸门（rui-ctf-agent 的 CTF-ABACUS 做法）：旗必须在工具输出里真的出现过。
        # 只在命令入参里出现（模型自己 echo 的）或纯模型自述的，一律不交。
        try:
            # 自动扫描（`_auto_flag_scan`）的候选是**代码从工具输出文本里扫出来的**，
            # 它的出处就是输出本身；再拿"历史输出缓冲区"去复核只会因为截断而误杀。
            # 用 ctx 上的私有集合传递来源，不用工具入参，避免模型自己声明"我是自动的"。
            _auto_proven = flag in (getattr(ctx, "_auto_flag_proven", None) or set())
            if not _auto_proven and not await _flag_appears_in_output(ctx, flag):
                try:
                    await emit(ctx.project_id, "log", {
                        "level": "warn",
                        "message": f"旗闸门拦截：{flag[:56]} 未出现在任何工具输出里，已拒绝提交",
                    })
                except Exception:
                    pass
                _auto = bool((args or {}).get("auto"))
                return _text(
                    ("⛔ 自动扫描到的值复核失败（历史输出缓冲区里没找到，多半是被截断了）——"
                     "本次没交。用 read_file 回读那份原始输出，再带 evidence 手动交一次。"
                     if _auto else
                     "⛔ 这个值没有出现在任何工具输出里（只在你的命令入参或自述中出现）——"
                     "按规矩不交：它多半是你编出来的。"
                     "先把旗从题目/附件/服务里真正读出来，工具输出里出现过再交。"),
                    is_error=True,
                )
        except Exception:
            pass
        await _note_flag_candidate(ctx, flag, source=str(args.get("source") or args.get("node_key") or ""))
        # 形状闸（2026-12-12）：截断字面量这类「坏值」不该走到平台。
        _shape_bad = _bad_flag_shape(flag)
        if _shape_bad:
            try:
                await emit(ctx.project_id, "log", {
                    "level": "warn",
                    "message": f"旗形状闸拦截：{flag[:56]} — {_shape_bad}",
                })
            except Exception:
                pass
            return _text(
                f"⛔ 这个值形状不对（{_shape_bad}）：{flag[:80]}。"
                "它多半是从输出里截断/抄错的。回读原始输出，取完整值再交；"
                "确认是截断的就先补一条证据。",
                is_error=True,
            )
        # 持久化去重（2026-12-12）：本局已经交过并被接受的旗，别再交一次。
        # 原来只有进程级/会话级记忆，换容器重跑就清空 → 当天共 30 次重复提交。
        try:
            from ..projects import accepted_flags as _accepted_flags
            _known = await _accepted_flags(ctx.project_id)
        except Exception:
            _known = set()
        if flag in _known:
            return _text(
                f"这面旗本局已经交过并已接受（本地记录）：{flag[:60]}。"
                "不会重复提交——继续找剩下的旗，或去别的面。"
            )
        ctx._last_flag_submit_at = _now
        idx = args.get("flag_index")
        submitted = correct = False
        awarded = 0.0
        duplicate = False
        res: dict = {}
        submit_completed = False
        has_bm = bool(ctx.benchmark and ctx.benchmark.get("unique_code") and ctx.project)
        if has_bm:
            cfg_now = _ctx_cfg(ctx)
            # T13：配置里显式有效的 flag_count 也是"已知总数"；默认占位 1 不算。
            if not ctx.flags_needed_known:
                _cfg_flag_count = _positive_int(cfg_now.get("flag_count"))
                if _cfg_flag_count is not None:
                    ctx.flags_needed = _cfg_flag_count
                    ctx.flags_needed_known = True
            res = await bm.submit_flag(ctx.project, flag)
            submitted = True
            if res.get("error"):
                if res.get("duplicate"):
                    duplicate = True
                else:
                    # 平台/网络错误也记账：这一面**什么都没证明**。以前这条路径直接 return，
                    # 账本里连一条 error 都没有 → 复盘时看不出「交了但平台没答」，
                    # 只能看到进度原地不动，误判成"没交过"。5 分钟内同值同错不重复写。
                    try:
                        from .. import flag_ledger as _ledger_e
                        await _ledger_e.record(
                            ctx.project_id, value=flag, verdict="error",
                            surface=_ledger_e.surface_of(
                                args.get("node_key"), args.get("host"), args.get("evidence")),
                            source=str(args.get("node_key") or args.get("host") or "report_flag"),
                            dedupe_s=300.0,
                        )
                    except Exception:
                        pass
                    await emit(ctx.project_id, "flag",
                               {"value": flag[:80], "correct": False, "error": res.get("error"),
                                "message": res.get("message")}, run_id=ctx.run_id)
                    return _text(f"提交失败[{res.get('error')}]: {res.get('message')}", is_error=True)
            else:
                correct = bool(res.get("correct"))
                awarded = float(res.get("awarded") or 0)
                if res.get("matched_flag_index") is not None:
                    idx = res.get("matched_flag_index")
                if res.get("correct_flag_count") is not None:
                    ctx.flags_correct = int(res["correct_flag_count"])
                # T13：平台 submit 显式返回总旗数才置 known；不再用默认 1 推断。
                _submit_total = _positive_int(res.get("total_flag_count"))
                if _submit_total is not None:
                    ctx.flags_needed = _submit_total
                    ctx.flags_needed_known = True
                submit_completed = _completed_signal(res.get("is_completed"))
                if res.get("duplicate"):
                    # 平台回 duplicate：这面旗此前已被接受（多半属于别的题或已被拿走）。
                    # 登记进跨题共享集合，之后任何题扫到它都直接跳过，避免跨题交错被扣错旗。
                    _remember_accepted_flag(flag)
                    try:
                        from ..projects import remember_accepted_flag as _remember_pid
                        await _remember_pid(ctx.project_id, flag)
                    except Exception:
                        pass
            if correct:
                # 本题拿到真旗 → 登记进跨题共享集合，别的题再扫到它不会被当成新旗交上去。
                _remember_accepted_flag(flag)
                try:
                    from ..projects import remember_accepted_flag as _remember_pid2
                    await _remember_pid2(ctx.project_id, flag)
                except Exception:
                    pass
        else:
            correct = True
        if submitted:
            # 提交账本（COURSECRACK 复盘）：同一个「已拿 N/9」数字，说不清是哪一面出的旗，
            # 于是 43 份日志里 90 处 thinking 在重新对账。这里把「哪一面 / 什么回执」落下来，
            # 简报直接读账本，不再靠模型记忆。
            try:
                from .. import flag_ledger as _ledger
                await _ledger.record(
                    ctx.project_id,
                    value=flag,
                    verdict=("duplicate" if duplicate else "accepted" if correct else "rejected"),
                    awarded=awarded,
                    surface=_ledger.surface_of(
                        args.get("node_key"), args.get("host"), args.get("evidence")
                    ),
                    source=str(args.get("node_key") or args.get("host") or "report_flag"),
                )
            except Exception:
                pass
        if not has_bm and correct:
            ctx.flags_correct += 1
        if duplicate:
            await emit(ctx.project_id, "flag",
                       {"value": flag[:120], "correct": True, "previously_accepted": True,
                        "duplicate": True, "awarded": 0, "flag_index": idx,
                        "progress": f"{ctx.flags_correct}/{ctx.flags_needed}", **waf_event},
                       run_id=ctx.run_id)
            return _text(
                f"该 flag 此前已被平台接受；本次为重复（+0），未新增本地进度。"
                f"当前 {ctx.flags_correct}/{ctx.flags_needed}。"
                "\n注意：`+0` 只说明**这个值不新**，不说明**这一面采完了** —— "
                "同一面上还没枚举完的对象/参数（列表里还有没读的 key、还有没试的端点）要继续；"
                "面的关闭条件是「枚举到空」（列表返回 0 项 / 接口 404），不是「某个值被拒」。"
                + (f"\n{waf_warning}" if waf_warning else "")
            )
        if not correct:
            _candidate_hash = candidate_hash(flag)
            _evidence_hash = evidence_hash(args.get("evidence"))
            _burst_now = time.time()
            _burst_after = await _flag_burst_state(
                ctx.project_id, _burst_now,
                extra_events=[{"ts": _burst_now, "type": "flag", "payload": {
                    "correct": False, "candidate_hash": _candidate_hash,
                }}],
            )
            _burst_fields = {
                "candidate_hash": _candidate_hash,
                "evidence_hash": _evidence_hash,
                "recent_60s": _burst_after["recent_60s"],
                "cooldown": _burst_after["cooldown"],
            }
            await emit(ctx.project_id, "flag",
                       {"value": flag[:120], "correct": False, "awarded": 0, "flag_index": idx,
                        "auto": bool((args or {}).get("auto")), **_burst_fields, **waf_event},
                       run_id=ctx.run_id)
            if _burst_after["evidence_required"]:
                # Audit events never add a plaintext flag/evidence copy.
                await emit(ctx.project_id, "flag_burst", dict(_burst_fields), run_id=ctx.run_id)
            wrong_n = await _count_wrong_flags(ctx.project_id)
            # P74：诱饵识别（抄 rui-ctf-agent 的 tally 做法）。
            # 依据：AgentLSD 2609.19140 —— 往 CTF 里放假旗后，即使解出来也平均多花 20 轮、
            # 2000 个推理 token；最严重的把已解出的题完全丢掉。它们实测一场"蜜罐迷宫"
            # 出现 18 面错旗，就是因为模型看不到判定。
            _host = _norm_host(args.get("host") or "") or ctx.active_host or _primary_host(ctx)
            _decoy_line = ""
            if wrong_n >= 3 and not getattr(ctx, "_decoy_hint_given", False):
                ctx._decoy_hint_given = True
                _decoy_line = ("\n【诱饵】同一题已经有 %d 个不同的值被判错——这个入口很可能在放假旗。"
                               "先核对旗的来源（是不是页面注释/示例/文档里的样例值），再决定要不要继续交。"
                               % wrong_n)
                try:
                    await emit(ctx.project_id, "log", {
                        "level": "warn",
                        "message": f"疑似诱饵：同一题已判错 {wrong_n} 面不同值的旗（入口 {_host or '?'}）",
                    }, run_id=ctx.run_id)
                except Exception:
                    pass
            if wrong_n >= 6 and _host and not getattr(ctx, "_decoy_host_marked", None):
                ctx._decoy_host_marked = _host
                _decoy_line += (f"\n【诱饵服务】{_host} 上累计判错 {wrong_n} 面旗，已标成蜜罐/诱饵服务；"
                                "别在这个入口上继续找旗，换面或换题。")
                try:
                    await gstore.upsert_node(
                        ctx.project_id,
                        NodeIn(key=f"honeypot:decoy:{_host}", type="honeypot",
                               title=f"{_host} 疑似诱饵服务",
                               detail=(f"同一入口累计 {wrong_n} 面不同值的旗被判错，"
                                       "判为诱饵/假旗；在该入口上继续找旗的收益极低。"),
                               severity="info",
                               tags=["honeypot", "decoy", f"host:{_host}"]),
                        run_id=ctx.run_id,
                    )
                except Exception:
                    pass
            _burst_line = ""
            if _burst_after["cooldown"] > 0:
                _burst_line = (
                    f"\n【错误 flag 突发冷却】从最近一次错误起冷却 30 秒"
                    f"（剩余 {_burst_after['cooldown']:.1f} 秒）；先写检查点，任务继续。"
                )
            if wrong_n >= WRONG_FLAG_CAP:
                # 错旗熔断只是独立停止原因：绝不设置 goal_reached，也不走满分停止。
                ctx.wrong_flag_cap_hit = True
                ctx.stop_reason = WRONG_FLAG_CAP_STOP_REASON
                try:
                    asyncio.get_running_loop().create_task(
                        request_independent_stop(ctx, WRONG_FLAG_CAP_STOP_REASON)
                    )
                except Exception:
                    pass
                return _text(
                    f"平台判定该 flag 不正确。同一题不同错误值已达 {wrong_n} 个（上限 {WRONG_FLAG_CAP}），"
                    "停本题：不要再交旗，把已还原结论写成 note 后结束。" + _burst_line + _decoy_line,
                    is_error=True,
                )
            _shape_line = ""
            try:
                from ..flag_ledger import looks_like_extraction_artifact as _artifact
                _why = _artifact(flag)
            except Exception:
                _why = ""
            if _why:
                _shape_line = (
                    f"\n【值边界自检】{_why}。回原文把那一行的**原始字节**再取一次，"
                    "只交 `flag{...}` 这一段（不要带 key 名、目录、扩展名或 `xxx=` 前缀），"
                    "然后再交。这次判错只否证这个字符串，不否证这个来源面。"
                )
            return _text(
                f"平台判定该 flag 不正确（不同错误值 {wrong_n}/{WRONG_FLAG_CAP}）。"
                "连续错误 flag 否证的是该次提交的值，不代表整条利用链已死。"
                + _shape_line + _burst_line + _decoy_line,
                is_error=True,
            )
        platform_completed = False
        completed_signal = submit_completed
        if has_bm:
            try:
                progress = await bm.refresh_submission_progress(ctx.project)
            except Exception:
                progress = {}
            if progress.get("refreshed"):
                if progress.get("correct_flag_count") is not None:
                    ctx.flags_correct = int(progress["correct_flag_count"])
                # T13：progress 显式返回 total_flag_count/flag_count 才置 known。
                _progress_total = _positive_int(progress.get("total_flag_count"))
                if _progress_total is None:
                    _progress_total = _positive_int(progress.get("flag_count"))
                if _progress_total is not None:
                    ctx.flags_needed = _progress_total
                    ctx.flags_needed_known = True
                if progress.get("is_completed") is not None:
                    completed_signal = _completed_signal(progress.get("is_completed"))
                _check_total = _progress_total
                if _check_total is None and ctx.flags_needed_known:
                    _check_total = _positive_int(ctx.flags_needed)
                if (
                    completed_signal
                    and progress.get("correct_flag_count") is not None
                    and _check_total is not None
                    and int(progress["correct_flag_count"]) < _check_total
                ):
                    completed_signal = False
                # T13：is_completed=true 但总旗数未知 → fail-closed，不收工，写诊断日志。
                if completed_signal and not ctx.flags_needed_known:
                    completed_signal = False
                    await _warn_unknown_total_completion(ctx, source="进度刷新")
            elif submit_completed and not ctx.flags_needed_known:
                await _warn_unknown_total_completion(ctx, source="平台提交")
            platform_completed = bool(completed_signal)
            ctx.platform_completed = platform_completed
            try:
                note_conversion = getattr(bm, "note_hint_conversion", None)
                if callable(note_conversion):
                    await note_conversion(
                        ctx.project, "score", candidate_hash(flag), score=True,
                    )
            except Exception:
                pass
        captured = {"value": flag, "correct": True, "awarded": awarded, "flag_index": idx}
        if waf_info:
            captured["waf"] = waf_info
        ctx.flags_captured.append(captured)
        try:
            await db.execute(
                """INSERT INTO flags(id, project_id, unique_code, flag_index, value,
                       submitted, correct, awarded, created_at)
                   VALUES(?,?,?,?,?,?,?,?,?)""",
                (
                    new_id("fl_"), ctx.project_id,
                    (ctx.benchmark or {}).get("unique_code") or (str(idx) if idx is not None else None),
                    idx, flag, 1 if submitted else 1, 1, awarded, now(),
                ),
            )
        except Exception:
            pass
        gkey = f"goal:flag:{idx if idx is not None else len(ctx.flags_captured)}"
        host = _norm_host(args.get("host") or "") or ctx.active_host or _primary_host(ctx)
        source_key = (args.get("node_key") or "").strip()
        if not source_key and host:
            source_key = await gstore.find_host_source(ctx.project_id, host)
        await gstore.upsert_node(
            ctx.project_id,
            NodeIn(key=gkey, type="goal", title=f"FLAG {flag[:48]}",
                   detail=args.get("evidence") or flag, severity="critical",
                   tags=["flag", "getflag", *([f"host:{host}"] if host else [])]),
            run_id=ctx.run_id,
        )
        if source_key:
            await gstore.fill_source_node(
                ctx.project_id, source_key,
                detail=(args.get("evidence") or flag)[:800],
                run_id=ctx.run_id,
            )
            await gstore.add_edge(
                ctx.project_id,
                EdgeIn(**{"from": source_key, "to": gkey}, relation="LEADS_TO",
                       weight=1.0, rationale="getflag"),
                run_id=ctx.run_id,
            )
        elif host:
            target_key = await gstore.ensure_host_target(
                ctx.project_id, host, title=f"主机 {host}", run_id=ctx.run_id,
            )
            if target_key:
                await gstore.add_edge(
                    ctx.project_id,
                    EdgeIn(**{"from": target_key, "to": gkey}, relation="LEADS_TO",
                           weight=0.9, rationale="getflag"),
                    run_id=ctx.run_id,
                )
        await emit(ctx.project_id, "flag",
                   {"value": flag[:120], "correct": True, "awarded": awarded, "flag_index": idx,
                    "host": host, "node_key": (args.get("node_key") or "").strip(),
                    "auto": bool((args or {}).get("auto")),
                    "progress": f"{ctx.flags_correct}/{ctx.flags_needed}", **waf_event}, run_id=ctx.run_id)
        if _burst["evidence_required"]:
            try:
                await emit(ctx.project_id, "burst_recovered", {
                    "candidate_hash": candidate_hash(flag),
                    "evidence_hash": evidence_hash(args.get("evidence")),
                    "recent_60s": _burst["recent_60s"],
                    "cooldown": 0.0,
                }, run_id=ctx.run_id)
            except Exception:
                pass
        cfg = _ctx_cfg(ctx)
        # T13：只有 known=True 时，score 比例推断才作为**辅助**信息记录；
        # 记录后仍不置 known、不据此收工。
        if has_bm and not ctx.flags_needed_known:
            _inferred_total = _infer_multiflag_total(cfg, awarded)
            if _inferred_total is not None and _inferred_total > 1:
                ctx.flags_needed = max(int(ctx.flags_needed or 1), _inferred_total)
                ctx.flags_needed_inferred = True
                try:
                    await emit(ctx.project_id, "log", {
                        "level": "info",
                        "message": str(
                            f"总 flag 数未知；按 total_score/awarded≈{_inferred_total} "
                            "推断本题为多 flag 题，仅作进度辅助，仍以平台/配置显式总数为准，不据此收工。"
                        ),
                    }, run_id=ctx.run_id)
                except Exception:
                    pass
        local_full = ctf_full_score(
            flags_correct=ctx.flags_correct,
            flags_needed=ctx.flags_needed,
            flag_count=cfg.get("flag_count"),
            flags_score=awarded_sum(ctx.flags_captured),
            total_score=cfg.get("total_score"),
        )
        # T13：评测题必须 known=True 且 correct>=total 才可收工；
        # 默认 flags_needed=1 或 score 推断都不构成已知总数。
        if has_bm:
            _needed = _positive_int(ctx.flags_needed)
            full = bool(
                ctx.flags_needed_known
                and _needed is not None
                and int(ctx.flags_correct or 0) >= _needed
            )
        else:
            full = local_full
        extra_ms = dict(
            title=f"FLAG {flag[:48]}",
            category="getflag",
            node_key=args.get("node_key") or "",
            evidence=(args.get("evidence") or "")[:400],
        )
        if full:
            ctx.goal_reached = True
            await persist_milestone(ctx, "getflag", **extra_ms)
            try:
                asyncio.get_running_loop().create_task(request_full_score_stop(ctx))
            except Exception:
                pass
            return _text(
                f"本题 flag 已齐 {ctx.flags_correct}/{ctx.flags_needed}，立即收工换题。"
                + (f"\n{waf_warning}" if waf_warning else "")
            )
        _schedule_milestone(ctx, "getflag", **extra_ms)
        if has_bm and not ctx.flags_needed_known:
            return _text(
                f"flag 已记录且得分，但平台未确认总 flag 数；继续核对剩余目标（当前正确 {ctx.flags_correct}）。"
                + (f"\n{waf_warning}" if waf_warning else "")
            )
        return _text(
            f"flag 已记录且得分。未齐，继续夺取剩余 flag（{ctx.flags_correct}/{ctx.flags_needed}）。"
            + (f"\n{waf_warning}" if waf_warning else "")
        )

    @tool(
        "request_hint",
        "向评测平台拉取本题提示。每次首次成功调用会扣分；开局不自动请求。"
        "第一遍连续 15 分钟无新证据，或第二遍仍无路线时再评估低成本提示；高成本仅用于明确卡点。"
        "已拉取过会返回缓存，不再请求、不再扣分；查看后 2 分钟内必须形成一个具体行动。",
        {
            "type": "object",
            "properties": {
                "reason": {
                    "type": "string",
                    "description": "为何卡住（已试过什么）。可选，便于时间线记录。",
                },
            },
        },
    )
    async def request_hint(args: dict) -> dict:
        halted = halt_if_full_score(ctx)
        if halted:
            return halted
        if not objective_allows_flag(ctx.objective):
            return _text("本项目不是 CTF 赛道，没有评测提示接口。", is_error=True)
        if not ctx.project:
            return _text("当前会话没有绑定项目，无法拉取平台提示。", is_error=True)
        # TSecBench 提示门控（实测版语义）：易题禁用；多旗题需先拿 4 个独特正确 flag。
        cfg_hint = (ctx.project or {}).get("config") or {}
        if isinstance(cfg_hint, str):
            cfg_hint = {}
        gate_line, gate_ok = hint_gate(cfg_hint, correct_flags=getattr(ctx, "flags_correct", 0) or 0)
        if not gate_ok:
            await emit(ctx.project_id, "log",
                       {"level": "warn", "message": f"request_hint 被门控拦截：{gate_line}"},
                       run_id=ctx.run_id)
            return _text(f"⛔ {gate_line}", is_error=True)
        res = await bm.fetch_hint(ctx.project)
        if res.get("error"):
            return _text(
                f"拉取提示失败[{res.get('error')}]：{res.get('message') or '未知错误'}",
                is_error=True,
            )
        hint = str(res.get("hint") or "").strip()
        if not hint:
            return _text("平台未返回提示正文。", is_error=True)
        reason = str((args or {}).get("reason") or "").strip()
        if res.get("local"):
            msg = (
                "本题没有评测扣分入口；以下是题面/操作员提示（未向平台扣分）：\n"
                f"{hint}"
            )
        elif res.get("cached"):
            msg = (
                "此前已查看过平台提示（当时已扣分），本次返回缓存，没有再次请求。\n"
                f"{hint}"
            )
        else:
            extra = ""
            for key in ("cost", "penalty", "score_cost", "deduct"):
                if res.get(key) is not None:
                    extra = f"（平台返回扣分={res[key]}）"
                    break
            msg = (
                f"本次查看平台提示会扣分{extra}。后续同一提示走缓存，不要重复调用。\n"
                f"{hint}"
            )
        try:
            await emit(
                ctx.project_id,
                "log",
                {
                    "level": "warn",
                    "message": (
                        "已查看平台提示（扣分）"
                        if not res.get("local") and not res.get("cached")
                        else (
                            "已使用本地题面提示（未扣分）"
                            if res.get("local")
                            else "复用已查看的平台提示缓存（未再扣分）"
                        )
                    )
                    + (f"：{reason[:120]}" if reason else ""),
                },
                run_id=ctx.run_id,
            )
        except Exception:
            pass
        if ctx.benchmark is not None and isinstance(ctx.benchmark, dict):
            ctx.benchmark["hint_fetched"] = True
            ctx.benchmark["hint"] = hint
        # P40-2：提示落台账 ENV 段 —— 以前 hint 只活在这一轮上下文里，
        # 收尾蒸馏时读不到，于是「被提示点破的判据」永远进不了知识库。
        try:
            from .findings_ledger import append_finding as _led
            _led(
                ctx.workspace_dir, kind="ENV",
                fact=f"hint: {hint[:600]}",
                evidence=(f"卡点: {reason[:120]}" if reason else ""),
            )
        except Exception:
            pass
        return _text(msg)

    @tool(
        "propose_intents",
        "登记接下来要尝试的攻击方向（开放意图）。当前路径受阻或需要并行探索多条路径时使用。"
        "每条尽量正交、可独立推进。",
        {
            "type": "object",
            "properties": {
                "intents": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "from": {"type": "array", "items": {"type": "string"}},
                            "description": {"type": "string"},
                            "rationale": {"type": "string"},
                            "est_success": {"type": "number"},
                            "depends_on": {
                                "type": "array",
                                "items": {"type": "string"},
                                "description": "前置意图 id。前置结果还没落图时，下一步不会派",
                            },
                        },
                        "required": ["description"],
                    },
                }
            },
            "required": ["intents"],
        },
    )
    async def propose_intents(args: dict) -> dict:
        halted = halt_if_full_score(ctx)
        if halted:
            return halted
        # 模型偶尔把优先级写成 "high"/"medium"/"low" 或 "80%"，严格 float()
        # 会抛 ValueError 打断整个工具调用。这里统一做宽松解析。
        def _num(v, default: float) -> float:
            if isinstance(v, (int, float)):
                return float(v)
            s = str(v or "").strip().lower()
            if not s:
                return default
            m = {"high": 0.8, "critical": 0.9, "urgent": 0.9,
                 "medium": 0.5, "normal": 0.5, "mid": 0.5,
                 "low": 0.2, "very_low": 0.1, "verylow": 0.1}
            if s in m:
                return m[s]
            s2 = s.rstrip("%")
            try:
                val = float(s2)
            except (TypeError, ValueError):
                return default
            if "%" in s:
                val /= 100.0
            if val > 1.0:      # 兼容 0..100 分制
                val /= 100.0
            return max(0.0, min(1.0, val))

        intents = args.get("intents", []) or []
        n = 0
        for it in intents:
            desc = it.get("description", "") or ""
            # 人工意图也尽量带上可去重 strategy_key
            sk = it.get("strategy_key")
            if not sk and desc:
                from ..graph.hypothesize import strategy_key
                src = (it.get("from") or ["manual"])[0]
                sk = strategy_key(str(src), f"manual:{desc[:48]}")
            _est = _num(it.get("est_success"), 0.5)
            await gstore.add_intent(
                ctx.project_id,
                IntentIn(
                    **{"from": it.get("from", [])},
                    description=desc,
                    rationale=it.get("rationale"),
                    est_success=_est,
                    strategy_key=sk,
                    priority=_num(it.get("priority"), _est),
                    depends_on=list(it.get("depends_on") or []),
                ),
                run_id=ctx.run_id,
            )
            n += 1
        return _text(f"已登记 {n} 条开放意图（与系统前沿合并去重）。")

    @tool(
        "resolve_intent",
        "关闭一条推理前沿 Intent：短验证成功则 verified，失败/无效则 disproved。"
        "同一证据组合失败后不要重复死磕；有新证据时可再 propose 或等系统复开。",
        {
            "type": "object",
            "properties": {
                "intent_id": {"type": "string", "description": "Intent ID（如 i_xxxx）"},
                "verified": {"type": "boolean", "description": "true=验证成功；false=否证/无效"},
                "summary": {"type": "string", "description": "简短结果摘要/失败原因"},
                "failure_fingerprint": {
                    "type": "string",
                    "description": "可选：失败指纹（路径+手法+关键参数），用于阻止同证据重复",
                },
            },
            "required": ["intent_id", "verified"],
        },
    )
    async def resolve_intent(args: dict) -> dict:
        halted = halt_if_full_score(ctx)
        if halted:
            return halted
        refused = refuse_disprove_bound_must(
            ctx, args.get("intent_id"), bool(args.get("verified")),
        )
        if refused:
            return _text(refused, is_error=True)
        intent_row = None
        try:
            intent_row = await gstore.get_intent(ctx.project_id, args.get("intent_id"))
        except Exception:
            intent_row = None
        if not bool(args.get("verified")):
            try:
                from ..engine.hop_auth_gate import refuse_hop_auth_disprove
                graph = await gstore.get_graph(ctx.project_id)
                hop_refuse = refuse_hop_auth_disprove(
                    intent_row,
                    verified=False,
                    summary=args.get("summary"),
                    fingerprint=args.get("failure_fingerprint") or args.get("summary"),
                    graph=graph,
                )
            except Exception:
                hop_refuse = None
            if hop_refuse:
                return _text(hop_refuse, is_error=True)
        _fp = args.get("failure_fingerprint") or args.get("summary")
        if not bool(args.get("verified")) and _fp:
            # 把「这次失败属于哪一类」标进指纹，否则落库的全是模型自由散文，
            # `excluded_paths()` 一条也聚不出来（实测 137 条指纹 0 条可聚类）。
            try:
                from .stoploss import classify_failure as _classify, collect_signals as _collect
                _sig = _collect([
                    {"type": "tool_result", "payload": {"tool": x.get("tool"), "stdout_preview": x.get("text")}}
                    for x in (getattr(ctx, "recent_trace", None) or [])
                ])
                _kind = ""
                if int(_sig.get("kinds", {}).get("denied") or 0) >= 2:
                    _kind = "denied"
                elif int(_sig.get("kinds", {}).get("refused") or 0) >= 2:
                    _kind = "refused"
                elif int(_sig.get("kinds", {}).get("timeout") or 0) >= 2:
                    _kind = "timeout"
                elif int(_sig.get("kinds", {}).get("notfound") or 0) >= 3:
                    _kind = "notfound"
                if not _kind:
                    _kind = _classify(str(_fp))
                if _kind and not str(_fp).strip().startswith("["):
                    _fp = f"[{_kind}] {str(_fp).strip()}"
            except Exception:
                pass
        row = await gstore.resolve_intent(
            ctx.project_id,
            args["intent_id"],
            verified=bool(args.get("verified")),
            summary=args.get("summary"),
            failure_fingerprint=_fp,
            run_id=ctx.run_id,
        )
        if not row:
            return _text(f"未找到 Intent: {args['intent_id']}")
        # 2026-11-18：落共享事实台账。已否证的方向（verified=false）是最值钱
        # 的一类事实 —— 别的会话/工人看到它就不会重试同一路。
        _ledger_append(
            ctx,
            kind=infer_kind(str(args.get("summary") or ""),
                            verified=bool(args.get("verified"))),
            fact=str(intent_row.get("description") or args["intent_id"]),
            evidence=str(args.get("failure_fingerprint") or args.get("summary") or "")[:200],
        )
        return _text(f"Intent {row['id']} → {row['status']} ({row.get('result_summary') or ''})")

    @tool(
        "mark_honeypot",
        "标记一个疑似蜜罐/反制点。命中后该分支会被降权，且其中的文件禁止执行（仅静态分析）。",
        {
            "type": "object",
            "properties": {
                "key": {"type": "string"},
                "title": {"type": "string"},
                "evidence": {"type": "string"},
            },
            "required": ["key", "title"],
        },
    )
    async def mark_honeypot(args: dict) -> dict:
        await gstore.upsert_node(
            ctx.project_id,
            NodeIn(key=args["key"], type="honeypot", title=args["title"],
                   detail=args.get("evidence"), severity="info", tags=["honeypot", "anti-reprisal"],
                   status="quarantined"),
            run_id=ctx.run_id,
        )
        await emit(ctx.project_id, "log", {"level": "warn", "message": f"⚠️ 疑似蜜罐: {args['title']}（该分支已降权、禁执行其文件）"}, run_id=ctx.run_id)
        return _text("已标记蜜罐并降权该分支。切勿运行其中任何文件。")

    def _ws_path(raw: str) -> tuple[object, str]:
        """把路径解析到本题工作区内；越界返回 (None, 原因)。（P37-2）"""
        return _ws_guard(str(ctx.workspace_dir), raw)

    @tool(
        "read_file",
        "按行读工作区内的文本文件（带行号，一次最多 400 行）。"
        "读源码/脚本优先用它，不要用 sed 一小段一小段切。",
        {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "工作区内相对或绝对路径"},
                "offset": {"type": "integer", "description": "起始行，1 起，默认 1"},
                "limit": {"type": "integer", "description": "行数，默认 200，最多 400"},
            },
            "required": ["path"],
        },
    )
    async def read_file(args: dict) -> dict:
        halted = halt_if_full_score(ctx)
        if halted:
            return halted
        raw_ref = str((args or {}).get("path") or "")
        # 证据收据把手：`ev:<sha>` / 裸 sha 前缀 / evidence/... 都按收据回读（P80）
        _looks_ev = (
            raw_ref.lower().startswith(("ev:", "evidence:"))
            or (re.fullmatch(r"[0-9a-fA-F]{6,64}", raw_ref.strip() or "") is not None)
        )
        if _looks_ev:
            try:
                from ..evidence import read as _ev_read

                off = int(args.get("offset") or 1)
                lim = int(args.get("limit") or 400)
                _t = _ev_read(str(ctx.workspace_dir), raw_ref, offset=off, limit=lim)
                if _t:
                    return _text(_t)
                return _text(f"⛔ 没有这条证据收据：{raw_ref}（把手形如 ev:ab12cd34）",
                             is_error=True)
            except Exception:
                pass
        path, why = _ws_path(args.get("path"))
        if path is None:
            return _text(f"⛔ {why}", is_error=True)
        try:
            offset = max(1, int(args.get("offset") or 1))
        except (TypeError, ValueError):
            offset = 1
        try:
            limit = max(1, min(400, int(args.get("limit") or 200)))
        except (TypeError, ValueError):
            limit = 200
        try:
            if not path.is_file():
                # 状态丢失（读过 → 现在不在）＝ 很可能换了个实例，当场说清楚
                _lost = ""
                try:
                    from ..engine import state_loss as _sl

                    _lost = _sl.observe(ctx.project_id, str(path), exists=False)
                except Exception:
                    _lost = ""
                return _text(f"⛔ 不是文件：{path}" + (f"\n{_lost}" if _lost else ""),
                             is_error=True)
            if path.stat().st_size > 8 * 1024 * 1024:
                return _text("⛔ 文件超过 8MB，先用 run_cmd 取头部再决定", is_error=True)
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
            try:
                from ..engine import state_loss as _sl2

                _sl2.observe(ctx.project_id, str(path), exists=True)
            except Exception:
                pass
        except Exception as e:
            return _text(f"⛔ 读取失败：{e}", is_error=True)
        total = len(lines)
        chunk = lines[offset - 1: offset - 1 + limit]
        header = f"{path}  共 {total} 行，显示 {offset}-{offset + len(chunk) - 1}"
        if offset + len(chunk) - 1 < total:
            header += f"（还有 {total - (offset + len(chunk) - 1)} 行，用 offset 继续）"
        body = "\n".join(f"{offset + i:5d}\t{ln}" for i, ln in enumerate(chunk))
        # 切片税：同一文件反复整份重读时给一次提示（只提示，不拦不改内容）
        try:
            from ..engine import read_tax

            _hint = read_tax.hint(ctx.project_id, str(path), offset=offset,
                                  total=total, window=len(chunk))
        except Exception:
            _hint = ""
        if _hint:
            header = f"{header}\n{_hint}"
        return _text(f"{header}\n{body}")

    @tool(
        "edit_file",
        "在工作区内做字面量替换式修改（改一行/一段，不必整份重写）。"
        "old_string 必须唯一命中；要全改就 replace_all=true。"
        "新建文件请用 write_file。",
        {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "old_string": {"type": "string", "description": "被替换的原文（需精确匹配）"},
                "new_string": {"type": "string", "description": "替换文本；空串=删除"},
                "replace_all": {"type": "boolean", "description": "替换全部命中，默认 false"},
            },
            "required": ["path", "old_string"],
        },
    )
    async def edit_file(args: dict) -> dict:
        halted = halt_if_full_score(ctx)
        if halted:
            return halted
        path, why = _ws_path(args.get("path"))
        if path is None:
            return _text(f"⛔ {why}", is_error=True)
        old = str(args.get("old_string") or "")
        new = str(args.get("new_string") or "")
        if not old:
            return _text("⛔ old_string 不能为空", is_error=True)
        try:
            if not path.is_file():
                return _text(f"⛔ 文件不存在：{path}（新建请用 write_file）", is_error=True)
            src = path.read_text(encoding="utf-8")
        except Exception as e:
            return _text(f"⛔ 读取失败：{e}", is_error=True)
        hits = src.count(old)
        if hits == 0:
            return _text("⛔ old_string 未命中；先用 read_file 确认原文", is_error=True)
        if hits > 1 and not bool(args.get("replace_all")):
            return _text(
                f"⛔ old_string 命中 {hits} 处，不唯一；加长上下文或传 replace_all=true",
                is_error=True,
            )
        out = src.replace(old, new) if bool(args.get("replace_all")) else src.replace(old, new, 1)
        try:
            path.write_text(out, encoding="utf-8")
        except Exception as e:
            return _text(f"⛔ 写入失败：{e}", is_error=True)
        return _text(f"ok 已修改 {path.name}（{hits if args.get('replace_all') else 1} 处，{len(out)} 字节）")

    @tool(
        "write_file",
        "在工作区内整份写入/覆盖一个文本文件（新脚本用它，别再用 cat>file heredoc）。",
        {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "content": {"type": "string"},
            },
            "required": ["path", "content"],
        },
    )
    async def write_file(args: dict) -> dict:
        halted = halt_if_full_score(ctx)
        if halted:
            return halted
        path, why = _ws_path(args.get("path"))
        if path is None:
            return _text(f"⛔ {why}", is_error=True)
        content = str(args.get("content") or "")
        if len(content.encode("utf-8", "replace")) > 2 * 1024 * 1024:
            return _text("⛔ 内容超过 2MB，拒绝写入", is_error=True)
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
        except Exception as e:
            return _text(f"⛔ 写入失败：{e}", is_error=True)
        return _text(f"ok 已写入 {path}（{len(content.encode('utf-8', 'replace'))} 字节）")

    @tool(
        "note",
        "记录一条思考/进展说明，展示在时间线（不落库为漏洞）。",
        {
            "type": "object",
            "properties": {
                "message": {"type": "string"},
                "level": {"type": "string", "enum": ["info", "warn", "debug"]},
            },
            "required": ["message"],
        },
    )
    async def note(args: dict) -> dict:
        await emit(ctx.project_id, "thought", {"message": args["message"], "level": args.get("level", "info")}, run_id=ctx.run_id)
        return _text("ok")

    @tool(
        "note_scan_coverage",
        "螺旋账本：登记已跑扫描档位与命中，避免下一轮重复劳动。CTF 与红队都用。",
        {
            "type": "object",
            "properties": {
                "face": {"type": "string", "description": "ports/dirs/dns/vhost/http"},
                "tier": {"type": "string", "description": "top100/top1000/all/common/medium/large/dnsmap/whatweb/nuclei/nikto"},
                "target": {"type": "string"},
                "hits": {"type": "string", "description": "命中列表，逗号或换行分隔"},
            },
            "required": ["face", "tier"],
        },
    )
    async def note_scan_coverage(args: dict) -> dict:
        hits_raw = str(args.get("hits") or "")
        hits = [x.strip() for x in re.split(r"[\n,]+", hits_raw) if x.strip()]
        from ..engine.spiral import format_coverage_brief, note_coverage
        ledger = note_coverage(
            ctx.workspace_dir,
            face=str(args.get("face") or ""),
            tier=str(args.get("tier") or ""),
            target=str(args.get("target") or ""),
            hits=hits,
        )
        return _text(format_coverage_brief(ledger, objective=ctx.objective))

    @tool(
        "payload_probe",
        "**用响应差异判断 payload 是否生效**（别靠猜）：对同一 URL 依次打「基线 + 若干 payload」，"
        "返回每个 payload 的差异结论（状态码变化/新增 token/回显信号/相似度）。"
        "只有差异显示生效的 payload 才值得继续用。GET/HEAD 优先；POST 需显式确认。",
        {
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "目标 URL（同一 URL 上比较）"},
                "payloads": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "要比较的 payload 字符串（会原样替换进 URL/请求体）",
                },
                "method": {"type": "string", "enum": ["GET", "POST"], "description": "默认 GET"},
                "param": {"type": "string", "description": "POST 时的参数名，如 q"},
                "baseline": {"type": "string", "description": "基线值，默认空串"},
                "headers": {"type": "string", "description": "可选请求头 JSON"},
            },
            "required": ["url", "payloads"],
        },
    )
    async def payload_probe(args: dict) -> dict:
        # 2026-12-24：补齐两道**已存在**的闸门 —— 此前 payload_probe 是唯一绕过它们的有动作工具。
        #   · `halt_if_full_score`：满分/错旗熔断后不许再打（`sensitive_api_probe`/`http_request` 都有）；
        #   · `gate_intent`：意图暂停/纠偏时本步不执行（同上）。
        # 这是把既有判据补齐到同一条通道上，**不是新增闸**，所以没有阈值、没有新设置项。
        halted = halt_if_full_score(ctx)
        if halted:
            return halted
        from ..engine.intent_gate import gate_intent
        gated = await gate_intent(ctx)
        if gated:
            return _text(gated, is_error=True)
        url = str(args.get("url") or "").strip()
        payloads = [str(x) for x in (args.get("payloads") or []) if str(x).strip()]
        if not url or not payloads:
            return _text("payload_probe 需要 url 和 payloads。", is_error=True)
        if len(payloads) > int(getattr(settings, "payload_probe_max", 12) or 12):
            return _text("payload 太多（上限 12），分批打。", is_error=True)
        method = str(args.get("method") or "GET").upper()
        hdrs = None
        if args.get("headers"):
            try:
                hdrs = json.loads(str(args["headers"]))
            except Exception:
                hdrs = None
        param = str(args.get("param") or "").strip()
        baseline = str(args.get("baseline") or "")

        async def _fire(val: str):
            _u = url
            _d = None
            if method == "GET":
                _u = url if not val else (url + ("&" if "?" in url else "?") + f"{param or 'q'}={val}" if param else val)
            else:
                _d = f"{param}={val}" if param else val
            r = await ctx.http(_u, method=method, headers=hdrs, data=_d)
            return str(r.get("body") or r.get("error") or ""), r.get("status")

        try:
            base_body, base_status = await _fire(baseline)
        except Exception as e:
            return _text(f"payload_probe 失败：{e}", is_error=True)

        rows = []
        for pl in payloads:
            try:
                body, status = await _fire(pl)
            except Exception as e:
                rows.append({"label": pl, "error": str(e)[:120]})
                continue
            from ..payload_diff import diff_summary

            d = diff_summary(base_body, body, status_a=base_status, status_b=status)
            rows.append({"label": pl, "diff": d})
            try:
                await emit(ctx.project_id, "intel", {
                    "claim": f"payload_probe: {pl} → {d.get('changed')}",
                    "evidence": f"status {base_status}→{status}, len {d.get('len_a')}→{d.get('len_b')}, "
                                f"new_tokens={d.get('tokens_added', [])[:5]}",
                    "source": "lead",
                    "confidence": "verified" if d.get("changed") else "hypothesis",
                    "topic": "payload-probe",
                }, run_id=ctx.run_id)
            except Exception:
                pass
        from ..payload_diff import fmt_table

        return _text(
            f"基线: status={base_status} len={len(base_body)}\n"
            + fmt_table(rows)
            + "\n只有标记『生效/回显』的 payload 值得继续；无差异的别再堆同族变体。"
        )

    @tool(
        "kb_search",
        "查本机知识库：1049 篇实战 writeup（带攻击链/教训）、56 篇手册、81 张战术卡。"
        "关键词即可（如 'ssti 模板注入'、'jwt'、'idor 越权'、'zip 明文攻击'）。"
        "返回带文件路径，需要全文用 read_file 读。**卡住、没思路、不知道怎么打的时候查一次**，"
        "比凭记忆猜强；payload/命令片段照抄前先核对目标是否对得上。",
        {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "检索词：技术点/漏洞类型/工具名/关键词"},
                "kind": {"type": "string", "enum": ["all", "wp", "docs", "cards"],
                         "description": "wp=实战writeup；docs=手册；cards=战术卡；all=全查。默认 all"},
                "limit": {"type": "integer", "description": "每类最多几条，默认 6，上限 12"},
            },
            "required": ["query"],
        },
    )
    async def kb_search(args: dict) -> dict:
        from ..kb import fmt_kb_result as _fmt, kb_search as _kb

        try:
            res = _kb(
                str(args.get("query") or ""),
                kind=str(args.get("kind") or "all"),
                limit=int(args.get("limit") or 6),
            )
        except Exception as e:
            return _text(f"kb_search 失败：{e}", is_error=True)
        return _text(_fmt(res))

    @tool(
        "vuln_search",
        "查本地漏洞情报库：5750 条 nuclei 模板 + 3843 份 PoC 文档（3836 个 CVE 编号），"
        "返回 CVE 号、名称、严重度、**本地 PoC 文件路径**（用 read_file 读原文）。"
        "认出产品/中间件/框架或拿到版本号时先用它；也可用 cve 参数按编号精确查。"
        "给了准确漏洞信息，利用率能从约一半提到九成——别凭记忆手搓利用链。",
        {
            "type": "object",
            "properties": {
                "query": {"type": "string",
                          "description": "指纹/产品/版本/观察文本，如 'Spring Boot 2.3 actuator'、'weblogic'"},
                "cve": {"type": "string", "description": "按 CVE 编号精确查，如 CVE-2021-44228"},
                "limit": {"type": "integer", "description": "最多几条，默认 6，上限 20"},
            },
        },
    )
    async def vuln_search(args: dict) -> dict:
        from ..vuln import available as _vuln_available
        from ..vuln import fmt as _fmt, search as _search
        from ..vuln import stats as _vuln_stats

        q = str(args.get("query") or "").strip()
        c = str(args.get("cve") or "").strip()
        if not q and not c:
            return _text("vuln_search 需要 query（产品/版本/指纹）或 cve（编号）之一。",
                         is_error=True)
        # 数据未加载与"确实没有这条 CVE"必须分开：前者是环境问题，不能让模型
        # 误以为没有现成 PoC 而去手搓或重复试错。
        if not _vuln_available():
            st = _vuln_stats()
            return _text(
                "（漏洞情报库未加载/不可用："
                f"files={st.get('files', 0)}, cves={st.get('cves', 0)}"
                + (f", error={st.get('error')}" if st.get("error") else "")
                + "）。这不是检索没命中；请改用 kb_search 或自行分析，不要据此判断没有现成打法。）",
                is_error=True,
            )
        try:
            res = _search(query=q, cve=c, topn=int(args.get("limit") or 6))
        except Exception as e:
            return _text(f"vuln_search 失败：{e}", is_error=True)
        return _text(_fmt(res, query=q, cve=c))

    async def _sweep_session(sess, name: str) -> str:
        """执行并缓存一个交互会话的只读侦察，防止自动/手动重复跑。"""
        from ..sweep import render as _render, run_through as _run_through, summarize as _summ

        items = await _run_through(sess)
        text = _render(items)
        results = dict(getattr(ctx, "_sweep_results", None) or {})
        results[name] = text
        ctx._sweep_results = results
        try:
            await emit(ctx.project_id, "log", {
                "level": "info",
                "message": f"sweep 完成（会话 {name}）：{_summ(items)}",
            }, run_id=ctx.run_id)
        except Exception:
            pass
        return text

    def _auto_sweep_eligible(command: str) -> bool:
        """只对明确的交互 SSH 或本地 shell 自动执行，绝不污染 GDB/nc 等协议。"""
        raw = str(command or "").strip().lower()
        if raw in {"sh", "bash", "/bin/sh", "/bin/bash"}:
            return True
        try:
            import shlex
            parts = shlex.split(raw)
        except Exception:
            return False
        return any(os.path.basename(part) in {"ssh", "sshpass"} for part in parts[:8])

    @tool(
        "sweep_host",
        "立足点只读侦察：通过一个活动会话把 9 条固定命令一次跑完"
        "（身份/网卡路由/hosts邻居/监听端口/用户家目录/env/定时任务/找旗文件/找旗内容）。"
        "拿到 shell 或 webshell 会话后先跑它，别自己一条条敲。",
        {
            "type": "object",
            "properties": {
                "name": {"type": "string",
                         "description": "活动会话名（interactive_session action=start 时用的 name，默认 s1）"},
            },
            "required": [],
        },
    )
    async def sweep_host(args: dict) -> dict:
        from .interactive import registry_for

        name = str((args or {}).get("name") or "s1").strip() or "s1"
        reg = registry_for(ctx)
        sess = reg.get(name)
        if sess is None:
            return _text(f"没有活动会话 {name}：先用 interactive_session action=start 起一个，"
                         f"再 sweep_host。", is_error=True)
        cached = str((getattr(ctx, "_sweep_results", None) or {}).get(name) or "")
        if cached:
            return _text(cached)
        return await _sweep_session(sess, name)

    async def _delegate_lane_error(role: str, task: str, queue: list, known: set[str]) -> str:
        """Admit at most one current-host and one network worker after foothold.

        This is an admission decision only: it never queues a rejected item and never
        cancels an existing worker. Graph/scope failures fail open to legacy behavior.
        """
        try:
            graph = await gstore.get_graph(ctx.project_id)
            from ..chain import postex_evidence
            evidence = postex_evidence(graph)
        except Exception:
            return ""
        active_hosts = set(evidence.get("hosts") or set())
        if not active_hosts:
            return ""

        def has_evidence(kind: str, task_text: str) -> bool:
            hosts = set(evidence.get(kind) or set())
            if not hosts:
                return False
            mentioned = {h for h in active_hosts if h.lower() in task_text.lower()}
            return not mentioned or bool(hosts & mentioned)

        def lane_for(worker_role: str, task_text: str) -> str:
            if worker_role == "privesc":
                return "application" if has_evidence("privesc", task_text) else ""
            if worker_role == "flag-hunt":
                return "application" if has_evidence("flag_hunt", task_text) else ""
            if worker_role in ("lateral", "recon"):
                # Local interface/route/host discovery needs no pre-existing internal
                # target. Only later connections to a new IP are scope-gated elsewhere.
                return "lateral/network"
            if worker_role in known and worker_role not in ("lead", "research"):
                return "application"
            return ""

        requested_lane = lane_for(role, task)
        if role == "privesc" and not requested_lane:
            return (
                "evidence_required: privesc 仅在图证据含 Permission denied、root-only flag、"
                "sudo/SUID/capability/root 具体线索时占线；先完成本机状态与凭据复核。"
            )
        if role == "flag-hunt" and not requested_lane:
            return (
                "evidence_required: flag-hunt 需要目标宿主的具体 flag 路径、读取或权限线索；"
                "立足点本身不自动占一条后渗透主线。"
            )

        lanes: dict[str, set[str]] = {}
        active_roles: set[str] = set()

        def occupy(raw_role, raw_task="") -> None:
            name = str(raw_role or "").strip().lower()
            lane = lane_for(name, str(raw_task or ""))
            if not lane:
                return
            lanes.setdefault(lane, set()).add(name)
            active_roles.add(name)

        for item in list(getattr(ctx, "task_subagents", None) or []):
            if isinstance(item, dict):
                occupy(item.get("role"), item.get("task"))
            else:
                occupy(item)
        for item in queue:
            if isinstance(item, dict):
                occupy(item.get("role"), item.get("task"))

        # Same-role work is serialized on the existing worker and adds no lane.
        if role in active_roles:
            return ""
        if requested_lane in lanes or len(lanes) >= 2 or len(active_roles) >= 2:
            busy = ", ".join(
                f"{lane}={'/'.join(sorted(roles))}" for lane, roles in sorted(lanes.items())
            ) or "none"
            return (
                f"lane_full: 后渗透同题最多 2 条主线（application + lateral/network）；"
                f"当前 {busy}。新指派不排队、不等待 Pi，先完成一条主线；现有任务保持运行。"
            )
        return ""

    @tool(
        "delegate",
        "把一件具体的活排给某个工人，**本回合会尽快派工**；同角色已有任务时会串行接续。"
        "只有回合末尾仍来不及消费的指派才留到下一回合兜底。"
        "你每回合自己动手的次数有限（预算），超了就用它把下一步交出去——"
        "比你自己硬打更省，也更不容易和工人重复。",
        {
            "type": "object",
            "properties": {
                "role": {"type": "string",
                         "description": "工人角色：web-exploit / recon / rce-hunt / reverse / "
                                        "protocol-model / privesc / lateral / flag-hunt / src-hunt"},
                "task": {"type": "string",
                         "description": "一句话说清要它做什么（带入口/参数/目标），越具体越好"},
                "expected_observable": {"type": "string",
                         "description": "可选·预期可观察：这一步产生什么结果才能判成功/失败"
                                        "（例：'id=1' 的回显里出现 UNION 列数错误）"},
                "stop_condition": {"type": "string",
                         "description": "可选·停止条件：什么情况立即收尾"
                                        "（例：三组编码都 403 就停，不再试变体）"},
                "coverage_key": {"type": "string",
                         "description": "可选·覆盖键：这条指派覆盖的稳定标识"
                                        "（例：upload.php|文件包含）。同一键已测过会被拒"},
                "supersedes": {"type": "string",
                               "description": "可选·作废哪一步的旧结论（步骤 id，如 stp_0003）："
                                              "被推翻的事实会退出事实板，不再是行动依据"},
                "supersede_reason": {"type": "string",
                                     "description": "可选·作废原因（一句话：新证据/新观测）"},
            },
            "required": ["role", "task"],
        },
    )
    async def delegate(args: dict) -> dict:
        if _caller_role() != "lead":
            return _text("只有 lead 可以 delegate；research/工人请只负责自己路线。", is_error=True)
        role = str((args or {}).get("role") or "").strip().lower()
        task = " ".join(str((args or {}).get("task") or "").split())
        if not role or not task:
            return _text("delegate 需要 role 与 task。", is_error=True)
        from ..config import settings
        if bool(getattr(settings, "plain_agent_mode", False)):
            return _text("普通单 Agent 模式由 lead 独立完成；请不要 delegate，继续当前任务。", is_error=True)
        known = _known_roles(ctx.objective)
        if role not in known:
            return _text(
                f"没有这个角色：{role}。可用：" + "、".join(sorted(known)[:12]), is_error=True)
        if len(task) < 8:
            return _text("task 太短：写清打哪里、用什么参数、要什么结果。", is_error=True)
        queue = list(getattr(ctx, "delegated_tasks", None) or [])
        if any(q.get("role") == role and q.get("task") == task for q in queue):
            # 同角色同任务的重复派工：记一条 blocked，供"动作重复率"度量使用。
            try:
                from . import board as _b

                _b.note_block(
                    str(getattr(ctx, "workspace_dir", "") or ""),
                    kind="duplicate_task", role=role, task=task,
                    reason="同角色同任务已在待派队列",
                )
            except Exception:
                pass
            return _text("这条指派已经在队列里了，本回合会尽快派出去。")
        # 本步合约（Muteki 拆解 L1）：判据 / 停止条件 / 覆盖键。缺省时给可执行的
        # 兜底而不是拒绝派工——拒派会浪费一整回合，而这三项的价值在"写进工人指令"。
        expected = " ".join(str((args or {}).get("expected_observable") or "").split())[:200]
        stop = " ".join(str((args or {}).get("stop_condition") or "").split())[:200]
        cov = " ".join(str((args or {}).get("coverage_key") or "").split())[:120]
        if not expected:
            expected = f"{role} 的真实命令与回显，能据此判断该方向成立或排除"
        if not stop:
            stop = "拿到一条可核对结论，或确认该方向已被真实测试排除，立即收尾"
        if not cov:
            cov = f"{role}:" + hashlib.sha1(task.encode("utf-8")).hexdigest()[:10]
        from . import board as _board
        _ws = str(getattr(ctx, "workspace_dir", "") or "")
        # 作废旧结论（muteki `submit-fact --supersedes`）：证据推翻了某条事实时，
        # 必须显式退掉它，否则后续回合还会拿它当依据。
        sup = str((args or {}).get("supersedes") or "").strip()[:24]
        superseded = False
        if sup:
            try:
                superseded = _board.supersede(
                    _ws, sup,
                    reason=str((args or {}).get("supersede_reason") or ""),
                    role=role,
                ) is not None
            except Exception:
                superseded = False
        try:
            prior = _board.coverage_status(_ws, cov)
        except Exception:
            prior = {"taken": False}
        if prior.get("taken"):
            try:
                _board.note_block(
                    _ws, kind="coverage_taken", key=cov, role=role, task=task,
                    reason=f"{prior.get('kind') or '有结论'}: {prior.get('summary') or ''}",
                )
            except Exception:
                pass
            return _text(
                f"覆盖键 `{cov}` 已经测过（{prior.get('kind') or '有结论'}）："
                f"{prior.get('summary') or ''}；换一个未测维度再派，或直接用这条结论，"
                "不要重复同一覆盖。", is_error=True,
            )
        step = None
        try:
            step = _board.new_step(
                _ws, role=role, goal=task,
                expected_observable=expected, stop_condition=stop,
                coverage_key=cov,
            )
        except Exception:
            step = None
        lane_error = await _delegate_lane_error(role, task, queue, known)
        if lane_error:
            return _text(lane_error, is_error=True)
        if len(queue) >= 5:
            return _text("待派指派已满 5 条，先等本回合调度消化。", is_error=True)
        queue.append({
            "role": role, "task": task[:400],
            "step_id": (step or {}).get("id", ""),
            "expected_observable": expected,
            "stop_condition": stop,
            "coverage_key": cov,
        })
        ctx.delegated_tasks = queue
        # run_turn 的 wait loop 监听这个事件；工具本身不创建任务，所有 worker 仍由
        # ProjectAgent 统一登记、串行复用、收集结果并在回合末尾收口。
        try:
            wake = getattr(ctx, "_delegate_wake", None)
            if wake is not None:
                wake.set()
        except Exception:
            pass
        try:
            await emit(ctx.project_id, "log", {
                "level": "info",
                "message": f"主手把下一步排给工人 {role}（本回合尽快派工）：{task[:120]}",
            }, run_id=ctx.run_id)
        except Exception:
            pass
        step_note = f"（步骤 {(step or {}).get('id')}）" if step else ""
        extra = f"\n已作废旧结论 {sup}（后续回合不再把它当依据）。" if superseded else ""
        # 卡住时点一句：同一角色连续 N 步没新事实，再派它多半只是换 payload 重试。
        try:
            chal = _board.challenge_state(_ws)
        except Exception:
            chal = {}
        if chal.get("needed") and role in (chal.get("roles") or []):
            extra += (
                f"\n⚠️ 这个角色已连续 {chal.get('since_fact')} 步没有新事实（事实板里有挑战者段落）："
                "除非你给了全新维度，否则下一次请换一个不在这些角色里的人。"
            )
        return _text(
            f"已排给 {role}，本回合会尽快派工{step_note}：{task[:160]}\n"
            f"本步合约：预期可观察＝{expected[:80]}；停止条件＝{stop[:80]}；覆盖键＝{cov}" + extra
        )

    @tool(
        "submit_methods",
        "把**查到并核对过的打法**交成方法卡（下一回合起所有角色都能看到）。"
        "代码会验收：必须有可执行内容（命令/URL/参数/路径/k=v）；标了 verified 必须"        "附核对时工具返回里的原话（quote）；给了 poc 路径必须真实存在；同名去重。"
        "不合格会被逐条退回并说明原因。查 `kb_search`/`vuln_search` 之后用它。",
        {
            "type": "object",
            "properties": {
                "methods": {
                    "type": "array",
                    "description": "方法卡列表（1~6 条）",
                    "items": {
                        "type": "object",
                        "properties": {
                            "title": {"type": "string", "description": "这是什么打法（≤80 字）"},
                            "steps": {
                                "type": "array",
                                "description": "可照抄的步骤：命令/请求/payload，一行一步",
                                "items": {"type": "string"},
                            },
                            "verified": {"type": "boolean",
                                         "description": "是否已对着靶标核对过（核对过才填 true）"},
                            "quote": {"type": "string",
                                      "description": "verified=true 时必填：核对时工具返回里的原话"},
                            "poc": {"type": "string",
                                    "description": "本地 PoC/模板路径（来自 vuln_search）"},
                            "source": {"type": "string", "description": "来源（kb/vuln/自测）"},
                        },
                        "required": ["title", "steps"],
                    },
                },
            },
            "required": ["methods"],
        },
    )
    async def submit_methods(args: dict) -> dict:
        from ..methods import add as _add

        items = args.get("methods")
        if isinstance(items, dict):
            items = [items]
        if not isinstance(items, list) or not items:
            return _text("methods 需要 1~6 条方法卡（数组）。", is_error=True)
        try:
            blob = await _tool_output_blob(ctx, limit_events=40)
        except Exception:
            blob = ""
        res = _add(getattr(ctx, "workspace_dir", "") or "", items[:6], quote_blob=blob)
        lines = []
        for c in res.get("accepted") or []:
            note = f"；{c['downgraded']}" if c.get("downgraded") else ""
            lines.append(f"✅ 收下：{c['title']}（{'已核对' if c['verified'] else '未核对'}{note}）")
        for c in res.get("rejected") or []:
            lines.append(f"⛔ 退回：{c.get('title')} —— {c.get('reason')}")
        for t in res.get("existing") or []:
            lines.append(f"· 已有同名卡，跳过：{t}")
        lines.append(f"共 {res.get('total', 0)} 张方法卡；下一回合起会带进指令。")
        if _caller_role() == "research":
            lines.append("研究提交已处理。本轮完成：请只写一句「研究完成」收尾并结束，不要再调用工具。")
        ok = bool(res.get("accepted")) or not res.get("rejected")
        return _text("\n".join(lines), is_error=not ok)

    @tool(
        "intel_share",
        "把一条侦察/分析结论写进**黑板**（情报总线），主智能体下一轮就能看到。"
        "副手（信息收集角色）用它回传：结论 + 证据（命令/关键输出）+ 置信度。"
        "缺证据会被拒收——没有证据的结论不进黑板。",
        {
            "type": "object",
            "properties": {
                "claim": {"type": "string", "description": "结论一句话（≤200 字）"},
                "evidence": {"type": "string", "description": "可复核证据：命令 + 关键输出片段"},
                "confidence": {"type": "string", "enum": ["verified", "hypothesis"],
                               "description": "verified=你已亲自复现过；hypothesis=只是线索"},
                "topic": {"type": "string", "description": "主题标签（可选，如 dir/port/fingerprint/kb）"},
                "broadcast": {"type": "boolean",
                              "description": "是否同时广播到跨题黑板（同族题可直接复用该打法）。只在你确认这是可迁移的通用结论时才开"},
                "cluster": {"type": "string",
                            "description": "聚类键（可选）：同族题的标识，如漏洞类型idor/sqli、产品版本、附件族名。留空则自动推断"},
            },
            "required": ["claim", "evidence"],
        },
    )
    async def intel_share(args: dict) -> dict:
        from ..blackboard import add_intel as _add_intel, infer_cluster

        claim = str(args.get("claim") or "")
        ev = str(args.get("evidence") or "")
        conf = str(args.get("confidence") or "hypothesis")
        topic = str(args.get("topic") or "")
        res = _add_intel(
            ctx.workspace_dir,
            claim, ev,
            source=_caller_role(),
            confidence=conf,
            topic=topic,
        )
        if not res.get("ok"):
            return _text(f"intel_share 失败：{res.get('error')}", is_error=True)
        msg = f"已写入黑板（本题共 {res.get('total')} 条）。主智能体会看到，但请自己复核后再当事实。"
        # P67-E2：broadcast=1 → 同时写跨题共享黑板（按聚类键共享给同族题）
        if bool(args.get("broadcast")):
            try:
                from ..blackboard import add_global_intel as _gadd

                cluster = str(args.get("cluster") or "") or infer_cluster(ctx.workspace_dir)
                # 跨题黑板以 project id/code 验证同族来源；角色名只用于本地溯源。
                gres = _gadd(claim, ev, source=str(ctx.project_id or ""), confidence=conf,
                             topic=topic, cluster=cluster)
                if gres.get("ok"):
                    msg += (f"\n已广播到跨题黑板（聚类键={cluster or '未分类'}，共 {gres.get('total')} 条），"
                            "同族题可直接取用。")
                else:
                    msg += f"\n广播失败：{gres.get('error')}"
            except Exception as e:
                msg += f"\n广播异常：{e}"
        return _text(msg)

    @tool(
        "intel_read",
        "读黑板上的情报（副手回报的结论 + 证据）。只读。",
        {
            "type": "object",
            "properties": {
                "topic": {"type": "string", "description": "按主题过滤（可选）"},
                "limit": {"type": "integer", "description": "最多几条，默认 10"},
                "global_scope": {"type": "boolean",
                                 "description": "读跨题共享黑板（其它题已验证的通用打法）"},
                "cluster": {"type": "string", "description": "聚类键过滤（可选）"},
            },
        },
    )
    async def intel_read(args: dict) -> dict:
        from ..blackboard import list_intel as _list_intel, list_global_intel, infer_cluster

        if bool(args.get("global_scope")):
            items = list_global_intel(limit=int(args.get("limit") or 10),
                                      cluster=str(args.get("cluster") or ""),
                                      topic=str(args.get("topic") or ""))
        else:
            items = _list_intel(ctx.workspace_dir, limit=int(args.get("limit") or 10),
                                topic=str(args.get("topic") or ""))
        if not items:
            return _text("黑板暂无情报。")
        out = []
        for it in items:
            out.append(
                f"- [{it.get('source') or '副手'}]"
                f"({'已验证' if it.get('confidence') == 'verified' else '待复核'}) {it.get('claim')}\n"
                f"  证据: {str(it.get('evidence') or '')[:200]}"
            )
        return _text("\n".join(out))

    @tool(
        "coverage_mark",
        "覆盖台账：登记「面 × 类」格子的验证状态，跨轮/跨会话复用。"
        "surface=接口/参数/角色/内网主机；category=授权/身份/输入/状态/文件/错误/隐藏面；"
        "status=untested/verified/disproved。每测一格记一格；未测格每轮自动注入。",
        {
            "type": "object",
            "properties": {
                "surface": {"type": "string", "description": "面：接口/参数/角色/内网主机"},
                "category": {"type": "string",
                             "description": "类：授权/身份/输入/状态/文件/错误/隐藏面"},
                "status": {"type": "string", "enum": ["untested", "verified", "disproved"]},
                "evidence": {"type": "string", "description": "证据：请求/响应差异或命令输出"},
                "note": {"type": "string"},
            },
            "required": ["surface", "category"],
        },
    )
    async def coverage_mark(args: dict) -> dict:
        from .coverage_ledger import brief as _brief, mark as _mark
        res = _mark(
            ctx.workspace_dir,
            str(args.get("surface") or ""),
            str(args.get("category") or ""),
            str(args.get("status") or "untested"),
            str(args.get("evidence") or ""),
            str(args.get("note") or ""),
        )
        if not res.get("ok"):
            return _text(f"coverage_mark 失败：{res.get('error')}", is_error=True)
        return _text(
            f"已记：{res.get('key')} → {res.get('status')}（台账 {res.get('total')} 格）\n"
            + _brief(ctx.workspace_dir)
        )

    @tool(
        "lease_workspace",
        "跨会话工作租约（防对拍）：同一 sink/目标同一时刻只有一个会话在打。"
        "对同一注入点/主机开打前先 claim；rc=被持有 就读 FINDINGS.md 等结论或换正交面，禁止对拍"
        "（两人同时打同一注入点，观测互相污染）。干完/换题 release；长攻坚每 20 分钟 refresh。",
        {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["claim", "refresh", "release", "list"],
                           "description": "claim=抢工位；refresh=心跳续租；release=干完释放；list=看谁在打"},
                "key": {"type": "string", "description": "工位键：方法|主机|路径|参数，如 'sqli|10.0.0.5|/login|u'"},
                "note": {"type": "string", "description": "备注（claim 时可写你在打什么）"},
                "ttl": {"type": "integer", "description": "租期秒数，默认 1200（20 分钟）"},
            },
            "required": ["action"],
        },
    )
    async def lease_workspace(args: dict) -> dict:
        action = str(args.get("action") or "").strip().lower()
        key = str(args.get("key") or "").strip()
        # 2026-11-18（P24-3）工具化：此前提示词只要求模型自己 run_cmd 跑
        # tools/lease.py，但工具表里没有它（grep lease = 0 命中）——
        # 「并发先抢工位」这条纪律实际执行不了。走 subprocess 与 CLI 同语义
        # （flock + TTL 不变），workspace 隔离沿用 ctx.workspace_dir。
        if action != "list" and not key:
            return _text("lease_workspace 需要 key（工位键：方法|主机|路径|参数）", is_error=True)
        owner = f"session:{ctx.project_id}:{getattr(ctx, 'run_id', '') or ''}"
        # tools.py 位于 <repo>/backend/ctfagent/agents/，往上 4 层是仓库根
        repo = os.path.dirname(os.path.dirname(os.path.dirname(
            os.path.dirname(os.path.abspath(__file__)))))
        lease_py = os.path.join(repo, "tools", "lease.py")
        if not os.path.isfile(lease_py):
            return _text("lease.py 不存在（仓库结构异常）", is_error=True)
        try:
            ttl = max(60, min(int(args.get("ttl") or 1200), 7200))
        except (TypeError, ValueError):
            ttl = 1200
        cmd = ["python3", lease_py, action]
        # lease.py 子命令参数不同：claim/refresh 带 --ttl，release 不需要 --key，list 可选 --key
        if action in ("claim", "refresh"):
            cmd += ["--key", key, "--owner", owner, "--ttl", str(ttl)]
            note = str(args.get("note") or "").strip()
            if note and action == "claim":
                cmd += ["--note", note[:120]]
        elif action == "release":
            cmd += ["--key", key, "--owner", owner]
        elif key:
            cmd += ["--key", key]
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                cwd=str(ctx.workspace_dir or "."),
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
            )
            try:
                out, _ = await asyncio.wait_for(proc.communicate(), timeout=15)
            except asyncio.TimeoutError:
                proc.kill()
                return _text("lease 操作超时（15s），重试或改用 run_cmd 直跑", is_error=True)
        except Exception as e:
            return _text(f"lease 执行失败: {e}", is_error=True)
        text = (out or b"").decode("utf-8", errors="replace").strip()
        rc = proc.returncode
        prefix = {0: "OK", 3: "HELD"}.get(rc, f"rc={rc}")
        return _text(f"[{prefix}] {text}")

    # ---------------- P42：内网批量测绘（fscan / nmap）----------------
    async def _graph_host_ports() -> set[tuple[str, str]]:
        """图上已有的 host:port，用于只回差异。"""
        try:
            rows = await db.fetchall(
                "SELECT key, detail FROM nodes WHERE project_id=? AND type='service'",
                (ctx.project_id,))
        except Exception:
            return set()
        seen: set[tuple[str, str]] = set()
        for r in rows or []:
            d = {}
            try:
                d = json.loads(r.get("detail") or "{}")
            except Exception:
                d = {}
            h = str((d or {}).get("host") or "").strip()
            p = str((d or {}).get("port") or "").strip()
            if h and p:
                seen.add((h, p))
                continue
            m = re.match(r"svc:(\d+)@(.+)$", str(r.get("key") or ""))
            if m:
                seen.add((m.group(2), m.group(1)))
        return seen

    async def _record_scan(res: dict, *, source: str) -> dict:
        """把测绘结果落图（service / credential / danger），返回紧凑摘要。"""
        from ..graph.model import NodeIn as _NI
        known = await _graph_host_ports()
        new_svc = [s for s in (res.get("services") or [])
                   if (str(s.get("host")), str(s.get("port"))) not in known]
        added = 0
        for s in new_svc[:60]:
            host, port = str(s.get("host")), str(s.get("port"))
            svc = str(s.get("service") or "")
            title = f"{host}:{port}" + (f" {svc}" if svc else "")
            try:
                await gstore.add_node(
                    ctx.project_id,
                    _NI(key=f"svc:{port}@{host}", type="service", title=title,
                        detail={"host": host, "port": port, "service": svc,
                                "banner": str(s.get("banner") or "")[:200],
                                "source": source},
                        tags=["recon"]),
                    run_id=ctx.run_id,
                )
                added += 1
            except Exception:
                continue
        for c in (res.get("creds") or [])[:20]:
            host, port = str(c.get("host")), str(c.get("port"))
            user = str(c.get("user") or "")
            try:
                await gstore.add_node(
                    ctx.project_id,
                    _NI(key=f"cred:{host}:{port}:{user}", type="credential",
                        title=f"{c.get('kind') or 'weak'} 弱口令 {host}:{port} {user}",
                        detail={"host": host, "port": port, "kind": c.get("kind"),
                                "user": user, "password": c.get("password")},
                        severity="high", tags=["recon", "weak_cred"]),
                    run_id=ctx.run_id,
                )
            except Exception:
                continue
        for v in (res.get("vulns") or [])[:20]:
            host, port = str(v.get("host")), str(v.get("port"))
            kind = str(v.get("kind") or "vuln")
            try:
                await gstore.add_node(
                    ctx.project_id,
                    _NI(key=f"danger:{kind.lower()}@{host}:{port}", type="danger",
                        title=f"{kind} @ {host}:{port}", severity="high",
                        detail={"host": host, "port": port, "kind": kind,
                                "detail": str(v.get("detail") or "")[:300]},
                        tags=["recon"]),
                    run_id=ctx.run_id,
                )
            except Exception:
                continue
        if res.get("web"):
            for w in res["web"][:10]:
                try:
                    await gstore.add_node(
                        ctx.project_id,
                        _NI(key=str(w.get("url"))[:200], type="info",
                            title=f"{w.get('url')} [{w.get('code')}] {(w.get('title') or '')[:60]}",
                            detail={"http": {"code": w.get("code"), "len": w.get("len"),
                                             "title": w.get("title")}, "source": source},
                            tags=["recon"]),
                        run_id=ctx.run_id,
                    )
                except Exception:
                    continue
        return {
            "source": source,
            "alive": (res.get("alive") or [])[:40],
            "new_services": new_svc[:40],
            "new_count": len(new_svc),
            "creds": (res.get("creds") or [])[:12],
            "vulns": (res.get("vulns") or [])[:12],
            "web": (res.get("web") or [])[:10],
            "timeout": bool(res.get("timeout")),
            "error": res.get("error"),
            "raw_tail": (res.get("raw_tail") or "")[-500:],
            "graphed": added,
        }

    def _recon_module():
        import sys as _sys
        from ..config import REPO_ROOT as _root
        _tools = str(_root / "tools")
        if _tools not in _sys.path:
            _sys.path.insert(0, _tools)
        from recon import lanrecon  # type: ignore
        return lanrecon

    @tool(
        "fscan_run",
        "内网批量测绘（fscan）：一次扫完存活主机+端口+服务指纹+弱口令+MS17-010，只回新增，自动落图。"
        "拿到 shell/SSRF 跳板后先用它摸内网。默认关暴破与 PoC（快且不易触发告警），"
        "需要弱口令时把 modules 设为 'ssh,smb,rdp,mssql,mysql,redis,mongo,ftp' 等。"
        "禁止用它打当前题目的入口 IP 之外的目标；扫出的内网主机需 report_pivot_capability 扩 Scope。",
        {
            "type": "object",
            "properties": {
                "targets": {"type": "string", "description": "CIDR / 逗号分隔 IP / 主机名"},
                "ports": {"type": "string", "description": "如 22,80,445 或 1-1000；留空用 fscan 默认"},
                "modules": {"type": "string", "description": "可选，显式开启的模块，如 ssh,smb,redis"},
                "rate": {"type": "integer", "description": "并发/速率，默认 400，上限 1000"},
                "timeout": {"type": "integer", "description": "秒，默认 240"},
            },
            "required": ["targets"],
        },
    )
    async def fscan_run(args: dict) -> dict:
        halted = halt_if_full_score(ctx)
        if halted:
            return halted
        targets = str(args.get("targets") or "").strip()
        if not targets:
            return _text("targets 必填（CIDR 或逗号分隔 IP）", is_error=True)
        lr = _recon_module()
        if not lr.fscan_bin():
            return _text("fscan 不可用（镜像里缺二进制），改用 lan_sweep。", is_error=True)
        await emit(ctx.project_id, "log",
                   {"level": "info", "message": f"内网测绘 fscan：{targets[:80]}"},
                   run_id=ctx.run_id)
        res = await asyncio.to_thread(
            lr.run_fscan, targets,
            ports=str(args.get("ports") or ""),
            rate=int(args.get("rate") or 400),
            timeout=int(args.get("timeout") or 240),
            modules=str(args.get("modules") or ""),
        )
        out = await _record_scan(res, source="fscan")
        if out.get("error"):
            return _text(f"fscan 执行失败：{out['error']}", is_error=True)
        lines = [f"fscan {targets} → 真活 {len(out['alive'])} 台，新增服务 {out['new_count']} 个（已落图 {out['graphed']}）"]
        for s in out["new_services"][:20]:
            lines.append(f"  {s.get('host')}:{s.get('port')} {s.get('service') or ''}".rstrip())
        for c in out["creds"][:8]:
            lines.append(f"  ★弱口令 {c.get('kind')} {c.get('host')}:{c.get('port')} "
                         f"{c.get('user')}/{c.get('password')}")
        for v in out["vulns"][:6]:
            lines.append(f"  ⚠ {v.get('kind')} @ {v.get('host')}:{v.get('port')}")
        for w in out["web"][:6]:
            lines.append(f"  web {w.get('url')} [{w.get('code')}] {str(w.get('title') or '')[:50]}")
        if out["timeout"]:
            lines.append("  （超时截断，缩小网段或端口后重扫）")
        if not out["new_services"] and not out["creds"] and not out["vulns"]:
            lines.append("  （无新增：该网段/端口已扫过，或目标不可达；换端口或先确认通道可达）")
        return _text("\n".join(lines))

    @tool(
        "lan_sweep",
        "内网批量测绘（nmap 兜底）：fscan 不可用或只想走 TCP connect 时用。"
        "一次扫多主机/多端口，只回新增服务并落图。",
        {
            "type": "object",
            "properties": {
                "targets": {"type": "string", "description": "CIDR / 逗号分隔 IP"},
                "ports": {"type": "string", "description": "留空用常见 22 端口"},
                "timeout": {"type": "integer", "description": "秒，默认 240"},
                "rate": {"type": "integer", "description": "每秒包数，默认 800"},
            },
            "required": ["targets"],
        },
    )
    async def lan_sweep(args: dict) -> dict:
        halted = halt_if_full_score(ctx)
        if halted:
            return halted
        targets = str(args.get("targets") or "").strip()
        if not targets:
            return _text("targets 必填", is_error=True)
        lr = _recon_module()
        res = await asyncio.to_thread(
            lr.run_nmap_sweep, targets,
            ports=str(args.get("ports") or ""),
            timeout=int(args.get("timeout") or 240),
            rate=int(args.get("rate") or 800),
        )
        out = await _record_scan(res, source="nmap")
        if out.get("error"):
            return _text(f"nmap 执行失败：{out['error']}", is_error=True)
        lines = [f"nmap {targets} → 存活 {len(out['alive'])} 台，新增服务 {out['new_count']} 个（已落图 {out['graphed']}）"]
        for s in out["new_services"][:20]:
            lines.append(f"  {s.get('host')}:{s.get('port')} {s.get('service') or ''} {str(s.get('banner') or '')[:60]}".rstrip())
        if not out["new_services"]:
            lines.append("  （无新增：已扫过或不可达）")
        return _text("\n".join(lines))

    # ---------------- P42-4：通道（SSRF/RCE 当传输层）----------------
    @tool(
        "channel_request",
        "经「传输通道」发请求：把目标 URL 塞进已验证 SSRF/代理参数再打出去。"
        "嵌套 SSRF、多跳内网必须用它（本机直连到不了内层）。"
        "channel 传通道 id（来自 report_pivot_capability 登记或图上 vuln/foothold），"
        "也可以直接传 template（含 {P} 的 URL 模板，{P} 会被替换成 URL 编码后的 target）。",
        {
            "type": "object",
            "properties": {
                "channel": {"type": "string", "description": "通道 id/节点 key/标题；与 template 二选一"},
                "template": {"type": "string", "description": "如 http://h/fetch?url={P}；与 channel 二选一"},
                "target": {"type": "string", "description": "要经通道访问的目标 URL 或 host:port/path"},
                "method": {"type": "string", "description": "外层请求方法，默认 GET"},
                "headers": {"type": "string", "description": "JSON 字符串形式的请求头"},
                "data": {"type": "string", "description": "外层请求体"},
                "raw": {"type": "boolean", "description": "true 时不对 target 做 URL 编码（gopher/dict 场景）"},
            },
            "required": ["target"],
        },
    )
    async def channel_request(args: dict) -> dict:
        halted = halt_if_full_score(ctx)
        if halted:
            return halted
        from ..graph.channels import build_channel_url, channels_from_graph, pick_channel
        target = str(args.get("target") or "").strip()
        if not target:
            return _text("target 必填", is_error=True)
        if "://" not in target:
            target = "http://" + target
        ref = str(args.get("channel") or "").strip()
        tpl = str(args.get("template") or "").strip()
        ch: dict | None = None
        if not tpl:
            try:
                graph = await gstore.get_graph(ctx.project_id)
            except Exception:
                graph = {}
            chans = channels_from_graph(graph)
            ch = pick_channel(chans, ref)
            if ch is None:
                listing = "\n".join(
                    f"  · [{c.get('id')}] {c.get('title') or c.get('node_key')} 模板={c.get('template')}"
                    for c in chans[:6]) or "  （图上还没有任何通道）"
                return _text(
                    "找不到该通道。可用通道：\n" + listing +
                    "\n提示：先用 report_pivot_capability(..., template='http://h/fetch?url={P}') 登记；"
                    "或直接传 template 参数。", is_error=True)
            tpl = str(ch.get("template") or "")
        url = build_channel_url({"template": tpl}, target, raw=bool(args.get("raw")))
        if not url:
            return _text("通道模板为空", is_error=True)
        headers = {}
        raw_h = args.get("headers")
        if raw_h:
            try:
                headers = json.loads(raw_h) if isinstance(raw_h, str) else dict(raw_h)
            except Exception:
                return _text("headers 必须是 JSON 字符串", is_error=True)
        method = str(args.get("method") or "GET").upper()
        await emit(ctx.project_id, "tool",
                   {"tool": "channel_request", "channel": ref or "(inline)", "url": url,
                    "target": target, "method": method}, run_id=ctx.run_id)
        res = await ctx.http(url, method=method, headers=headers, data=args.get("data") or None)
        status = res.get("status")
        body = str(res.get("text") or res.get("body") or "")[:1200]
        await emit(ctx.project_id, "tool_result",
                   {"tool": "channel_request", "status": status, "url": url,
                    "len": len(body)}, run_id=ctx.run_id)
        if res.get("blocked"):
            return _text(f"⛔ 通道请求被守卫拦下：{res.get('error')}", is_error=True)
        head = [f"[channel] {ref or 'inline'} → {url[:200]}",
                f"外层状态 {status}，响应 {len(body)} 字节"]
        if ch:
            head.append(f"通道属性：回显={'有' if ch.get('echo') else '无'} 协议={','.join(ch.get('protocols') or [])}")
        return _text("\n".join(head) + "\n---\n" + body)

    @tool(
        "relay_http",
        "经图上显式登记的 SSRF/RCE/webshell 通道转发一次受控 HTTP 请求。"
        "target 必须在授权 Scope 或有 verified pivot；外层仍走现有守卫。"
        "preserve_path 默认 true，RCE 只执行固定 curl --path-as-is，不开放通用代理或本机直连。"
        "HTTP 200/not found 不等于执行成功；无回显时需独立 touch 副作用或授权回连证明。",
        {
            "type": "object",
            "properties": {
                "channel": {"type": "string", "description": "图上显式登记通道的唯一 id/key/标题"},
                "target": {"type": "string", "description": "经跳板访问的绝对 HTTP(S) URL"},
                "method": {"type": "string", "description": "内层方法；SSRF 同时作为外层方法，默认 GET"},
                "headers": {"type": "object", "description": "内层请求头；也兼容 JSON 字符串"},
                "body": {"type": "string", "description": "内层请求体，最多 64000 字符"},
                "preserve_path": {"type": "boolean", "default": True,
                                  "description": "RCE curl 使用 --path-as-is，保留编码点段"},
                "timeout": {"type": "number", "default": 15,
                            "description": "0.05-60 秒；本地等待与远端 curl 双重限时"},
                "proof_marker": {"type": "string",
                                 "description": "可选：响应中预期出现的至少 6 字符直接输出 marker"},
            },
            "required": ["channel", "target"],
        },
    )
    async def relay_http(args: dict) -> dict:
        halted = halt_if_full_score(ctx)
        if halted:
            return halted
        from .. import relay as _relay
        ref = str(args.get("channel") or "").strip()
        target = str(args.get("target") or "").strip()
        method = str(args.get("method") or "GET").upper()
        await emit(ctx.project_id, "tool", {
            "tool": "relay_http", "channel": ref, "target": target[:500], "method": method,
        }, run_id=ctx.run_id)
        try:
            graph = await gstore.get_graph(ctx.project_id)
        except Exception as exc:
            graph = {}
            graph_error = f"读取攻击图失败，relay fail-closed：{type(exc).__name__}"
        else:
            graph_error = ""
        result = await _relay.relay_http(
            ctx, graph, channel=ref, target=target, method=method,
            headers=args.get("headers"), body=args.get("body"),
            preserve_path=bool(args.get("preserve_path", True)),
            timeout=args.get("timeout", _relay.DEFAULT_TIMEOUT),
            proof_marker=str(args.get("proof_marker") or ""),
        )
        if graph_error and not result.get("ok"):
            result["error"] = graph_error + "；" + str(result.get("error") or "")
        text = _relay.format_result(result)
        if result.get("code") in {
            "channel_required", "channel_not_found", "channel_not_verified",
            "channel_not_rce", "ambiguous_channel", "unsupported_channel", "bad_channel",
        }:
            text += "\n" + _relay.registration_hint(graph)
        proof = result.get("proof") or {}
        await emit(ctx.project_id, "tool_result", {
            "tool": "relay_http", "channel": result.get("channel") or ref,
            "target": result.get("target") or target[:500], "kind": result.get("kind"),
            "status": result.get("status"), "outer_status": result.get("outer_status"),
            "error": result.get("error"), "code": result.get("code"),
            "body": str(result.get("body") or "")[:4000],
            "body_length": result.get("body_length"), "truncated": result.get("truncated"),
            "proof": proof.get("state") or "not_proven",
            "execution_proven": bool(proof.get("proven")),
            "proof_summary": str(proof.get("summary") or "")[:600],
        }, run_id=ctx.run_id)
        return _text(text, is_error=not bool(result.get("ok")))

    @tool(
        "oob_session",
        "受控一次性 HTTP OOB：start 生成 token 与回调地址，read 读取证据，stop 清理。"
        "仅绑定回环或本机/明确授权私网地址，默认 30 秒；命中一个正确 token 即退出并清进程组。"
        "适合 SpEL 等无回显证明；目标 HTTP 200 不会自动成功，错误 token 不算命中。",
        {
            "type": "object",
            "properties": {
                "action": {"type": "string", "description": "start|read|stop"},
                "name": {"type": "string", "description": "一次性会话名；同名不重用，默认 oob"},
                "session_id": {"type": "string", "description": "read/stop 可代替 name 指定会话"},
                "host": {"type": "string", "description": "start 监听 IP，默认 127.0.0.1；禁止通配/公网"},
                "port": {"type": "integer", "description": "start 端口，0=自动空闲端口，默认 0"},
                "timeout": {"type": "number", "default": 30,
                            "description": "0.1-300 秒，默认 30；超时清进程组"},
                "token": {"type": "string", "description": "start 留空随机生成；read/stop 必填返回的 token"},
                "wait_ms": {"type": "integer", "description": "read 可选等待 0-5000ms，不超过剩余超时"},
            },
            "required": ["action"],
        },
    )
    async def oob_session(args: dict) -> dict:
        action = str((args or {}).get("action") or "").strip().lower()
        if action == "start":
            halted = halt_if_full_score(ctx)
            if halted:
                return halted
        from .. import oob as _oob

        await emit(ctx.project_id, "tool", {
            "tool": "oob_session", "action": action,
            "name": str((args or {}).get("name") or "oob")[:64],
            "host": str((args or {}).get("host") or "127.0.0.1")[:128],
            "port": (args or {}).get("port", 0),
        }, run_id=ctx.run_id)
        result = await _oob.handle(ctx, args)
        proof = result.get("proof") or {}
        hit = result.get("hit") if isinstance(result.get("hit"), dict) else {}
        await emit(ctx.project_id, "tool_result", {
            "tool": "oob_session", "action": action,
            "session_id": result.get("session_id"), "status": result.get("status"),
            "code": result.get("code"), "error": result.get("error"),
            "host": result.get("host"), "port": result.get("port"),
            "one_shot": True, "consumed": bool(result.get("consumed")),
            "proof": proof.get("state") or "not_proven",
            "execution_proven": bool(proof.get("proven")),
            "evidence": result.get("evidence"),
            "remote_addr": hit.get("remote_addr"), "method": hit.get("method"),
            "body": str(hit.get("body") or "")[:4000],
            "body_length": hit.get("body_length"),
            "body_truncated": bool(hit.get("body_truncated")),
        }, run_id=ctx.run_id)
        return _text(_oob.format_result(result, action), is_error=not bool(result.get("ok")))

    _allow = internal_tools_allowed(ctx.project, ctx.objective)
    @tool(
        "interactive_session",
        "交互式会话：跑 gdb / nc / ssh / python 这类需要来回喂输入的终端程序。"
        "action=start 起会话（给 command），send 发一行，read 按偏移读增量，close 结束，list 查看。"
        "**不要**再拿 run_cmd 拼 `gdb -batch` 或 `printf | nc` 硬凑交互，那种拿不到中间状态。",
        {
            "type": "object",
            "properties": {
                "action": {"type": "string", "description": "start|send|read|close|list"},
                "name": {"type": "string", "description": "会话名，默认 s1"},
                "command": {"type": "string", "description": "action=start 时要跑的命令"},
                "data": {"type": "string", "description": "action=send 时要发送的内容（自动补换行）"},
                "since": {"type": "integer", "description": "action=read 时的起始偏移（从上一次返回的 offset 续读）"},
                "limit": {"type": "integer", "description": "action=read 最多回多少字符，默认 6000"},
                "wait_ms": {"type": "integer", "minimum": 0, "maximum": _INTERACTIVE_MAX_WAIT_MS,
                            "description": "start/send/read 可选短等待 0-5000ms；默认 600/400/0"},
                "expect_regex": {"type": "string", "description": "新输出匹配此正则即提前返回；不匹配旧输出"},
                "idle_settle_ms": {"type": "integer", "minimum": 0, "maximum": 1000,
                                   "description": "输出静止这么久即返回，默认100ms；由 wait_output 校验"},
                "sweep": {"type": "boolean", "description": "SSH/sh/bash 启动后自动跑一次只读侦察，默认 true；GDB/nc 不触发"},
            },
            "required": ["action"],
        },
    )
    async def _interactive_session_impl(args: dict) -> dict:
        halted = halt_if_full_score(ctx)
        if halted:
            return halted
        from .interactive import registry_for
        action = str(args.get("action") or "").strip().lower()
        name = str(args.get("name") or "s1").strip() or "s1"
        reg = registry_for(ctx)

        if action == "list":
            items = [s.status() for s in reg.sessions.values()]
            if not items:
                return _text("（没有活动会话）")
            return _text("\n".join(
                f"· {i['name']}: {'已退出' if i['exited'] else '运行中'} "
                f"exit={i['exit_code']} buffered={i['buffered']} :: {i['command'][:80]}"
                for i in items))

        if action == "start":
            command = str(args.get("command") or "").strip()
            if not command:
                return _text("action=start 需要 command", is_error=True)
            try:
                wait_ms = _interactive_wait_ms(args, 600)
            except ValueError as exc:
                return _text(str(exc), is_error=True)
            from ..engine.intent_gate import gate_intent, maybe_confirm_command
            gated = await gate_intent(ctx)
            if gated:
                return _text(gated, is_error=True)
            denied = _interactive_command_error(ctx, command)
            if denied:
                return _text(denied, is_error=True)
            denied = await maybe_confirm_command(ctx, command, False)
            if denied:
                return _text(denied, is_error=True)
            if name in reg.sessions:
                await reg.sessions[name].close()
            try:
                sess = _interactive_mod().InteractiveSession(
                    name, command, cwd=ctx.workspace_dir, project_id=ctx.project_id,
                )
            except TypeError as exc:
                # 兼容旧版/测试替身：不支持 project_id 时退回旧构造，T5 标记由父环境兜底。
                if "project_id" not in str(exc):
                    raise
                sess = _interactive_mod().InteractiveSession(
                    name, command, cwd=ctx.workspace_dir,
                )
            try:
                await sess.start()
            except Exception as e:  # noqa: BLE001
                return _text(f"启动失败：{e}", is_error=True)
            reg.sessions[name] = sess
            # 同名会话重建后允许重新 sweep；旧结果不能污染新 foothold。
            _old_sweeps = dict(getattr(ctx, "_sweep_results", None) or {})
            _old_sweeps.pop(name, None)
            ctx._sweep_results = _old_sweeps
            await emit(ctx.project_id, "tool",
                       {"tool": "interactive_session", "action": "start",
                        "name": name, "command": command}, run_id=ctx.run_id)
            try:
                out, off = await _interactive_wait_read(sess, args, wait_ms)
            except ValueError as exc:
                return _text(str(exc), is_error=True)
            st = sess.status()
            head = (f"会话 {name} 已启动（{'已退出 exit=' + str(st['exit_code']) if st['exited'] else '运行中'}）"
                    f"  offset={off}")
            text = head + "\n----- 首屏 -----\n" + (out or "（暂无输出，试试 read）")
            if bool(args.get("sweep", True)) and _auto_sweep_eligible(command):
                text += "\n\n" + await _sweep_session(sess, name)
            return _text(text)

        sess = reg.get(name)
        if sess is None:
            return _text(f"没有名为 {name} 的会话；先用 action=start。", is_error=True)

        if action == "send":
            data = str(args.get("data") or "")
            try:
                wait_ms = _interactive_wait_ms(args, 400)
            except ValueError as exc:
                return _text(str(exc), is_error=True)
            from ..engine.intent_gate import gate_intent
            gated = await gate_intent(ctx)
            if gated:
                return _text(gated, is_error=True)
            # 已启动的 /bin/sh、gdb 或 nc 不能成为 scope / 敏感文件检查旁路。
            denied = _interactive_command_error(ctx, data)
            if denied:
                return _text(denied, is_error=True)
            try:
                await sess.send(data, newline=True)
            except Exception as e:  # noqa: BLE001
                return _text(f"发送失败：{e}", is_error=True)
            await emit(ctx.project_id, "tool",
                       {"tool": "interactive_session", "action": "send", "name": name,
                        "data": data[:120]}, run_id=ctx.run_id)
            try:
                out, off = await _interactive_wait_read(sess, args, wait_ms)
            except ValueError as exc:
                return _text(str(exc), is_error=True)
            st = sess.status()
            note = "" if not st["exited"] else f"（进程已退出 exit={st['exit_code']}）"
            return _text(f"已发送 {data[:60]!r}{note}  offset={off}\n----- 新增输出 -----\n"
                         + (out or "（暂无新增输出）"))

        if action == "read":
            try:
                wait_ms = _interactive_wait_ms(args, 0)
            except ValueError as exc:
                return _text(str(exc), is_error=True)
            since = args.get("since")
            limit = int(args.get("limit") or _INTERACTIVE_DEFAULT_READ)
            read_since = int(since) if since is not None else sess.consumed
            try:
                out, off = await _interactive_wait_read(
                    sess, args, wait_ms, read_since=read_since, read_limit=limit,
                )
            except ValueError as exc:
                return _text(str(exc), is_error=True)
            st = sess.status()
            if not out and st["exited"]:
                return _text(f"（无新增输出；进程已退出 exit={st['exit_code']}）offset={off}")
            return _text(f"offset={off} buffered={st['buffered']}\n----- 输出 -----\n"
                         + (out or "（暂无新增输出；可等一下再 read，或 send 一行触发）"))

        if action == "close":
            await sess.close()
            reg.sessions.pop(name, None)
            return _text(f"会话 {name} 已关闭")

        return _text("action 必须是 start|send|read|close|list", is_error=True)

    @tool("interactive_session",
          _interactive_session_impl._ctfagent_description,
          _interactive_session_impl._ctfagent_schema)
    async def interactive_session(args: dict) -> dict:
        """交互式会话的出口；实现体是 `_interactive_session_impl`（2026-12-24 拆出来，
        只为在返回前挂 `foothold-view` / `oob-first` / `token-enum` 三条引擎提示）。"""
        res = await _interactive_session_impl(args)
        try:
            hint = _session_engine_notes(ctx, args, res)
            if hint and isinstance(res, dict) and isinstance(res.get("content"), list):
                first = res["content"][0]
                if isinstance(first, dict):
                    first["text"] = str(first.get("text") or "") + hint
        except Exception:
            pass
        return res

    tools = [
        run_cmd, http_request, entry_probe, sensitive_api_probe, add_node, add_edge,
        report_finding,
        report_shell, report_pivot_capability, propose_intents, resolve_intent, mark_honeypot, note,
        # P37-2：文件读写正规通道（替代 sed 小段读 / heredoc 整份重写）
        read_file, edit_file, write_file,
        # P45-5：交互式会话（gdb / nc / ssh 这类需要来回喂输入的程序）
        interactive_session,
        # 受控一次性 OOB（非代理，loopback/本机私网 + token + 超时）
        oob_session,
        note_scan_coverage, lease_workspace, coverage_mark,
        # P67-M2 黑板情报总线 / P67-F3 payload 差异评估 / P69 知识库检索
        intel_share, intel_read, payload_probe, kb_search, vuln_search,
        # P78 方法卡（代码验收后的可执行打法）
        submit_methods,
        # P85 主手把活排给工人（配合 lead 动手预算）
        delegate,
        # P91 立足点只读侦察（9 条固定命令一次跑完）
        sweep_host,
        # P75 交接（下一片靠它恢复现场）
        write_handoff,
    ]
    # P44：内网工具按局面门控（托管 run-54863 的「媒体内容平台」退化就是被内网工具带偏）
    if _allow["scan"]:
        tools += [fscan_run, lan_sweep]
    if _allow["channel"]:
        tools += [channel_request, relay_http]
    if objective_allows_flag(ctx.objective):
        tools.insert(6, report_flag)
        _cfg = (ctx.project or {}).get("config") if isinstance(ctx.project, dict) else None
        if not hint_tool_removed(_cfg):
            tools.insert(7, request_hint)
    normalized_role = str(role or "").strip().lower()
    if normalized_role == "research":
        # search_intent_log 是 research 专用只读入口；默认 lead/worker 列表不新增权限。
        tools.append(search_intent_log)
    allowed = set(role_tool_names(normalized_role, [t._ctfagent_name for t in tools]))
    tools = [t for t in tools if t._ctfagent_name in allowed]
    by_name = {t._ctfagent_name: t for t in tools}
    _submitter = by_name.get("report_flag")
    return [_with_timebox_gate(ctx, _with_evidence_record(ctx, t, _submitter),
                               role=normalized_role)
            for t in tools]


# P73：这些工具的返回文本此前**完全不落 events**，而证据锚/旗闸门只认
# 「工具输出里出现过」。后果：用 read_file 从附件里读到的真旗、用
# interactive_session 在 gdb/nc 里回显的旗，都会被闸门当成"模型编的"拒掉。
# 实测（2026-12-03 本地验证矩阵）：read_file 返回里有 flag{...}，events 是空的。
# run_cmd / http_request / channel_request / relay_http / oob_session 自己会 emit，不在这里重复包。
# 项目级「最近调用轨迹」与「停损信号」（2026-12-12）。
# 为什么不用 ctx 上的字段：会话重开（每遍 close/reopen、复核上下文重建）会换一个
# AgentContext 对象，而 MCP 工具侧挂的是**另一个** ctx —— 实测回合装配时
# `ctx.recent_trace` 是 0 条，观察者/停损因此永远看不到轨迹。改成按 project_id
# 存在模块级，与"哪个 ctx 实例"彻底解耦。
_RECENT_TRACE: dict[str, list] = {}
_PENDING_STOPLOSS: dict[str, dict] = {}
# 2026-12-12 审计核验：12 条的窗口撑不满"打转"的形状（一遍只有 3~4 个回合）。
# 缓冲区放宽到 40，交给观察者取最近 24 条判断 —— 让判据天然跨回合。
_RECENT_TRACE_MAX = 40
_OBSERVER_TRACE_WINDOW = 24
_TRACE_EMITS: dict[str, int] = {}      # 每题自检日志已发次数


def recent_trace(project_id: str) -> list:
    """取本项目最近的工具调用摘要（时间正序，最多 12 条）。"""
    return list(_RECENT_TRACE.get(str(project_id or ""), []))


def peek_pending_stoploss(project_id: str) -> dict | None:
    """看一眼本项目待消费的停损信号（不清）。"""
    return _PENDING_STOPLOSS.get(str(project_id or ""))


def take_pending_stoploss(project_id: str) -> dict | None:
    """取走本项目的停损信号（取走即清）。"""
    return _PENDING_STOPLOSS.pop(str(project_id or ""), None)


EVIDENCE_TOOLS = frozenset({
    "entry_probe", "read_file", "write_file", "edit_file", "interactive_session",
    "fscan_run", "lan_sweep", "payload_probe", "sensitive_api_probe", "kb_search",
})


def _content_text(out) -> str:
    """从工具返回值里取回给模型看的文本。"""
    if isinstance(out, dict):
        content = out.get("content")
        if isinstance(content, list):
            return "\n".join(
                str(c.get("text") or "") for c in content if isinstance(c, dict)
            )
        for k in ("text", "stdout", "output"):
            v = out.get(k)
            if isinstance(v, str):
                return v
        return ""
    return str(out or "")


def _set_tool_text(out, text: str):
    """把工具返回的���本整体换掉（用于折叠重复输出），保持 dict 形状。"""
    if isinstance(out, dict):
        content = out.get("content")
        if isinstance(content, list) and content:
            for item in content:
                if isinstance(item, dict) and isinstance(item.get("text"), str):
                    item["text"] = text
                    return out
        return {"content": [{"type": "text", "text": text}],
                "is_error": bool(out.get("is_error"))}
    return text


def _append_tool_text(out, extra: str):
    """把一段反馈追加到工具返回文本末尾（保持原有 dict 形状）。"""
    if not extra:
        return out
    if isinstance(out, dict):
        content = out.get("content")
        if isinstance(content, list) and content:
            for item in content:
                if isinstance(item, dict) and isinstance(item.get("text"), str):
                    item["text"] = item["text"] + extra
                    return out
        return {"content": [{"type": "text", "text": extra.lstrip("\n")}],
                "is_error": bool(out.get("is_error"))}
    return str(out or "") + extra


# P74：这些工具的输出可以扫旗（提交权在代码手里）。
# 证据收据（P80）：哪些工具的输出值得落盘并折叠
EVIDENCE_TOOLS_FOR_RECEIPT = frozenset({
    "run_cmd", "http_request", "entry_probe", "channel_request", "relay_http",
    "oob_session", "read_file",
    "interactive_session", "payload_probe", "sensitive_api_probe", "fscan_run", "lan_sweep",
})

# sha -> 本片内出现次数（按项目共享，跨角色也算）
_EV_SEEN: dict[str, dict[str, int]] = {}


def _ev_bump(project_id: str, sha: str) -> int:
    d = _EV_SEEN.setdefault(str(project_id or ""), {})
    n = int(d.get(sha, 0)) + 1
    d[sha] = n
    if len(d) > 800:
        # 只留最近的：清一半，避免长跑把内存吃满
        for k in list(d)[: len(d) // 2]:
            d.pop(k, None)
    return n


FLAG_SCAN_TOOLS = frozenset({
    "sweep_host", "entry_probe",
    "run_cmd", "http_request", "channel_request", "relay_http", "oob_session",
    "read_file", "write_file", "edit_file", "interactive_session",
    "fscan_run", "lan_sweep", "payload_probe", "sensitive_api_probe",
})

_FLAG_AUTO_RE = None


def _flag_auto_regex() -> "re.Pattern[str]":
    """自动扫旗用的正则（可配；坏正则退回默认，不让它把工具调用打崩）。"""
    global _FLAG_AUTO_RE
    from ..config import settings

    pat = str(getattr(settings, "flag_regex", "") or "").strip() or r"flag\{[^{}\s]{4,200}\}"
    if _FLAG_AUTO_RE is None or getattr(_FLAG_AUTO_RE, "pattern", "") != pat:
        try:
            _FLAG_AUTO_RE = re.compile(pat)
        except re.error:
            _FLAG_AUTO_RE = re.compile(r"flag\{[^{}\s]{4,200}\}")
    return _FLAG_AUTO_RE


# 明显是占位/示例的旗值：扫到就交会被平台判错，白扣一次错旗名额。
# 实测（2026-12-09 platform run）：`flag{missing_flag_txt}` 被自动扫到并提交，判错。
_PLACEHOLDER_FLAG_RE = re.compile(
    r"flag\{(?:missing|example|placeholder|dummy|fake|test|todo|your|xxx+|"
    r"changeme|replace[_\- ]?me|flag[_\- ]?here|not[_\- ]?real)[^{}]*\}",
    re.I,
)


def _is_placeholder_flag(value: str) -> bool:
    """占位/示例旗值不自动提交（模型手工 report_flag 仍允许，人可能知道真实值）。"""
    try:
        return bool(_PLACEHOLDER_FLAG_RE.search(str(value or "")))
    except Exception:
        return False


def _auto_flag_candidates(text: str, limit: int = 20) -> list[str]:
    out: list[str] = []
    try:
        for m in _flag_auto_regex().finditer(str(text or "")):
            v = m.group(0)
            if _is_placeholder_flag(v):
                continue
            if v not in out:
                out.append(v)
            if len(out) >= limit:
                break
    except Exception:
        return []
    return out


# 读"我们自己的东西"不算证据：台账/简报/系统提示/落盘回读/知识卡/技能文档。
# 实测（2026-12-04 mock 端到端）：模型 read_file 回读自己早先落的 raw-*.txt，
# 里面是它自己写的示例旗，自动提交就把它当真旗交了。rui 的做法同理——
# 旗只从"靶场真实返回"上扫，不从自己的笔记里扫。
_INTERNAL_ARTIFACT_RE = re.compile(
    r"(?:FINDINGS|BRIEF)\.md|\.pi-system|blackboard|campaign|ledger|"
    r"/raw/raw-|raw-[0-9a-f]{6,}\.txt|/playbooks/|\.agents/skills|_shims",
    re.I,
)


# 平台已接受的旗值（跨题共享）。平台对"已接受的旗"再次提交会返回 duplicate，
# 不再给分；把这种旗交到**别的题**上则会被判错（实测 pace-26 被扣了一次错旗）。
# 所以这里维护一份进程级共享集合：任何题提交成功或平台回 duplicate 都登记，
# 之后所有题再扫到它都直接跳过。
_ACCEPTED_FLAG_VALUES: set[str] = set()


# 「坏值」形状（2026-12-12 实测教训）：模型会把截断字面量当旗交上去。
# 当天 6 次真错里有 1 次就是 `flag{a4cb3c0d-...}`（带省略号），
# 现有 `_is_placeholder_flag` 只挡 flag{test} 这类，不挡截断标记。
_BAD_FLAG_SHAPE_RE = re.compile(
    r"(?:\.{2,}|…|\*{2,}|<[^>]{0,20}>|%[sd]|\{\s*\}|\{[^{}]*\.{2,}[^{}]*\})"
)


def _bad_flag_shape(value: str) -> str:
    """旗值形状检查；返回拒绝原因（空串=通过）。"""
    v = str(value or "").strip()
    if not v:
        return "空值"
    if any(ch.isspace() for ch in v):
        return "含空白字符（多半是抄了半行输出）"
    if _BAD_FLAG_SHAPE_RE.search(v):
        return "含截断/占位标记（... / … / *** / <占位> / %s）"
    if len(v) < 8:
        return "太短，不像真旗"
    return ""


def _remember_accepted_flag(value: str) -> None:
    v = str(value or "").strip()
    if v:
        _ACCEPTED_FLAG_VALUES.add(v)


def _accepted_flag_values() -> set[str]:
    return set(_ACCEPTED_FLAG_VALUES)


async def _flag_accepted_elsewhere(value: str) -> bool:
    """这面旗是不是已经在**别的题**上被接受过（跨题台账串味的护栏）。

    两个来源：
    1. 进程级共享集合（本题或别的题提交成功 / 平台回 duplicate 都登记）；
    2. flags 表里 correct=1 的行（历史库、跨进程重启）。
    """
    v = str(value or "").strip()
    if not v:
        return False
    if v in _ACCEPTED_FLAG_VALUES:
        return True
    try:
        row = await db.fetchone(
            "SELECT 1 AS ok FROM flags WHERE value=? AND correct=1 LIMIT 1", (v,))
    except Exception:
        return False
    if row:
        _remember_accepted_flag(v)
        return True
    return False


_ROLE_CACHE: dict[str, frozenset] = {}


def _known_roles(objective: str | None) -> frozenset:
    """当前赛道可用的工人角色（带缓存：build_subagents 会拼大段提示词）。"""
    key = str(objective or "")
    if key in _ROLE_CACHE:
        return _ROLE_CACHE[key]
    try:
        from .prompts import build_subagents

        roles = frozenset(build_subagents(key or "flag", raw_capability=True).keys())
    except Exception:
        roles = frozenset()
    _ROLE_CACHE[key] = roles
    return roles


def _args_blob(args) -> str:
    """把工具入参拼成一段文本，用来判断旗是不是模型自己 echo 出来的。"""
    try:
        if isinstance(args, dict):
            return " ".join(str(v) for v in args.values()
                            if isinstance(v, (str, int, float)) and str(v))
        return str(args or "")
    except Exception:
        return ""


async def _auto_submit_flags(ctx, submitter, text: str, args=None) -> str:
    """代码在工具输出上扫旗并直接提交（复用 `report_flag` 同一套闸门）。

    动机（P74，抄 rui-ctf-agent）：旗的提交权不该在模型手里。模型可能没注意到、
    或者注意到了却懒得调 `report_flag`；而"扫到就交 + 把判定回灌"是零成本的。
    这里**不复制**闸门逻辑——直接把候选塞回 `report_flag`，所以去重、5 秒间隔、
    证据闸门、判错记账、诱饵识别只有一份实现。

    返回给模型看的反馈文本（可能为空）。旗之间平台有 5 秒间隔要求，所以来不及交的
    先挂到 `ctx._auto_flag_pending`，下一次工具返回时接着交。
    """
    # research 不能经通用输出扫旗旁路获得交旗权；普通 lead/worker 语义不变。
    if _caller_role() == "research":
        return ""
    from ..config import settings as _st

    if not bool(getattr(_st, "auto_scan_flags", True)):
        return ""
    if not objective_allows_flag(getattr(ctx, "objective", None)):
        return ""
    if not ((getattr(ctx, "benchmark", None) or {}).get("unique_code")):
        return ""  # 非托管局（无平台）：不自动交
    if submitter is None:
        return ""
    seen: set[str] = set(getattr(ctx, "_auto_flag_seen", None) or set())
    captured = {str(x.get("value") or "").strip() for x in (getattr(ctx, "flags_captured", None) or [])}
    pending: list[str] = list(getattr(ctx, "_auto_flag_pending", None) or [])
    # 只出现在命令入参里的值（模型自己 echo 的）不交 —— 否则 `echo flag{fake}` 会被
    # 代码当成真旗交上去，等于把"编旗"从模型手里搬到了代码手里。rui 的做法是
    # provenance=call_input 不交、之后真出现在返回里再升级；这里简化为"入参有就不交"。
    typed = _args_blob(args)
    if _INTERNAL_ARTIFACT_RE.search(typed):
        return ""  # 读自己的台账/落盘/知识卡不算证据
    fresh = [c for c in _auto_flag_candidates(text)
             if c not in seen and c not in captured and c not in typed]
    queue_now: list[str] = []
    for c in pending + fresh:
        if c in seen or c in captured or c in queue_now:
            continue
        queue_now.append(c)
    if not queue_now:
        return ""
    # 平台纪律：多 flag 逐个交、两次至少间隔 5 秒。来不及的先排队（别丢）。
    now = time.time()
    last = float(getattr(ctx, "_last_flag_submit_at", 0.0) or 0.0)
    if last and (now - last) < 5.0:
        ctx._auto_flag_pending = queue_now
        return (f"\n【旗·自动】工具输出里扫到 {len(queue_now)} 面旗，平台要求两次提交间隔 ≥5 秒，"
                "已排队，下一次工具返回时继续提交。")
    lines: list[str] = []
    still_pending: list[str] = []
    for c in queue_now:
        if c in seen:
            continue
        if await _flag_accepted_elsewhere(c):
            seen.add(c)
            lines.append(f"【旗·自检】{c[:60]} → 这面旗在别的题上已经验过（跨题串味），本题不再重交")
            continue
        try:
            # 记下"这个值是代码从工具输出里扫出来的"：旗闸门据此跳过
            # "是否出现在输出里"的复核（那一步只会因缓冲区截断而误杀）。
            try:
                _prov = set(getattr(ctx, "_auto_flag_proven", None) or set())
                _prov.add(c)
                ctx._auto_flag_proven = _prov
            except Exception:
                pass
            res = await submitter({"flag": c, "host": getattr(ctx, "active_host", "") or "",
                                   "auto": True, "evidence": "代码自动扫描工具输出"})
        except Exception as e:  # 闸门/平台异常都不能把工具调用打崩
            still_pending.append(c)
            lines.append(f"【旗·自动】{c[:60]} 提交异常（{type(e).__name__}），稍后重试。")
            continue
        msg = _content_text(res) if isinstance(res, dict) else str(res or "")
        is_err = bool(res.get("is_error")) if isinstance(res, dict) else False
        if "不足 5 秒" in msg:
            still_pending.append(c)
            continue
        if is_err and ("提交失败" in msg or "异常" in msg):
            still_pending.append(c)  # 平台抖动：留着下次再交
            lines.append(f"【旗·自动】{c[:60]} → 提交未成功，已排队重试。")
            continue
        seen.add(c)
        lines.append(f"【旗·自动】{c[:60]} → {msg.splitlines()[0][:160]}")
    ctx._auto_flag_seen = seen
    ctx._auto_flag_pending = still_pending
    return ("\n" + "\n".join(lines)) if lines else ""


async def _observe_environment_integrity(ctx, text: str, *, tool: str = "") -> str:
    """观察工具原文，发环境事件并返回给模型的门控提示；所有故障均 fail-open。"""
    try:
        from ..env_integrity import classify_observation, model_instruction, should_stop_repeated

        issue = classify_observation(text)
        if not issue:
            return ""
        kind = str(issue.get("kind") or "")
        history = getattr(ctx, "_env_integrity_evidence", None)
        if not isinstance(history, dict):
            history = {}
            ctx._env_integrity_evidence = history
        seen = history.get(kind)
        if not isinstance(seen, set):
            seen = set()
            history[kind] = seen
        evidence_key = str(issue.get("evidence_key") or issue.get("evidence") or "")
        if evidence_key:
            seen.add(evidence_key)
        count = len(seen)
        stop = should_stop_repeated(issue, count)
        instruction = model_instruction(issue, count)
        payload = dict(issue)
        payload.update({
            "tool": str(tool or ""), "independent_evidence": count,
            "stop_recommended": stop, "instruction": instruction,
        })
    except Exception:
        return ""
    try:
        await emit(
            ctx.project_id, "environment_integrity", payload,
            run_id=getattr(ctx, "run_id", None),
        )
    except Exception:
        # 环境事件是提示/审计侧信号，持久化或订阅异常不得吞掉工具结果。
        pass
    return "\n" + instruction if instruction else ""


def _with_timebox_gate(ctx, fn, *, role: str = ""):
    """超支硬闸的**唯一**入口：所有工具都从这里过一道（2026-12-31 全量化）。

    以前只有 `run_cmd` / `http_request` 各自在函数体里挡一次，于是超支状态下
    `delegate`（一次开一群工人）、`recon` / `sweep_host` / `lan_sweep`（一开就是一片
    网段）完全不受限 —— 它们比再发一条 curl 贵得多。包在构造层还有个好处：
    Pi 经 /agent-tools、复核经 mcp_tool_map、测试直接调 handler，都走同一条路。
    """
    name = str(getattr(fn, "_ctfagent_name", "") or "")

    async def wrapper(args):
        # lead 面"搬运动作"读数（2026-12-24）：这里能拿到 role，所以顺手记一笔。
        # 只计数、不出文本（出文本由回合边界的 `lead_line()` 负责，见 engine/lead_tax.py）。
        try:
            from ..engine import lead_tax as _lt

            _lt.bump(ctx.project_id, role, name, args)
        except Exception:
            pass
        # 回合用量读数（2026-12-31）：把"这一回合的动作是谁用掉的"按 role 记一笔。
        # 只数会动目标的动作（turn_usage.ACTION_TOOLS）；出文本由回合边界的 take_line() 负责。
        try:
            from ..engine import turn_usage as _tu

            _tu.bump(ctx.project_id, getattr(ctx, "run_id", ""), role, name)
        except Exception:
            pass
        err = _timebox_cap_error(ctx, name)
        if err:
            # 被挡的调用**不落 tool_result**（没干活就不该进证据），所以这一行是
            # 复盘里唯一能数出"超支后一直在撞闸"的地方。带上累计次数，一眼看得出是第几次。
            try:
                from ..engine import timebox_cap as _tc

                _hit = _tc.blocked(getattr(ctx, "project_id", ""), getattr(ctx, "run_id", ""))
                await emit(ctx.project_id, "log", {
                    "level": "warn",
                    "message": f"⏱ 动作被时间盒闸挡回（{name}，本跑第 {_hit} 次）：只允许收尾。",
                }, run_id=getattr(ctx, "run_id", None))
            except Exception:
                pass
            return _text(err, is_error=True)
        out = await fn(args)
        # "这一发是被谁拒的"读数（2026-12-24）：自家越界闸 / 待确认 / 目标侧 401/403 分开数。
        # 只认文本、只计数；不改任何闸的判定（stoploss 那边仍是老口径，见 CAPABILITY 记载）。
        try:
            from ..engine import deny_tax as _dt

            _dt.bump(ctx.project_id, _content_text(out))
        except Exception:
            pass
        # "连续多少发没碰目标"的读数（2026-12-24）：这里的包装层是全工具唯一入口，
        # 所以计数放在这儿不会有漏网通道。判据直接用既有的 ACTION_TOOL_NAMES，不另起名单；
        # 只打点（emit 一行），不拦、不改输出。
        try:
            from ..engine import target_touch as _tt

            _tt_line = _tt.bump(ctx.project_id, name, is_action=(name in ACTION_TOOL_NAMES))
            if _tt_line:
                await emit(ctx.project_id, "log", {"level": "info", "message": _tt_line},
                           run_id=getattr(ctx, "run_id", None))
        except Exception:
            pass
        # 回合中提示的可观测：这一发到底往输出里塞了哪几条（只记录，不改输出）。
        line = _flush_tool_hints(ctx, name)
        if line:
            try:
                await emit(ctx.project_id, "log", {"level": "info", "message": line},
                           run_id=getattr(ctx, "run_id", None))
            except Exception:
                pass
        return out

    wrapper._ctfagent_name = name
    wrapper._ctfagent_description = getattr(fn, "_ctfagent_description", "")
    wrapper._ctfagent_schema = getattr(fn, "_ctfagent_schema", {})
    return wrapper


def _with_evidence_record(ctx, fn, submitter=None):
    """把「工具输出」落一条 tool_result，并在输出上自动扫旗提交。

    放在工具构造处（而不是 HTTP 桥接层）是因为：所有调用路径——
    Pi 经 /agent-tools、复核角色经 mcp_tool_map、测试直接调 handler——
    都从 `build_ctfagent_tools` 拿工具；包在这层就不会有漏网的通道。
    """
    name = str(getattr(fn, "_ctfagent_name", "") or "")
    record = name in EVIDENCE_TOOLS
    scan = name in FLAG_SCAN_TOOLS and submitter is not None
    receipt = name in EVIDENCE_TOOLS_FOR_RECEIPT
    if not record and not scan and not receipt:
        return fn

    async def wrapper(args):
        out = await fn(args)
        raw = _content_text(out)
        # M3/M5 数据链：把最近若干次调用的 (工具, 输出摘要) 挂在 ctx 上，
        # 供 `resolve_intent` 判「这次否证属于哪类失败」时使用（只存摘要，不存全文）。
        try:
            _trace = getattr(ctx, "recent_trace", None)
            if isinstance(_trace, list) and raw:
                # 连参数一起存：签名层要「工具 + 归一化路径 + 方法」，
                # 只存输出会让 top_path 永远为空（实测日志里 `路径=` 是空的）。
                _item = {
                    "tool": name,
                    "text": str(raw)[:400],
                    "url": str((args or {}).get("url") or ""),
                    "command": str((args or {}).get("command") or ""),
                }
                _trace.append(_item)
                if len(_trace) > 12:
                    del _trace[:-12]
                # 同时写项目级环形缓冲：会话重开会换 ctx 对象，而 MCP 工具侧挂的
                # 是另一个 ctx —— 实测回合装配时 ctx.recent_trace 是 0 条，
                # 观察者/停损因此永远看不到轨迹。按 project_id 存模块级才与 ctx 解耦。
                _pid_tr = str(getattr(ctx, "project_id", "") or "")
                if _pid_tr:
                    _buf = _RECENT_TRACE.setdefault(_pid_tr, [])
                    _buf.append(_item)
                    if len(_buf) > _RECENT_TRACE_MAX:
                        del _buf[:-_RECENT_TRACE_MAX]
                    # 写路径自检：证明缓冲真的在长（观察者/停损都吃这份数据）。
                    try:
                        from ..config import settings as _st2
                        _every = int(getattr(_st2, "trace_selfcheck_every", 6) or 0)
                        _cap = int(getattr(_st2, "trace_selfcheck_max", 3) or 0)
                        _n = len(_buf)
                        if _every > 0 and _n % _every == 0 and _TRACE_EMITS.get(_pid_tr, 0) < _cap:
                            _TRACE_EMITS[_pid_tr] = _TRACE_EMITS.get(_pid_tr, 0) + 1
                            from ..events import emit as _emit_tr
                            await _emit_tr(_pid_tr, "log", {
                                "level": "info",
                                "message": f"轨迹缓冲={_n}（自检第 {_TRACE_EMITS[_pid_tr]} 次）",
                            })
                    except Exception:
                        pass
                # 停损实时采样（2026-12-11）：回合边界每 5~10 分钟才采一次，
                # 阈值跨越经常落在两次采样之间，实测一轮下来一条都没记上。
                # 这里每次工具返回都判一次，纯函数、无模型调用，成本可忽略。
                from .stoploss import collect_signals as _cs, stop_note as _sn
                _sig = _cs([
                    {"type": "tool_result",
                     "payload": {"tool": x.get("tool"), "stdout_preview": x.get("text"),
                                 "url": x.get("url"), "command": x.get("command")}}
                    for x in _trace
                ])
                _note = _sn(_sig)
                if _note:
                    _pend = {
                        "note": _note,
                        "kind": str(_sig.get("top_kind") or ""),
                        "path": str(_sig.get("top_path") or ""),
                        "count": int(_sig.get("repeat_count") or 0),
                    }
                    ctx.pending_stoploss = _pend
                    _pid_sl = str(getattr(ctx, "project_id", "") or "")
                    if _pid_sl:
                        _PENDING_STOPLOSS[_pid_sl] = _pend
        except Exception:
            pass
        # 环境完整性只观察原始输出；提示不改变原工具的错误/完成语义。
        try:
            env_note = await _observe_environment_integrity(ctx, raw, tool=name) if raw else ""
        except Exception:
            env_note = ""
        # ① 扫旗（必须在折叠之前：折叠过的正文里旗可能已经被截掉）
        if scan and raw:
            try:
                note = await _auto_submit_flags(ctx, submitter, raw, args)
            except Exception:
                note = ""
            if note:
                out = _append_tool_text(out, note)
        # ② 证据收据 + 重复输出折叠
        if receipt and raw:
            try:
                from ..evidence import fold as _fold, marker as _marker, save as _save

                ws = str(getattr(ctx, "workspace_dir", "") or "")
                if ws:
                    rec = _save(ws, raw)
                    seen = _ev_bump(getattr(ctx, "project_id", ""), rec["sha"])
                    folded = _fold(raw, rec, seen)
                    if folded != raw:
                        out = _set_tool_text(out, folded)
                    else:
                        out = _append_tool_text(out, "\n" + _marker(rec))
            except Exception:
                pass
        # ③ 事件里存**原始文本**（证据语料要全，不能存折叠后的）
        try:
            if record and raw:
                await emit(ctx.project_id, "tool_result", {
                    "tool": name,
                    "stdout_preview": raw[:20000],
                    "flag_hits": flag_hits(raw),
                    "bridged": True,
                }, run_id=getattr(ctx, "run_id", None))
        except Exception:
            pass
        # 放在折叠之后，避免重复输出折叠把环境门控提示一并替换掉。
        if env_note:
            out = _append_tool_text(out, env_note)
        return out

    wrapper._ctfagent_name = name
    wrapper._ctfagent_description = getattr(fn, "_ctfagent_description", "")
    wrapper._ctfagent_schema = getattr(fn, "_ctfagent_schema", {})
    return wrapper


# M7 工具合并（2026-12-12）：lead 的 33 个工具 ≈ 8k tok/回合，而 lead 的职责是
# **判断与派工**，不是自己下场。把"重活"从 lead 的工具面里拿掉，逼它走 delegate ——
# 收益是每回合少几千 token，代价是 lead 少几个手边工具（都由工人覆盖）。
# 默认关闭（`CTF_AGENT_LEAD_TOOL_COMPACT=1` 才生效），先 A/B 再定。
_LEAD_COMPACT_KEEP = frozenset({
    # 协调与收口
    "delegate", "write_handoff", "submit_methods",
    "note", "propose_intents", "resolve_intent", "mark_honeypot",
    # 图与上报
    "add_node", "add_edge", "report_finding", "report_shell", "report_pivot_capability",
    "coverage_mark", "note_scan_coverage", "intel_share", "intel_read", "lease_workspace",
    # 最小动手面（已验证有预算闸 lead_tool_budget_per_turn 约束）
    "run_cmd", "http_request",
    # 读与知识
    "read_file", "edit_file", "write_file", "kb_search", "vuln_search",
})
# 从 lead 面上拿掉的（都交给工人）：
#   payload_probe / sensitive_api_probe / interactive_session / oob_session /
#   sweep_host / fscan_run / lan_sweep / channel_request / relay_http
def _lead_compact_enabled() -> bool:
    try:
        from ..config import settings as _st
        return bool(getattr(_st, "lead_tool_compact", False))
    except Exception:
        return False


def _filter_lead_tools(items):
    """lead + 合并开关打开时才裁剪；其它角色与默认行为完全不变。"""
    if not _lead_compact_enabled():
        return items
    return [x for x in items if getattr(x, "_ctfagent_name", "") in _LEAD_COMPACT_KEEP]


def mcp_tool_map(ctx: AgentContext, *, role: str = "") -> dict:
    tools = build_ctfagent_tools(ctx, role=role)
    if (role or "") == "lead":
        tools = _filter_lead_tools(tools)
    return {t._ctfagent_name: t for t in tools}


def mcp_tool_defs(ctx: AgentContext, *, role: str = "") -> list[dict]:
    return [
        {
            "name": t._ctfagent_name,
            "description": t._ctfagent_description,
            "inputSchema": t._ctfagent_schema,
        }
        for t in (
            _filter_lead_tools(build_ctfagent_tools(ctx, role=role))
            if (role or "") == "lead"
            else build_ctfagent_tools(ctx, role=role)
        )
    ]


_INTERNAL_STRONG_RE = re.compile(
    r"ssrf|gopher|跳板|横向|三层|多跳|多阶段|multi-?stage|内网渗透|运维(?:网络|网段)|域渗透|域控|端口扫描|网段|"
    r"连通性检测|任意\s*url|请求任意|内网主机|内网资产",
    re.I,
)
_INTERNAL_WEAK_RE = re.compile(r"内网|运维|代理|proxy", re.I)
# 逆向/移动端题常见词：命中它们时，"内网/代理"多半是说 App 自身行为，不是渗透面
_REVERSE_CLUE_RE = re.compile(r"apk|android|安卓|反编译|逆向|jadx|smali|native|so\s*文件|\.apk\b", re.I)
_SSRFISH_RE = re.compile(r"ssrf|gopher|任意\s*url|请求任意|连通性检测|url\s*参数|fetch", re.I)


def _internal_clue_text(project: dict | dict | None) -> str:
    """把"可能是内网题"的线索拼起来：题面描述、项目名、范围里的目标数。"""
    p = project or {}
    cfg = p.get("config") or {}
    if isinstance(cfg, str):
        cfg = {}
    parts = [str(cfg.get(k) or "") for k in
             ("description", "title", "brief", "ctf_name", "highlight", "summary",
              "category", "ctf_category", "track")]
    parts.append(str(p.get("name") or ""))
    parts.append(str(p.get("category") or ""))
    scope = p.get("scope") or {}
    if isinstance(scope, dict):
        for t in scope.get("targets") or []:
            parts.append(str(t))
        parts.append(" ".join(str(x) for x in (scope.get("cidrs") or [])))
    return " ".join(parts)


def internal_tools_allowed(project: dict | None, objective: str | None = None) -> dict[str, bool]:
    """内网工具门控（P44）。

    ## 为什么

    托管那轮（run-54863）唯一退化的题是「媒体内容平台综合渗透」（800 → 300）：
    纯 Web 题却启动了 3 次、耗 75+ 分钟。高度怀疑是 prompt 里新加的
    「内网/多跳 · 工具选择」块 + 新工具把模型引去扫内网，而不是继续打 Web。

    所以按局面决定是否暴露内网工具：

    | 情形 | fscan_run / lan_sweep | channel_request |
    |---|---|---|
    | agent 赛道（红队/横向本来就是主线） | ✅ | ✅ |
    | 题面/项目名出现 内网/运维/跳板/横向/三层/SSRF/gopher/域渗透 | ✅ | ✅ |
    | 范围里已扩出第二个目标（已登记过 pivot） | ✅ | ✅ |
    | 其余（纯 Web / 逆向 / 密码题） | ❌ 隐藏 | ❌ 隐藏 |
    | `config.internal_net=true` 或 `CTF_AGENT_INTERNAL_TOOLS=1` | ✅ 强制开 | ✅ 强制开 |
    """
    from ..objective import AGENT, normalize_objective

    p = project or {}
    cfg = p.get("config") or {}
    if isinstance(cfg, str):
        cfg = {}
    if cfg.get("internal_net") or cfg.get("allow_internal_tools"):
        return {"scan": True, "channel": True}
    if str(os.environ.get("CTF_AGENT_INTERNAL_TOOLS") or "").strip().lower() in ("1", "true", "yes", "on"):
        return {"scan": True, "channel": True}
    obj = objective or cfg.get("objective") or cfg.get("track")
    try:
        if normalize_objective(obj) == AGENT:
            return {"scan": True, "channel": True}
    except Exception:
        pass
    text = _internal_clue_text(p)
    strong = bool(_INTERNAL_STRONG_RE.search(text))
    weak = bool(_INTERNAL_WEAK_RE.search(text))
    reverse = bool(_REVERSE_CLUE_RE.search(text))
    ssrf_like = bool(_SSRFISH_RE.search(text))
    # 逆向/移动端题里出现「内网/代理」通常是在描述 App 自身行为，不是渗透面 → 不暴露；
    # 除非同时有明确的 SSRF/任意 URL 线索（那种题确实要打内网）。
    if strong or (weak and not reverse) or (weak and ssrf_like):
        return {"scan": True, "channel": True}
    scope = p.get("scope") or {}
    targets = scope.get("targets") if isinstance(scope, dict) else None
    if isinstance(targets, list) and targets:
        # 「范围里多目标」不等于「已扩网」：评测题常常一开始就给多个地址
        # （Android 题会给 App 的 API 主机），所以只把**相对容器初始地址新增**的目标
        # 当作扩网信号。
        import re as _re

        def _host(x: str) -> str:
            s = str(x or "").strip().strip("[]'\"")
            s = _re.sub(r"^[a-z]+://", "", s, flags=_re.I)
            return s.split("/")[0].split(":")[0].strip().lower()

        raw_addr = ""
        bm = cfg.get("benchmark")
        if isinstance(bm, dict):
            raw_addr = bm.get("container_addr") or ""
        if isinstance(raw_addr, (list, tuple)):
            addr_items = [str(x) for x in raw_addr]
        elif isinstance(raw_addr, dict):
            addr_items = [str(x) for x in raw_addr.keys()]
        else:
            addr_items = _re.split(r"[,\s]+", str(raw_addr or ""))
        originals = {_host(x) for x in addr_items if _host(x)}
        current = {_host(t) for t in targets if _host(t)}
        # 没有基线（不知道容器初始地址）时不把 scope 当扩网信号 —— 失败关闭，宁可不给工具
        if originals and (current - originals):
            return {"scan": True, "channel": True}
    return {"scan": False, "channel": False}


def tool_names(objective: str | None = None, *, project_cfg: dict | None = None,
               project: dict | None = None) -> list[str]:
    names = ["run_cmd", "http_request", "entry_probe", "sensitive_api_probe",
             "add_node", "add_edge", "report_finding",
             "report_shell", "report_pivot_capability", "propose_intents",
             "resolve_intent", "mark_honeypot", "note",
             # P37-2：读写工作区文件的正规通道，替代 sed 小段读 / heredoc 整份重写
             "read_file", "edit_file", "write_file",
             # P45-5：交互式会话（gdb/nc/ssh 长连接）
             "interactive_session",
             # 一次性 token OOB；不作为内网扫描/通用 relay 门控
             "oob_session"]
    # P44：内网工具按局面门控（纯 Web 题不再被诱去扫内网）
    _allow = internal_tools_allowed(project or {"config": project_cfg or {}}, objective)
    if _allow["scan"]:
        names += ["fscan_run", "lan_sweep"]
    if _allow["channel"]:
        names += ["channel_request", "relay_http"]
    if objective is None or objective_allows_flag(objective):
        names.insert(6, "report_flag")
        # bctf-2026 实测语义：易题/低分/手动 off 把 request_hint 工具整个移除
        if not hint_tool_removed(project_cfg):
            names.insert(7, "request_hint")
    names.append("note_scan_coverage")
    names.append("lease_workspace")
    names.append("coverage_mark")
    # P67-M2：黑板情报总线
    names.append("intel_share")
    names.append("intel_read")
    # P67-F3：响应差异评估 payload 有效性
    names.append("payload_probe")
    # P69：知识库检索（主动查，而不是只能被动注入）
    names.append("kb_search")
    # P76：漏洞情报检索（CVE → 本地现成 PoC）
    names.append("vuln_search")
    # P78：方法卡（验收过的可执行打法）
    names.append("submit_methods")
    # P85：主手把活排给工人（配合 lead 动手预算）
    names.append("delegate")
    # P91：立足点只读侦察
    names.append("sweep_host")
    # P75：交接（模型可主动写；不写由代码按事件轨迹自动生成）
    names.append("write_handoff")
    return names
