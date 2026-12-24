"""ProjectAgent：每个项目独立的 Pi 猎面。

- 从者与角色工人都是全新 Pi RPC：每轮不续接旧对话，局面只靠攻击图/简报。
- 项目内从者+工人有闸（默认 4）；Python 按御主方案并发拉起，截断到闸门内。
- 图工具经 HTTP /agent-tools 由 Pi 扩展调用。
"""
from __future__ import annotations

import asyncio
import hashlib
import os
import re
import time

from ..config import DEFAULT_MODEL_CHAIN, DEFAULT_MODEL_PROVIDER, settings
from ..events import emit
from ..exec.guard import Guard
from ..objective import objective_allows_flag
from ..scope import Scope
from .context import AgentContext
from .mcp_http import (
    explore_role_names,
    register_project_mcp,
    reset_explore_budget,
    unregister_project_mcp,
)
from .pi_runtime import (
    PiSession,
    cap_hunt_workers,
    is_spawn_slot_timeout,
    kill_live_for_project,
    project_model,
    resolve_pi_route,
)
from .project_skills import skill_abs_paths
from .prompts import (
    build_brief,
    build_finding_review_instruction,
    build_subagents,
    build_subagent_templates,
    build_system_prompt,
    binary_fanout_roles,
    default_fanout_roles,
    finding_review_system_prompt,
    FINDING_REVIEW_ROLE,
    is_review_role,
    review_pi_role,
)
from .tools import tool_names
from ..i18n.locale import config_output_lang

_DEAD_CLI_RE = re.compile(
    r"Cannot write to terminated process|terminated process|exit code:\s*-?11|"
    r"SIGSEGV|Broken pipe|Connection reset|pi rpc stdin closed",
    re.I,
)


def is_dead_cli_error(exc: BaseException | str) -> bool:
    return bool(_DEAD_CLI_RE.search(str(exc or "")))


def is_pi_session_busy_error(exc: BaseException | str) -> bool:
    """RPC 正忙说明另一个 prompt 仍在正常工作，不是模型/进程故障。"""
    return "pi session busy" in str(exc or "").strip().lower()


def _is_hunt_worker_role(role: str) -> bool:
    """真正参与猎面的工人角色（不含从者/研究院/复核/一次性）。"""
    name = (role or "").strip().lower()
    if not name or name in ("lead", "research"):
        return False
    return not is_review_role(name)


# 静默思考的独立保护宽限：只有最近一次真实活动（delta/usage/工具）之后的
# 这段时间内，`_thinking_active` 才能阻止 idle 收口。缺省 240s。
_DEFAULT_THINKING_GRACE_SEC = 900.0


def _thinking_grace_sec() -> float:
    """读取 thinking_grace_sec；环境变量优先，配置缺省 900s，0=不保护。

    2026-12-15 审计 §9.3-③：原值 900s **大于回合闸 420s**，
    于是这个"保护期"永远用不上 —— 回合闸会先把回合关掉，
    worker 的思考保护根本没机会生效（一个够不着的保护 = 没有保护）。
    现在**夹到回合闸以内**：保护期不应长于它要保护的那个回合。
    """
    raw = os.environ.get("CTF_AGENT_THINKING_GRACE_SEC")
    if raw is None or not str(raw).strip():
        raw = getattr(settings, "thinking_grace_sec", _DEFAULT_THINKING_GRACE_SEC)
    try:
        val = max(0.0, float(raw))
    except (TypeError, ValueError):
        val = _DEFAULT_THINKING_GRACE_SEC
    if val <= 0:
        return 0.0
    try:
        cap = float(getattr(settings, "turn_must_close_sec", 420) or 420)
    except (TypeError, ValueError):
        cap = 420.0
    if cap > 0:
        val = min(val, cap)
    return val


def is_prompt_ack_cancel(sess, exc: BaseException | str) -> bool:
    """abort 发生在 ACK 前时 RPC 以 success=false 收尾，应归一化为取消。"""
    message = str(exc or "").lower()
    return bool(
        "ack success=false" in message
        and (
            getattr(sess, "_ctf_cancel_requested", False)
            or getattr(sess, "_closed", False)
        )
    )


def _brief_looks_binary(brief: str | None) -> bool:
    """题面是否下发可执行文件/固件/字节码（复用攻击图的二进制识别）。"""
    from ..graph.hypothesize import looks_like_served_binary
    return bool(looks_like_served_binary("", "", brief or ""))


def _project_binary_mode(project: dict, objective: str, brief: str | None) -> bool:
    """显式 CTF 题型优先于题面关键词；未给题型才沿用 brief heuristic。"""
    if not objective_allows_flag(objective):
        return False
    cfg = (project or {}).get("config") or {}
    try:
        from .ctf_prompts import normalize_ctf_category
        category = normalize_ctf_category(cfg.get("ctf_category"))
    except Exception:
        category = ""
    if category:
        return category in {"reverse", "pwn"}
    return _brief_looks_binary(brief)


def is_retryable_connect_error(exc: BaseException | str) -> bool:
    msg = str(exc or "")
    return is_dead_cli_error(msg) or "pi " in msg.lower() or "rpc" in msg.lower()


class ProjectAgent:
    def __init__(self, project: dict, scope: Scope) -> None:
        self.project = project
        self.project_id = project["id"]
        self.scope = scope
        cfg = project.get("config") or {}

        self.workspace_dir = os.path.join(str(settings.workspaces_dir), self.project_id)
        os.makedirs(self.workspace_dir, exist_ok=True)
        os.makedirs(os.path.join(self.workspace_dir, "loot"), exist_ok=True)

        _objective = cfg.get("objective", settings.default_objective)
        self.guard = Guard(scope, "", objective=_objective)
        self.guard.workspace_dir = self.workspace_dir
        self.objective = _objective
        _allows_flag = objective_allows_flag(self.objective)
        # T13：只有显式且有效的 cfg.flag_count 才算"总旗数已知"。
        # 缺省 flags_needed=1 仅作历史占位，不能让单旗收工逻辑误以为总数已知。
        flags_needed = 1
        flags_needed_known = False
        if _allows_flag:
            _raw_flag_count = cfg.get("flag_count")
            if _raw_flag_count is not None and not isinstance(_raw_flag_count, bool):
                try:
                    _flag_count_int = int(_raw_flag_count)
                except (TypeError, ValueError):
                    _flag_count_int = 0
                if _flag_count_int > 0:
                    flags_needed = _flag_count_int
                    flags_needed_known = True
        bm = cfg.get("benchmark") if (_allows_flag and isinstance(cfg.get("benchmark"), dict)) else None
        self.ctx = AgentContext(
            project_id=self.project_id, workspace_dir=self.workspace_dir,
            loot_dir=os.path.join(self.workspace_dir, "loot"),
            scope=scope, guard=self.guard,
            objective=self.objective, project=project, flags_needed=flags_needed,
            flags_needed_known=flags_needed_known,
            benchmark=bm,
        )
        self._sessions: list[PiSession] = []
        self._pi_pool: dict[str, PiSession] = {}
        self._pi_locks: dict[str, asyncio.Lock] = {}
        # acquire 锁只保护池；prompt 锁覆盖整个调用，保证同角色同 PiSession 串行复用。
        self._prompt_locks: dict[str, asyncio.Lock] = {}
        # 当前 hunt 回合创建的全部任务；超时保护必须确认它们全部终结。
        self._hunt_tasks: set[asyncio.Task] = set()
        # 已拿到模型结果、正在收尾（落事件/关会话）的 worker 任务：收尾期间没有
        # RPC delta，不能按"无活动"收口，否则刚产出的结果会被丢掉。
        self._finishing_tasks: set[asyncio.Task] = set()
        # 每个角色当前真正持有该 Pi 会话（拿到 prompt 锁）的任务。
        # 同角色其它任务此时在排队等锁：排队等待不是"worker 卡死"。
        self._prompt_owner: dict[str, asyncio.Task] = {}
        # 任务真正拿到会话的时刻：排队时间不算"无活动"。
        self._prompt_started: dict[asyncio.Task, float] = {}
        # 每个任务上一轮观测到的"最后活动时间"，用于双次观测判定 idle。
        self._idle_seen: dict[asyncio.Task, float] = {}
        # 进程闸抢槽超时：本回合尽早收口（收掉剩余 hunt），下一回合重新派工。
        self._force_turn_close = False
        self._force_turn_close_reason = ""
        self._install_outbound_tracking()
        self._review_wake = asyncio.Event()
        self._review_lock = asyncio.Lock()
        self._owns_mcp = True
        self._review_task: asyncio.Task | None = None
        self._page_task: asyncio.Task | None = None
        # 研究院游标持久化到项目 config；后端重启/新 ProjectAgent 不重复同一签名。
        from .research import research_state_from_project
        _research_state = research_state_from_project(self.project)
        self._research_last_signature = _research_state["last_signature"]
        self._research_last_run_at = _research_state["last_run_at"]
        self._research_run_count = _research_state["run_count"]
        self._research_failures = _research_state["failures"]
        self._research_last_status = _research_state["last_status"]
        self._research_calls = 0
        self._research_turn_calls = 0
        self._research_turn_started = False
        self._stopped = False
        self._full_score_aborting = False
        self.ctx.abort_run = self._abort_on_full_score
        self.brief = build_brief(project)
        self._write_brief()
        self._project_skill_names = self._write_skills()
        self.model = project_model(cfg.get("model"))
        # 仅记录实际 provider 故障后的原子回退 pair；正常路由在每次新建会话时解析。
        self._pass_provider = None
        self._pass_model = None
        self._role_provider_cur = ""
        self._roles = build_subagents(self.objective)
        # 2026-11-18：保留含能力索引占位符的原始模板，供运行时按局面重渲染
        try:
            self._worker_templates = build_subagent_templates(self.objective)
        except Exception:
            self._worker_templates = {}
        # TSecBench 二进制逆向模式：题面下发可执行文件/固件/字节码 → 受限工人集合
        self.binary_mode = _project_binary_mode(self.project, self.objective, self.brief)
        self.benchmark_mode = bm is not None
        self.last_session_id: str | None = None
        self._connected = False
        register_project_mcp(self.ctx)

    def _write_brief(self) -> None:
        if not self.brief:
            return
        try:
            with open(os.path.join(self.workspace_dir, "BRIEF.md"), "w", encoding="utf-8") as f:
                f.write("# 题目简报\n\n" + self.brief + "\n")
        except OSError:
            pass
        self._write_findings_template()

    def _write_findings_template(self) -> None:
        """FINDINGS.md —— 跨会话/跨工人的**已确认事实台账**（只增不改）。

        2026-11-09 复盘：同一题并发 3-12 个编排器会话时，实测 25%-70% 的动作是
        重复的；同一题的两个工人会互相推翻已确认事实（"登录忽略密码"这条已验事实
        在 4 个会话里被各自重新否证一遍）。根因是没有任何**共享的、只增的事实台账**：
        每个会话只信自己的 timeline，图节点又不足以承载"已否证"这种结论。

        这里只创建模板（不覆盖已有文件），让从者/工人在第一轮就看到这个位置。
        """
        path = os.path.join(self.workspace_dir, "FINDINGS.md")
        if os.path.exists(path):
            return
        try:
            with open(path, "w", encoding="utf-8") as f:
                f.write(
                    "# FINDINGS —— 已确认事实台账（只增不改，跨会话共享）\n\n"
                    "规则：**确认或否证一条事实后的第一个动作就是写这里**，每次一行。\n"
                    "新会话/新工人开局先读本文件，禁止重新验证已在此登记的事实。\n\n"
                    "格式：`- [CONFIRMED|REJECTED] <事实一句话> | 证据: <命令/响应特征> | 时刻: <HH:MM>`\n\n"
                    "## 已确认\n\n"
                    "## 已否证（不要再试这个方向）\n\n"
                    "## 环境故障（502/上游挂/端口不通，需 rebind）\n\n"
                )
        except OSError:
            pass

    def refresh_brief(self, project: dict | None = None) -> str:
        """入口重绑后按新 project 重写 BRIEF.md，避免从者继续打旧 vhost。"""
        if isinstance(project, dict):
            self.project = project
            ctx = getattr(self, "ctx", None)
            if ctx is not None:
                ctx.project = project
        self.brief = build_brief(self.project)
        self._write_brief()
        self.binary_mode = _project_binary_mode(self.project, self.objective, self.brief)
        return self.brief

    def _write_skills(self) -> list[str]:
        try:
            from .project_skills import install_into_workspace
            return install_into_workspace(self.workspace_dir, objective=self.objective)
        except OSError:
            return []

    def _output_lang(self) -> str:
        proj = getattr(self.ctx, "project", None) or self.project or {}
        return config_output_lang(proj.get("config") if isinstance(proj, dict) else {})

    async def _refresh_focus_graph(self) -> dict:
        """每轮只取一次攻击图：同一快照供 focus、链状态与 research_trigger 使用。"""
        graph: dict = {}
        # 必须每轮清空，避免从多阶段/多主机切回简单题或读图失败后泄漏旧简报。
        self._chain_brief = ""
        self._host_triage_brief = ""
        try:
            from ..graph import store as gstore
            graph = await gstore.get_graph(self.project_id) or {}
            nodes = graph.get("nodes") or []
            lines: list[str] = []
            for n in nodes:
                ntype = str(n.get("type") or "")
                title = str(n.get("title") or n.get("key") or "")
                tags = " ".join(str(t) for t in (n.get("tags") or []))
                if not (title or tags):
                    continue
                lines.append(f"{ntype} {title} {tags}")
                if len(lines) >= 40:
                    break
            self._focus_graph_lines = lines
        except Exception:
            self._focus_graph_lines = []
        if not isinstance(graph, dict):
            graph = {}
        # 平台声明的多 flag 是开局即知的链模式信号，不能等第二面 goal 出现才启用。
        try:
            expected_flags = int((self._project_cfg() or {}).get("flag_count") or 1)
        except Exception:
            expected_flags = 1
        if expected_flags > 1:
            graph = dict(graph)
            stats = dict(graph.get("stats") or {})
            try:
                current_expected = int(stats.get("flag_count") or 0)
            except (TypeError, ValueError):
                current_expected = 0
            stats["flag_count"] = max(expected_flags, current_expected)
            graph["stats"] = stats
        try:
            from ..host_triage import host_triage_brief
            # host_triage_brief 自己保证只在多主机时返回文本；失败不阻断 hunt。
            self._host_triage_brief = str(host_triage_brief(graph, max_chars=1600) or "").strip()
        except Exception:
            self._host_triage_brief = ""
        self._turn_graph = graph
        if graph:
            try:
                from ..chain import chain_brief, chain_status, write_checkpoint
                status = chain_status(graph)
                multi_stage = bool(status.get("multi_stage")) if isinstance(status, dict) else False
            except Exception:
                multi_stage = False
            if multi_stage:
                # 只保存本轮快照的动态 user 文本；静态 system 完全不变。
                try:
                    self._chain_brief = str(chain_brief(graph, max_chars=2400) or "").strip()
                except Exception:
                    self._chain_brief = ""
                try:
                    write_checkpoint(
                        self.workspace_dir, graph,
                        run_id=str(getattr(self.ctx, "run_id", "") or ""),
                        extra={"brief_chars": len(self._chain_brief)},
                    )
                except Exception:
                    # checkpoint 故障不得阻断原有 hunt；下一轮会按新快照重试。
                    pass
        return graph

    def _lead_focus(self) -> str:
        """给能力索引用的「当前局面」文本（同步、轻量、失败返回空）。

        2026-11-17：索引曾占系统提示 50.7% 且每轮重发，但单轮只用得上 3~5 条。
        这里用题面 + 已确认事实台账做相关性排序的输入；拿不到就返回空，
        索引退回原顺序（绝不因为检索挂了就丢能力）。

        2026-11-18：补上**攻击图节点**——「当前局面的形状」最直接的来源就是
        已经落到图上的节点（发现了什么服务、什么信息点、什么漏洞、什么端口）。
        此前 focus 只有题面 + 台账（且台账当时恒空），导致 worker 侧的
        focus 几乎等价于「题面」，裁剪效果打折；图节点是确定性的局面信号。
        """
        parts: list[str] = []
        try:
            parts.append(str(self.brief or ""))
        except Exception:
            pass
        try:
            p = os.path.join(self.workspace_dir, "FINDINGS.md")
            if os.path.isfile(p):
                with open(p, encoding="utf-8", errors="ignore") as f:
                    # 只取尾部：最新确认事实最贴近当前局面
                    tail = f.read()[-4000:]
                parts.append(tail)
        except OSError:
            pass
        try:
            ports = getattr(self.ctx, "primary_port", None)
            if ports:
                parts.append(f"端口 {ports}")
        except Exception:
            pass
        # 攻击图节点：类型 + 标题 + 标签（这是"看到什么形状"的真实证据）
        # 节点快照由 _refresh_focus_graph() 在每轮开始时异步取好放这里
        # （_lead_focus 是同步的，不能直接 await 图查询）。
        try:
            for line in (getattr(self, "_focus_graph_lines", None) or []):
                parts.append(line)
        except Exception:
            pass
        blob = "\n".join(x for x in parts if x).strip()
        return blob[:6000]

    def _project_cfg(self) -> dict | None:
        return (self.project or {}).get("config") if isinstance(self.project, dict) else None

    def _lead_system(self) -> str:
        """lead 职责/边界常驻；动态局面路由只在 user instruction 中出现。"""
        cfg = self._project_cfg()
        text = build_system_prompt(
            self.scope, self.workspace_dir, self.objective, self.brief,
            output_lang=self._output_lang(),
            binary=getattr(self, "binary_mode", False),
            project_cfg=cfg,
            focus="",
        )
        # prompts.py 的 CTF 模板自带静态全量索引。移除它，避免“静态大索引 +
        # 动态小索引”双份常驻；非 CTF 模板没有该块，自然跳过。
        try:
            from .prompts import _capability_block, _des_domain_for
            cap = _capability_block(
                des_domain="" if getattr(self, "binary_mode", False) else _des_domain_for(cfg),
                focus="",
            )
            if cap:
                text = text.replace(
                    cap,
                    "本轮按局面召回的能力路由见 user instruction 的【本轮能力路由】块。",
                )
        except Exception:
            pass
        return text

    def _role_system(self, role: str) -> str:
        spec = self._roles.get(role) or {}
        prompt = self._render_worker_capability(role, str(spec.get("prompt") or ""))
        # T2：worker 只看到本角色真实可用的工具（此前把全量 35 个工具名都写进 system）。
        from .tools import role_tool_names

        tools = ", ".join(role_tool_names(role, tool_names(self.objective)))
        from ..i18n.prompts import with_output_lang
        return with_output_lang(
            f"{prompt}\n\n"
            f"工作目录：{self.workspace_dir}\n"
            f"可用工具：{tools}。禁止再开子进程或套娃。\n"
            "越界与破坏性写入由平台硬拦，不要改业务状态。",
            self._output_lang(),
        )

    def _render_worker_capability(self, role: str, prompt: str) -> str:
        """返回静态 worker system；focused 能力块由 _focused_instruction 每轮注入。"""
        from .prompts import _WORKER_CAP_BLOCK_MARKER, worker_capability_block
        note = "本轮相关能力路由见 user instruction 的【本轮能力路由】块。"
        tpl = str((getattr(self, "_worker_templates", None) or {}).get(role) or "")
        if tpl and _WORKER_CAP_BLOCK_MARKER in tpl:
            return tpl.replace(_WORKER_CAP_BLOCK_MARKER, note)
        # 手工构造/旧缓存没有模板时，移除 build 期渲染的同一份静态索引。
        try:
            block = worker_capability_block(role, limit=24, project_cfg=self._project_cfg())
            if block:
                prompt = prompt.replace(block, note)
        except Exception:
            pass
        if role == "research":
            # 旧 spec 已展开目录时，按标题截断兜底；攻击路由绝不能进入研究院。
            prompt = prompt.split("能力索引（", 1)[0].rstrip()
        return prompt.replace(_WORKER_CAP_BLOCK_MARKER, note)

    def _focused_instruction(self, role: str, instruction: str) -> str:
        """动态链简报/focus/能力索引只进 user，绝不改变 Pi system 哈希。"""
        chain_brief = str(getattr(self, "_chain_brief", "") or "").strip()
        known_roles = set(getattr(self, "_roles", None) or {})
        if (
            chain_brief and not is_review_role(role)
            and (role == "lead" or role == "research" or role in known_roles)
        ):
            marker = "【多阶段攻击链 · 仅此 user 消息有效】"
            text = str(instruction or "")
            if marker not in text:
                instruction = text + "\n\n" + marker + "\n" + chain_brief
        triage_brief = str(getattr(self, "_host_triage_brief", "") or "").strip()
        if (
            triage_brief and not is_review_role(role) and role != "research"
            and (role == "lead" or role in known_roles)
        ):
            marker = "【多主机价值排序 · 仅此 user 消息有效】"
            text = str(instruction or "")
            if marker not in text:
                instruction = text + "\n\n" + marker + "\n" + triage_brief
        # research 只获得链事实简报，不获得攻击工人能力索引；其工具白名单不变。
        if role == "research" or is_review_role(role):
            return instruction
        if role != "lead" and role not in known_roles:
            return instruction
        try:
            from .prompts import worker_capability_block
            block = worker_capability_block(
                role,
                focus=self._lead_focus(),
                limit=8,
                project_cfg=self._project_cfg(),
            )
        except Exception:
            block = ""
        if not block:
            return instruction
        return (
            str(instruction or "")
            + "\n\n【本轮能力路由 · 按当前局面动态召回，仅此 user 消息有效】\n"
            + str(block).strip()
        )

    def _research_system(self) -> str:
        spec = (getattr(self, "_roles", None) or {}).get("research") or {}
        from .tools import research_tool_names
        tools = ", ".join(sorted(research_tool_names()))
        prompt = self._render_worker_capability(
            "research",
            str(spec.get("prompt") or "你是只读研究院：检索、核对并提交合格方法卡。"),
        )
        return (
            prompt
            + f"\n\n工作目录：{self.workspace_dir}\n"
            + f"可用工具严格限为：{tools}。\n"
            "禁止交旗、派工、写攻击图或修改业务状态；run_cmd 仅本地只读/检索/版本核对，"
            "http_request 仅 GET/HEAD。submit_methods 后写「研究完成」并结束。"
        )

    async def _persist_research_state(self, status: str) -> None:
        """Persist the small cursor, merging with the latest project config."""
        if status == "failed":
            self._research_failures = int(getattr(self, "_research_failures", 0) or 0) + 1
        self._research_last_status = str(status or "")
        from ..projects import get_project, update_config
        latest = await get_project(self.project_id)
        cfg = dict((latest or self.project).get("config") or {})
        cfg["research_state"] = {
            "last_signature": str(getattr(self, "_research_last_signature", "") or ""),
            "last_run_at": float(getattr(self, "_research_last_run_at", 0.0) or 0.0),
            "run_count": int(getattr(self, "_research_run_count", 0) or 0),
            "failures": int(getattr(self, "_research_failures", 0) or 0),
            "last_status": self._research_last_status,
        }
        await update_config(self.project_id, cfg)
        self.project["config"] = cfg
        try:
            self.ctx.project = self.project
        except Exception:
            pass

    async def _research_emit(self, status: str, reason: str = "", **extra) -> None:
        payload = {"status": status, "reason": str(reason or "")[:240], **extra}
        try:
            await emit(self.project_id, "research", payload, run_id=self.ctx.run_id)
        except Exception:
            pass
        try:
            await self._persist_research_state(status)
        except Exception:
            # 持久化故障不能阻断研究或主流程；当前进程内游标仍有效。
            pass

    async def _prepare_research(self, graph: dict) -> tuple | None:
        """每轮最多评估/启动一次；触发状态在 ProjectAgent 生命周期内连续维护。"""
        if bool(getattr(settings, "plain_agent_mode", False)):
            return None
        if bool(getattr(self, "_research_turn_started", False)):
            return None
        try:
            from .research import entry_research_trigger, research_trigger
        except ModuleNotFoundError as e:
            if str(e.name or "").endswith(".research"):
                return None
            await self._research_emit("failed", error=f"import: {e}")
            return None
        except Exception as e:
            await self._research_emit("failed", error=f"import: {e}")
            return None
        now_ts = time.time()
        run_count = int(getattr(self, "_research_run_count", 0) or 0)
        max_runs = int(getattr(settings, "research_per_run", 2) or 0)
        try:
            # entry 只在整个 ProjectAgent 尚未运行过 research 时评估；确认图 + 本地
            # KB/PoC 双命中才返回请求。无命中则完整走原有触发链，不消耗 stall 额度。
            reason, signature = entry_research_trigger(
                graph,
                enabled=bool(getattr(settings, "research_entry_enabled", True)),
                run_count=run_count,
                max_runs=max_runs,
            )
            if not reason:
                reason, signature = research_trigger(
                    self.project, graph,
                    pass_n=int(getattr(self.ctx, "research_pass_n", 1) or 1),
                    stall=int(getattr(self.ctx, "research_stall", 0) or 0),
                    now=now_ts,
                    last_signature=str(getattr(self, "_research_last_signature", "") or ""),
                    last_run_at=float(getattr(self, "_research_last_run_at", 0.0) or 0.0),
                    run_count=run_count,
                    cooldown_sec=int(getattr(settings, "research_cooldown_sec", 240) or 0),
                    max_runs=max_runs,
                )
        except Exception as e:
            await self._research_emit("failed", error=f"trigger: {type(e).__name__}: {e}")
            return None
        if not reason:
            return None
        self._research_turn_started = True
        self._research_last_signature = str(signature or "")
        self._research_last_run_at = now_ts
        self._research_run_count = int(getattr(self, "_research_run_count", 0) or 0) + 1
        self._research_calls = int(getattr(self, "_research_calls", 0) or 0) + 1
        self._research_turn_calls = int(getattr(self, "_research_turn_calls", 0) or 0) + 1
        try:
            self.ctx.research_calls = self._research_calls
        except Exception:
            pass
        from .. import methods as method_store
        previous = method_store.load(self.workspace_dir)
        before_stats = method_store.stats(self.workspace_dir)
        names = list(getattr(self.ctx, "task_subagents", None) or [])
        if "research" not in names:
            names.append("research")
            self.ctx.task_subagents = names
        await self._research_emit(
            "triggered", str(reason), signature=str(signature or ""),
            entry=str(reason or "").startswith("entry:"),
            run_count=self._research_run_count, calls=self._research_calls,
        )
        return str(reason), previous, before_stats

    async def _close_research_session(self) -> None:
        """只关闭 research Pi；lead/worker/review 均不受研究超时影响。"""
        drop = [
            s for s in list(getattr(self, "_sessions", None) or [])
            if str(getattr(s, "role", "") or "") == "research"
        ]
        pooled = (getattr(self, "_pi_pool", None) or {}).pop("research", None)
        if pooled is not None and pooled not in drop:
            drop.append(pooled)
        for sess in drop:
            try:
                sess._ctf_cancel_requested = True
            except Exception:
                pass
            try:
                self._sessions.remove(sess)
            except (AttributeError, ValueError):
                pass
            try:
                await sess.close()
            except Exception:
                pass

    @staticmethod
    def _method_key(card: dict) -> tuple:
        return (
            " ".join(str(card.get("title") or "").lower().split()),
            tuple(str(x or "") for x in (card.get("steps") or [])),
            str(card.get("poc") or ""), str(card.get("source") or ""),
        )

    def _new_qualified_methods(
        self, before: list[dict], after: list[dict], *, quote_blob: str = "",
    ) -> list[dict]:
        from .. import methods as method_store
        old = {self._method_key(c) for c in before if isinstance(c, dict)}
        added: list[dict] = []
        seen: set[tuple] = set()
        for card in after:
            if not isinstance(card, dict):
                continue
            key = self._method_key(card)
            if key in old or key in seen:
                continue
            seen.add(key)
            # submit_methods 已验收一次；这里再验收可防止并发/手工写坏 JSON 后派工。
            accepted, _ = method_store.validate(
                [card], quote_blob=quote_blob, workspace=self.workspace_dir,
            )
            if accepted:
                added.append(card)
        return added

    async def _research_worker(
        self, graph: dict, previous_methods: list[dict], before_stats: dict, reason: str,
    ) -> dict:
        from .. import methods as method_store
        try:
            from .research import execution_role, execution_task, research_brief
            brief = research_brief(self.project, graph, previous_methods, reason)
            instruction = (
                str(brief or "")
                + "\n\n只提交通过验收的新方法卡；没有合格卡就如实说明。"
                "submit_methods 后只写「研究完成」收尾并结束，不要继续调用工具。"
                "工具预算用完后立即提交卡片或写「研究完成：无合格卡」，不要继续阅读犹豫。"
            )
            from .mcp_http import reset_research_budget
            reset_research_budget(self.project_id)
            timeout = max(0.05, float(getattr(settings, "research_timeout_sec", 360) or 360))
            result = await asyncio.wait_for(
                self._run_one("research", self._research_system(), instruction),
                timeout=timeout,
            )
        except asyncio.TimeoutError:
            await self._close_research_session()
            await self._research_emit("failed", reason, error="timeout")
            return {"text": "", "tool_uses": 0, "role": "research", "error": "timeout"}
        except asyncio.CancelledError:
            await self._close_research_session()
            raise
        except Exception as e:
            await self._close_research_session()
            await self._research_emit(
                "failed", reason, error=f"{type(e).__name__}: {e}",
            )
            return {"text": "", "tool_uses": 0, "role": "research", "error": str(e)[:240]}

        try:
            after_stats = method_store.stats(self.workspace_dir)
            after_methods = method_store.load(self.workspace_dir)
            try:
                from .tools import _tool_output_blob
                quote_blob = await _tool_output_blob(self.ctx, limit_events=40)
            except Exception:
                quote_blob = ""
            added = self._new_qualified_methods(
                previous_methods, after_methods, quote_blob=quote_blob,
            )
            delegated = False
            if added:
                from .research import execution_role, execution_task
                role = str(execution_role(self.project, graph) or "").strip().lower()
                task = str(execution_task(added, reason) or "").strip()
                if role and task and role != "research" and role != "lead" and not is_review_role(role):
                    queue = list(getattr(self.ctx, "delegated_tasks", None) or [])
                    item = {"role": role, "task": task}
                    if item not in queue:
                        queue.append(item)
                        self.ctx.delegated_tasks = queue
                        delegated = True
                        wake = getattr(self.ctx, "_delegate_wake", None)
                        if wake is not None:
                            wake.set()
            await self._research_emit(
                "completed", reason, new_cards=len(added), delegated=delegated,
                before=before_stats, after=after_stats,
            )
            if isinstance(result, dict):
                result["new_methods"] = len(added)
                result["delegated"] = delegated
                return result
            return {"text": "", "tool_uses": 0, "role": "research", "new_methods": len(added)}
        except Exception as e:
            await self._research_emit("failed", reason, error=f"completion: {type(e).__name__}: {e}")
            return {"text": "", "tool_uses": 0, "role": "research", "error": str(e)[:240]}

    def _fanout_roles(self) -> list[str]:
        if bool(getattr(settings, "plain_agent_mode", False)):
            return []
        raw = list(getattr(self.ctx, "fanout_roles", None) or [])
        known = set(self._roles)
        binary = bool(getattr(self, "binary_mode", False))
        binary_whitelist = {"reverse", "protocol-model"}
        out: list[str] = []
        seen: set[str] = set()
        for r in raw:
            n = str(r or "").strip().lower()
            if is_review_role(n) or n == "research":
                continue
            if n in known and n not in seen:
                out.append(n)
                seen.add(n)
        if not out:
            defaults = (
                binary_fanout_roles(self.objective)
                if binary else
                default_fanout_roles(self.objective)
            )
            for n in defaults:
                if n in known and n not in seen:
                    out.append(n)
                    seen.add(n)
        if binary:
            # 二进制逆向模式：只允许 reverse / protocol-model（实测版语义）
            out = [n for n in out if n in binary_whitelist] or ["reverse"]
            return out
        if getattr(self, "benchmark_mode", False):
            # TSecBench 评测模式：不按项目闸截断，由整机槽位兜底（实测版「无上限」语义）。
            # P81：但可以用 max_fanout_per_turn 主动限流（A/B 用；0=不限）。
            cap = int(getattr(settings, "max_fanout_per_turn", 0) or 0)
            return out[:cap] if cap > 0 else out
        return cap_hunt_workers(out)

    async def connect(self, *, jitter: bool = False) -> None:
        _ = jitter
        self._connected = True

    async def close(self) -> None:
        project = getattr(getattr(self, "ctx", None), "project", None)
        await self._stop_background()
        await self._close_sessions(keep_review=False)
        self._connected = False
        if getattr(self, "_owns_mcp", True):
            unregister_project_mcp(self.project_id)
        try:
            from ..engine.scheduler import manager as _mgr
            if not getattr(_mgr, "shutting_down", False) and isinstance(project, dict):
                from ..review.jobs import schedule_drain
                schedule_drain(project)
        except Exception:
            pass
        # 2026-11-17：失败蒸馏。原本只在 getflag 时蒸馏，导致 46% 的浪费
        # （未解题时长）完全没沉淀。这里在会话收尾时把失败的 intent 汇总成
        # 可复用教训；样本不足就什么也不写，不影响收尾。
        try:
            if isinstance(project, dict):
                from ..memory.evolve import distill_failures
                await distill_failures(project)
        except Exception:
            pass
        # 2026-11-19（P28）：把本题「可迁移」结论追加到**父项目共享台账**，
        # 让同场其它题也能看到（本场实测 78 条结论跨题复用率 0%）。
        # 走 P27 的 transferable_fact 脱敏，绝不把本题 flag/答案带进别的题。
        try:
            if isinstance(project, dict):
                await self._append_to_parent_ledger(project)
        except Exception:
            pass
        # 2026-11-19（P27）：成功蒸馏 —— 与失败蒸馏对称。
        # 失败只教「别走这条」，成功才教「这样走通了」。本场实战里 78 条台账
        # 中 74 条是高质量可迁移结论，此前完全没被沉淀成 lesson。
        # 只在本项目确已通关时产 lesson（没通关不写，避免把运气当手法）。
        try:
            if isinstance(project, dict):
                from ..memory.evolve import distill_successes
                from ..graph import store as _gs
                _graph = None
                try:
                    _graph = await _gs.get_graph(str(project.get("id") or ""))
                except Exception:
                    _graph = None
                await distill_successes(project, _graph)
        except Exception:
            pass
        try:
            await self.ctx.aclose()
        except Exception:
            pass

    async def _append_to_parent_ledger(self, project: dict) -> None:
        """把本题可迁移结论追加到父项目共享台账（P28）。

        只在「真做出来了」才算：有正确 flag 或有已验证 vuln/goal ——
        否则会把卡住的猜测扩散给同场其它题。
        """
        pid = str(project.get("id") or self.project_id or "")
        parent_id = ""
        try:
            parent_id = str(project.get("parent_id") or "")
        except Exception:
            parent_id = ""
        if not pid or not parent_id:
            return
        from ..config import settings as _settings
        from ..db import db as _db
        from ..memory.sharedledger import append_shared, shared_enabled
        from ..memory.successdistill import facts_from_ledger
        from ..projects import get_project as _get_proj

        # 父项目开关
        try:
            parent = await _get_proj(parent_id)
        except Exception:
            parent = None
        pcfg = ((parent or {}).get("config") or {}) if isinstance(parent, dict) else {}
        if not shared_enabled(pcfg):
            return
        # 只从"真做出来"的题抽
        try:
            row = await _db.fetchone(
                "SELECT COUNT(*) AS n FROM flags WHERE project_id=? AND correct=1", (pid,)
            )
            n_flags = int((row or {}).get("n") or 0) if isinstance(row, dict) else 0
        except Exception:
            n_flags = 0
        if n_flags <= 0:
            # 没有正确 flag：退一步看图上有没有已验证漏洞/goal
            try:
                g_row = await _db.fetchone(
                    "SELECT COUNT(*) AS n FROM nodes WHERE project_id=? "
                    "AND (type='goal' OR (type='vuln' AND IFNULL(status,'')!=''))",
                    (pid,),
                )
                n_vuln = int((g_row or {}).get("n") or 0) if isinstance(g_row, dict) else 0
            except Exception:
                n_vuln = 0
            if n_vuln <= 0:
                return
        # 抽本题可迁移结论
        facts: list[str] = []
        try:
            fp = os.path.join(str(_settings.workspaces_dir), pid, "FINDINGS.md")
            if os.path.isfile(fp):
                with open(fp, encoding="utf-8", errors="ignore") as f:
                    facts = facts_from_ledger(f.read(), limit=8)
        except Exception:
            facts = []
        if not facts:
            return
        parent_ws = os.path.join(str(_settings.workspaces_dir), parent_id)
        name = str(project.get("name") or pid)
        written = append_shared(parent_ws, facts, source=name)
        if written:
            try:
                await emit(
                    self.project_id, "log",
                    {"level": "info",
                     "message": f"已向战役共享台账追加 {written} 条可迁移结论"
                                "（同场其它题可见，已脱敏）"},
                    run_id=None,
                )
            except Exception:
                pass

    async def interrupt(self, *, halt: bool = True) -> None:
        if halt:
            await self._stop_background()
        sessions = list(self._sessions)
        if not halt:
            sessions = [
                s for s in sessions
                if not is_review_role(str(getattr(s, "role", "") or ""))
            ]
        for s in sessions:
            try:
                s._ctf_cancel_requested = True
                await s.abort()
            except Exception:
                pass
        if halt:
            await self._close_sessions(keep_review=False)
        else:
            await self._abort_hunt_prompts()

    async def _stop_background(self) -> None:
        self._stopped = True
        try:
            self._review_wake.set()
        except Exception:
            pass
        task = self._review_task
        if task is not None and not task.done():
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                if not task.cancelled() and not task.done():
                    raise
            except Exception:
                pass
        self._review_task = None
        page = self._page_task
        if page is not None and not page.done():
            page.cancel()
        self._page_task = None

    async def _abort_roles(self, roles: set[str]) -> list[str]:
        """中止指定角色的 Pi（从者收工后收掉仍在跑的工人）。不碰二次验证会话。"""
        want = {str(r) for r in roles if r and r != "lead" and not is_review_role(str(r))}
        aborted: list[str] = []
        for s in list(self._sessions):
            role = str(getattr(s, "role", "") or "")
            if role not in want:
                continue
            try:
                s._ctf_cancel_requested = True
                await s.abort()
            except Exception:
                pass
            aborted.append(role)
        return aborted

    async def _abort_hunt_prompts(self) -> None:
        """结束本轮从者/工人的 prompt，进程保留给下一轮。不杀复核 Pi。"""
        for s in list(self._sessions):
            role = str(getattr(s, "role", "") or "")
            if is_review_role(role):
                continue
            try:
                s._ctf_cancel_requested = True
                await s.abort()
            except Exception:
                pass

    async def _close_sessions(self, *, keep_review: bool = False) -> None:
        if keep_review:
            drop = [
                s for s in self._sessions
                if not is_review_role(str(getattr(s, "role", "") or ""))
            ]
            keep = [
                s for s in self._sessions
                if is_review_role(str(getattr(s, "role", "") or ""))
            ]
            self._sessions = keep
            for role, sess in list(self._pi_pool.items()):
                if not is_review_role(role):
                    self._pi_pool.pop(role, None)
                    if sess not in drop:
                        drop.append(sess)
        else:
            drop = list(self._sessions)
            self._sessions = []
            self._pi_pool.clear()
        if not drop:
            return
        for sess in drop:
            try:
                sess._ctf_cancel_requested = True
            except Exception:
                pass
        await asyncio.gather(*(s.close() for s in drop), return_exceptions=True)

    async def reset_session(self) -> None:
        await self.begin_fresh_session(connect=False)

    async def begin_fresh_session(self, *, connect: bool = True) -> None:
        """回合边界：只中止 hunt prompt，保留池化进程与后台 review。"""
        await self._abort_hunt_prompts()
        self.last_session_id = None
        self._connected = bool(connect)

    async def restart_hunt_sessions(self, *, connect: bool = True) -> None:
        """故障或模型变化：关闭旧 hunt Pi 并重新路由；保留 review 会话。"""
        await self._close_sessions(keep_review=True)
        # _pass_* 仅表示运行时 DeepSeek 故障回退，不是模型路由优先级。
        self._pass_provider = None
        self._pass_model = None
        self.last_session_id = None
        self._connected = bool(connect)

    async def resume_session(self) -> bool:
        await self.begin_fresh_session(connect=True)
        return False

    async def recover_dead_cli(self) -> None:
        await self.restart_hunt_sessions(connect=False)
        try:
            # 扫描/杀进程是同步阻塞调用（遍历 /proc、发信号、等待退出），
            # 直接在事件循环里跑会卡住整个项目的所有 worker。
            await asyncio.to_thread(
                kill_live_for_project, self.project_id, keep_roles={FINDING_REVIEW_ROLE},
            )
        except Exception:
            pass
        try:
            await self.ctx.aclose()
        except Exception:
            pass
        await asyncio.sleep(0.4)
        self._connected = True

    def set_run(self, run_id: str) -> None:
        self.ctx.run_id = run_id

    async def _abort_on_full_score(self) -> None:
        if self._full_score_aborting:
            return
        self._full_score_aborting = True
        await emit(
            self.project_id, "log",
            {"level": "info", "message": "本题满分，立即收工并释放靶场槽位，切换下一题。"},
            run_id=self.ctx.run_id,
        )
        try:
            if self.ctx.project:
                from .. import benchmark as bm
                await bm.close_challenge(self.ctx.project)
        except Exception:
            pass
        try:
            await self.interrupt()
        except Exception:
            pass

    def _review_auto_enabled(self) -> bool:
        """赛道级后台复核总闸：CTF 默认关，SRC/红队/混合默认开。"""
        try:
            from ..review.flags import review_auto_enabled
            cfg = (self.project or {}).get("config") or {}
            objective = (
                getattr(self, "objective", None)
                or cfg.get("objective") or cfg.get("track")
            )
            return bool(review_auto_enabled(objective))
        except Exception:
            # 配置读失败时保持旧行为，不能让守卫把 SRC/红队的复核也误关。
            return True

    def _finding_page_auto_enabled(self) -> bool:
        """赛道级漏洞页总闸：CTF 默认关，SRC/红队/混合默认开。"""
        try:
            from ..review.flags import finding_page_auto_enabled
            cfg = (self.project or {}).get("config") or {}
            objective = (
                getattr(self, "objective", None)
                or cfg.get("objective") or cfg.get("track")
            )
            return bool(finding_page_auto_enabled(objective))
        except Exception:
            return True

    def _kick_review(self) -> None:
        if not self._review_auto_enabled():
            # 已存在的 loop 要能被唤醒后看到守卫并退出；没有 loop 时不建任务。
            try:
                self._review_wake.set()
            except Exception:
                pass
            return
        try:
            self._review_wake.set()
        except Exception:
            return
        self._ensure_review_loop()

    def _ensure_review_loop(self) -> None:
        if self._stopped or not self._review_auto_enabled():
            return
        task = self._review_task
        if task is not None and not task.done():
            return
        try:
            self._review_task = asyncio.get_running_loop().create_task(self._review_loop())
        except RuntimeError:
            return

    async def _review_loop(self) -> None:
        attempts: dict[tuple[str, str], int] = {}
        while not self._stopped:
            # 总闸随时可能在运行中切掉（配置热更/测试），每轮都重新检查。
            if not self._review_auto_enabled():
                return
            await self._review_wake.wait()
            if self._stopped:
                return
            self._review_wake.clear()
            while not self._stopped:
                if not self._review_auto_enabled():
                    return
                try:
                    n = await self._spawn_review_batch(attempts)
                except Exception:
                    n = 0
                try:
                    await self._announce_review_live()
                except Exception:
                    pass
                if not n:
                    self._schedule_pages()
                    break
                if self._review_wake.is_set():
                    self._review_wake.clear()

    def _schedule_pages(self) -> None:
        if self._stopped or not self._finding_page_auto_enabled():
            return
        page = self._page_task
        if page is not None and not page.done():
            return
        try:
            self._page_task = asyncio.get_running_loop().create_task(self._fill_pages_bg())
        except RuntimeError:
            return

    async def _fill_pages_bg(self) -> None:
        try:
            if not self._finding_page_auto_enabled():
                return
            from ..projects import get_project as _gp_rev
            from ..report.pi_finding_page import fill_missing_pi_pages
            await fill_missing_pi_pages(
                self.project_id, project=await _gp_rev(self.project_id),
            )
        except Exception:
            pass

    async def _spawn_review_batch(self, attempts: dict[tuple[str, str], int]) -> int:
        """每条漏洞的二次验证、红队评级各拉起一个 Pi，不等前一条结束。"""
        from ..graph.store import findings_pending_review
        from ..review.flags import get_review_flags
        from ..review.jobs import review_attempt_open, try_claim

        # 赛道总闸在取 pending / claim 之前：关掉后连任务都不会排出来。
        if not self._review_auto_enabled():
            return 0
        flags = get_review_flags()
        if not flags["secondary_verify"] and not flags["redteam_rating"]:
            return 0
        try:
            from ..graph.store import promote_orphan_vuln_nodes
            await promote_orphan_vuln_nodes(self.project_id)
        except Exception:
            pass
        try:
            pending = await findings_pending_review(self.project_id)
        except Exception:
            pending = []
        spawned = 0
        for f in pending:
            fid = str(f.get("id") or "")
            raw = str(f.get("_review_mode") or "both")
            modes = ["secondary", "rating"] if raw == "both" else [raw]
            for mode in modes:
                if mode not in ("secondary", "rating"):
                    continue
                if not fid or not review_attempt_open(attempts, fid, mode):
                    continue
                job = try_claim(self.project_id, fid, mode, source="auto")
                if job is None:
                    continue
                item = dict(f)
                item["_review_mode"] = mode
                item["_job_id"] = job["id"]
                task = asyncio.get_running_loop().create_task(
                    self._review_job(item, mode, attempts)
                )
                self._track_review_task(task)
                spawned += 1
        return spawned

    def _track_review_task(self, task: asyncio.Task) -> None:
        bag = getattr(self, "_review_jobs", None)
        if bag is None:
            bag = set()
            self._review_jobs = bag
        bag.add(task)
        task.add_done_callback(lambda t: bag.discard(t))

    async def _review_job(self, item: dict, mode: str, attempts: dict[tuple[str, str], int]) -> None:
        from ..graph.store import findings_pending_review
        from ..review.jobs import note_review_attempt, release, review_attempt_open

        jid = str(item.get("_job_id") or "")
        fid = str(item.get("id") or "")
        err = ""
        try:
            await self._run_finding_review_items([item], mode=mode, announce=False)
        except Exception as e:
            err = str(e)[:240]
        finally:
            if jid:
                release(jid, status="error" if err else "done", error=err)
            still = False
            try:
                pending = await findings_pending_review(self.project_id)
            except Exception:
                pending = []
            for row in pending or []:
                if str(row.get("id") or "") != fid:
                    continue
                need = str(row.get("_review_mode") or "both")
                if need == mode or need == "both":
                    still = True
            if still:
                n = note_review_attempt(attempts, fid, mode)
                if not review_attempt_open(attempts, fid, mode):
                    try:
                        await emit(
                            self.project_id, "log",
                            {"level": "warn", "message": f"专职复核已试 {n} 次仍未写回这一条，先做下一条。"},
                            run_id=self.ctx.run_id,
                        )
                    except Exception:
                        pass
            try:
                await self._announce_review_live()
            except Exception:
                pass
            self._kick_review()

    async def review_one(self, finding: dict, mode: str, job_id: str = "") -> int:
        """单条手动复核（调用方已占 job；此处不再 claim）。"""
        item = dict(finding or {})
        m = str(mode or "both").strip().lower()
        if m not in ("secondary", "rating"):
            m = "secondary"
        item["_review_mode"] = m
        if job_id:
            item["_job_id"] = job_id
        return await self._run_finding_review_items([item], mode=m)

    async def _emit_review(self, payload: dict) -> None:
        """复核进度广播去重 + 限流（P35-6）。

        三大试题集实测：`finding_review` 事件 8970 条，**单条 finding 最多 218 次广播**，
        而真正成功的二次验证只有 30 条（17%）。绝大多数广播的 payload 一模一样
        （「等待模型回复」），纯粹刷 DB 与 WebSocket。

        规则：payload 与上次完全相同就不再发；不同也至少隔 0.5s。
        真实状态跳变最多延迟 0.5s，对后台复核完全够用。
        """
        import json as _json

        try:
            sig = _json.dumps(payload, ensure_ascii=False, sort_keys=True, default=str)
        except Exception:
            sig = repr(payload)
        now = time.monotonic()
        prev = getattr(self, "_review_sig", None)
        if isinstance(prev, tuple) and len(prev) == 2:
            if prev[0] == sig:
                return
            try:
                if now - float(prev[1]) < 0.5:
                    return
            except (TypeError, ValueError):
                pass
        self._review_sig = (sig, now)
        try:
            await emit(self.project_id, "finding_review", payload, run_id=self.ctx.run_id)
        except Exception:
            pass

    async def _announce_review_live(self) -> None:
        """只广播真正在运行的复核，排队不算进行中。"""
        from ..review.jobs import list_active

        rows = [
            j for j in list_active()
            if str(j.get("project_id") or "") == self.project_id and j.get("status") == "running"
        ]
        ids = [str(j.get("finding_id") or "") for j in rows if j.get("finding_id")]
        titles: list[str] = []
        for j in rows:
            mode = {"secondary": "二次验证", "rating": "红队评级"}.get(str(j.get("mode") or ""), "")
            detail = str(j.get("detail") or "")[:40]
            titles.append(f"{mode} {detail}".strip())
        payload = {
            "status": "running" if ids else "done",
            "count": len(ids),
            "ids": ids,
            "titles": titles,
            "role": FINDING_REVIEW_ROLE,
        }
        await self._emit_review(payload)

    async def _announce_review_queue(self, pending: list[dict], *, attempts: dict[tuple[str, str], int] | None = None) -> None:
        """整队还没做完就保持 running，避免做完一条就把其余显示成已停止。"""
        from ..review.jobs import review_attempt_open

        book = attempts or {}
        open_rows = [
            f for f in pending
            if review_attempt_open(
                book, str(f.get("id") or ""), str(f.get("_review_mode") or "both"),
            )
        ]
        ids = [str(f.get("id") or "") for f in open_rows if f.get("id")]
        payload = {
            "status": "running" if ids else "done",
            "count": len(ids),
            "ids": ids,
            "titles": [str(f.get("title") or "")[:80] for f in open_rows],
            "role": FINDING_REVIEW_ROLE,
        }
        await self._emit_review(payload)

    async def _run_finding_review_items(
        self, pending: list[dict], mode: str | None = None, *, announce: bool = True,
    ) -> int:
        if not pending:
            self._schedule_pages()
            return 0
        modes = {str(f.get("_review_mode") or mode or "both") for f in pending}
        run_mode = str(mode or "").strip().lower()
        if not run_mode:
            run_mode = "both" if len(modes) != 1 else next(iter(modes))
        names = list(getattr(self.ctx, "task_subagents", None) or [])
        if FINDING_REVIEW_ROLE not in names:
            names.append(FINDING_REVIEW_ROLE)
            try:
                self.ctx.task_subagents = names
            except Exception:
                pass
        ids = [str(f.get("id") or "") for f in pending if f.get("id")]
        label = {"secondary": "二次验证", "rating": "红队评级"}.get(run_mode, "二次验证/红队评级")
        await emit(
            self.project_id, "log",
            {
                "level": "info",
                "message": f"专职{label} {len(pending)} 条（后台复核，不挡御主）",
            },
            run_id=self.ctx.run_id,
        )
        if announce:
            await self._emit_review({
                "status": "running",
                "mode": run_mode,
                "finding_id": ids[0] if len(ids) == 1 else "",
                "count": len(pending),
                "ids": ids,
                "titles": [str(f.get("title") or "")[:80] for f in pending],
                "role": FINDING_REVIEW_ROLE,
            })
        role = FINDING_REVIEW_ROLE
        job_id = ""
        if len(pending) == 1 and run_mode in ("secondary", "rating"):
            role = review_pi_role(ids[0], run_mode)
            job_id = str(pending[0].get("_job_id") or "")
        try:
            await self._run_one(
                role,
                finding_review_system_prompt(
                    self.workspace_dir, self.objective, output_lang=self._output_lang(),
                    mode=run_mode,
                ),
                build_finding_review_instruction(pending, mode=run_mode),
                job_id=job_id,
            )
            self._schedule_pages()
        finally:
            if announce:
                try:
                    await self._emit_review({
                        "status": "done",
                        "mode": run_mode,
                        "finding_id": ids[0] if len(ids) == 1 else "",
                        "count": len(pending),
                        "ids": ids,
                        "role": FINDING_REVIEW_ROLE,
                    })
                except Exception:
                    pass
        return len(pending)

    def _pi_lock(self, role: str) -> asyncio.Lock:
        lock = self._pi_locks.get(role)
        if lock is None:
            lock = asyncio.Lock()
            self._pi_locks[role] = lock
        return lock

    def _prompt_lock(self, role: str) -> asyncio.Lock:
        locks = getattr(self, "_prompt_locks", None)
        if locks is None:
            locks = {}
            self._prompt_locks = locks
        lock = locks.get(role)
        if lock is None:
            lock = asyncio.Lock()
            locks[role] = lock
        return lock

    def _install_outbound_tracking(self) -> None:
        """给 HTTP/命令通道加 inflight 与活动心跳，不改 tools/context 的公共实现。"""
        ctx = self.ctx
        if bool(getattr(ctx, "_ctf_outbound_tracking", False)):
            return
        ctx._ctf_outbound_tracking = True
        ctx.outbound_inflight = int(getattr(ctx, "outbound_inflight", 0) or 0)
        ctx.http_inflight = int(getattr(ctx, "http_inflight", 0) or 0)

        def _beat(delta: int, *, http: bool) -> None:
            ctx.outbound_inflight = max(0, int(getattr(ctx, "outbound_inflight", 0) or 0) + delta)
            if http:
                ctx.http_inflight = max(0, int(getattr(ctx, "http_inflight", 0) or 0) + delta)
            role = ""
            try:
                from ..engine.intent_gate import tool_caller_role
                role = str(tool_caller_role.get("") or "")
            except Exception:
                pass
            sess = self._pi_pool.get(role) if role else None
            if sess is not None:
                sess._outbound_inflight = max(
                    0, int(getattr(sess, "_outbound_inflight", 0) or 0) + delta,
                )
                sess._last_activity_mono = time.monotonic()
            try:
                ctx.mark_activity()
            except Exception:
                pass

        original_http = getattr(ctx, "http", None)
        if callable(original_http):
            async def tracked_http(*args, **kwargs):
                _beat(1, http=True)
                try:
                    return await original_http(*args, **kwargs)
                finally:
                    _beat(-1, http=True)
            ctx.http = tracked_http

        original_command = getattr(ctx, "run_command", None)
        if callable(original_command):
            async def tracked_command(*args, **kwargs):
                _beat(1, http=False)
                try:
                    return await original_command(*args, **kwargs)
                finally:
                    _beat(-1, http=False)
            ctx.run_command = tracked_command

    # ------------------------------------------------------------------ 事实板
    def _board_ws(self) -> str:
        return str(getattr(self, "workspace_dir", "") or "")

    def _board_new_step(
        self, role: str, goal: str, *,
        expected_observable: str = "", stop_condition: str = "", coverage_key: str = "",
    ) -> dict | None:
        """给一次指派登记 board step；台账不可用返回 None（不影响派工）。"""
        try:
            from . import board

            return board.new_step(
                self._board_ws(), role=role, goal=goal,
                expected_observable=expected_observable,
                stop_condition=stop_condition,
                coverage_key=coverage_key,
            )
        except Exception:
            return None

    def _board_contract(self, step: dict | None, task: str = "") -> str:
        """把本步合约写进工人指令（Muteki 拆解 L1 的核心：判据/停止/覆盖键）。"""
        if not step:
            return ""
        role = str(step.get("role") or "")
        goal = str(step.get("goal") or task or "")
        expected = str(step.get("expected_observable") or "") or "真实命令与回显，能据此判断成立或排除"
        stop = str(step.get("stop_condition") or "") or "拿到一条可核对结论或确认被排除，立即收尾"
        cov = str(step.get("coverage_key") or "")
        lines = [
            f"【本步合约】步骤 {step.get('id')}"
            + (f"（{role}）" if role else ""),
            f"- 目标：{goal[:200]}",
            f"- 预期可观察：{expected[:160]}",
            f"- 停止条件：{stop[:160]}",
        ]
        if cov:
            lines.append(f"- 覆盖键：{cov}")
        lines.append(
            "- 收尾：返回前必须留一行结论——`FACT: <一句可判读结论> | 证据: <文件路径>` "
            "或 `DEADEND: <测试范围> / <实际结果>`；没跑出结论就写 `DEADEND: 未开展 / <原因>`。"
            "没有这一行，这一步会被记成空跑。"
        )
        lines.append(
            "- 证据必须是**你真实写进工作区**的文件（>0 字节）：引擎会去核对这个文件是否"
            "存在、结论里的关键短语是否真在里面；对不上就只算「未核」，队友用前还要再验一次。"
        )
        return "\n".join(lines)

    def _note_board_result(self, step: dict | None, value, *, role: str = "") -> None:
        """把一次指派的结果落板（fact / deadend / no-conclusion）。永不抛异常。"""
        if not step:
            return
        try:
            from . import board

            text = ""
            err = ""
            if isinstance(value, dict):
                text = str(value.get("text") or "")
                err = str(value.get("error") or "")
            elif isinstance(value, BaseException):
                err = f"{type(value).__name__}: {value}"
            else:
                text = str(value or "")
            parsed = board.parse_worker_report(text)
            if parsed.get("kind"):
                kind = str(parsed["kind"])
                body = str(parsed.get("body") or "")
                evidence = list(parsed.get("evidence") or [])
            elif err:
                kind, body, evidence = "no-conclusion", f"未产出结论（{err[:120]}）", []
            elif text.strip():
                kind, body, evidence = "fact", text.strip()[:600], board.extract_evidence(text)
            else:
                kind, body, evidence = "no-conclusion", "未产出结论", []
            board.record_result(
                self._board_ws(), step, kind=kind, text=body,
                evidence=evidence, role=role or str(step.get("role") or ""), error=err,
            )
        except Exception:
            pass

    def _note_worker_finishing(self) -> None:
        """标记当前 worker 任务「已拿到结果，正在收尾」。

        收尾要落事件、关会话（`_drop_pi` 会等子进程退出），期间没有任何 RPC
        delta。idle 判定若只看"无活动"就会把任务收掉，模型刚产出的结果被丢弃
        （2026-12-24 审计：`test_continuing_activity_keeps_thinking_worker_alive`
        复现：回合返回 lead-done，worker 的 thought-completed 消失）。
        """
        task = asyncio.current_task()
        if task is not None:
            self._finishing_tasks_view().add(task)

    def _clear_worker_finishing(self) -> None:
        task = asyncio.current_task()
        if task is not None:
            self._finishing_tasks_view().discard(task)

    def _finishing_tasks_view(self) -> set:
        """收尾标记集合；兼容不经 __init__ 构造的 agent（测试/反序列化）。"""
        cur = getattr(self, "_finishing_tasks", None)
        if not isinstance(cur, set):
            cur = set()
            self._finishing_tasks = cur
        return cur

    def _prompt_owner_view(self) -> dict:
        cur = getattr(self, "_prompt_owner", None)
        if not isinstance(cur, dict):
            cur = {}
            self._prompt_owner = cur
        return cur

    def _idle_seen_view(self) -> dict:
        cur = getattr(self, "_idle_seen", None)
        if not isinstance(cur, dict):
            cur = {}
            self._idle_seen = cur
        return cur

    def _prompt_started_view(self) -> dict:
        cur = getattr(self, "_prompt_started", None)
        if not isinstance(cur, dict):
            cur = {}
            self._prompt_started = cur
        return cur

    def _prune_task_marks(self) -> None:
        """回收已结束任务在观测表里的残留（这两张表按任务建键，长跑会涨）。"""
        for table in (self._prompt_started_view(), self._idle_seen_view()):
            for dead in [t for t in table if t.done()]:
                table.pop(dead, None)

    def _bind_session_activity(self, sess: PiSession) -> None:
        """把全局活动回调改成带角色时间戳的心跳，供 lead 后有限收口使用。"""
        def _beat() -> None:
            sess._last_activity_mono = time.monotonic()
            try:
                self.ctx.mark_activity()
            except Exception:
                pass

        sess._last_activity_mono = time.monotonic()
        sess.on_activity = _beat

    async def _activity_mono(self, role: str, fallback: float) -> float:
        """用事件库校验活动，避免旧 Pi 时间戳误杀仍在工作的 worker。

        每秒最多查一次最近 100 条事件。角色时间优先；无法对应角色时保守使用
        项目最近活动，DB 无记录再回退到调用方给的会话/任务时间。
        """
        now_mono = time.monotonic()
        now_wall = time.time()
        cache = getattr(self, "_activity_probe_cache", None) or {}
        cached_role = (cache.get("roles") or {}).get(role)
        cached_project = float(cache.get("project") or 0.0)
        if now_mono - float(cache.get("at") or 0.0) < 1.0:
            # 缓存窗口内保守续活，防止 idle_grace<1s 时被旧缓存误杀；
            # 下一次 DB 查询若仍无新事件，再按原时间戳正常收口。
            if cached_role or cached_project:
                return max(float(fallback or 0.0), now_mono)
            return float(fallback or 0.0)
        role_mono = 0.0
        project_mono = 0.0
        try:
            from ..db import db
            import json
            rows = await db.fetchall(
                "SELECT ts,payload FROM events WHERE project_id=? "
                "AND type IN ('thought','tool','tool_result','text','usage') "
                "ORDER BY ts DESC LIMIT 100",
                (self.project_id,),
            )
            for row in rows or []:
                ts = float(row.get("ts") or 0.0)
                if ts <= 0:
                    continue
                mono = now_mono - max(0.0, now_wall - ts)
                if not project_mono:
                    project_mono = mono
                try:
                    payload = json.loads(row.get("payload") or "{}")
                except Exception:
                    payload = {}
                owner = str(payload.get("role") or payload.get("agent") or "").strip().lower()
                if owner == str(role or "").strip().lower() and not role_mono:
                    role_mono = mono
        except Exception:
            pass
        # 同一回合有多个 worker 角色，缓存必须合并而不是互相覆盖；
        # 超过 64 个角色时退化为只留当前角色，避免长跑项目里无限增长。
        roles_cache = dict((cache.get("roles") or {}))
        roles_cache[str(role)] = role_mono
        if len(roles_cache) > 64:
            roles_cache = {str(role): role_mono}
        self._activity_probe_cache = {
            "at": now_mono, "project": project_mono, "roles": roles_cache,
        }
        return max(float(fallback or 0.0), role_mono or project_mono)

    def _note_force_turn_close(self, role: str, exc: BaseException) -> None:
        """进程闸抢槽超时：记录快速收口信号，由外层当前 slice 收掉剩余 hunt。

        不判整个 run 失败、不强杀从者；已收集的结果照常返回，下一回合重新派工。
        """
        self._force_turn_close = True
        self._force_turn_close_reason = f"{role}: {exc}"
        try:
            setattr(self.ctx, "_force_turn_close", True)
        except Exception:
            pass

    def _take_force_turn_close(self) -> bool:
        """读取并清除快速收口信号（每回合只消费一次）。"""
        if not bool(getattr(self, "_force_turn_close", False)):
            return False
        self._force_turn_close = False
        try:
            setattr(self.ctx, "_force_turn_close", False)
        except Exception:
            pass
        return True

    async def _reclaim_stale_worker_slots(self, scheduled_roles: set[str] | list[str]) -> int:
        """项目 hunt 槽接近上限时，释放不在本回合分工里的旧 worker 会话。

        keep = {lead} ∪ scheduled_roles ∪ queued_roles（delegated_tasks 的角色）。
        当前 active/queued/review 一律保留；只关跨回合遗留、已不在本回合分工里的
        旧 worker Pi 会话，把项目内名额让给本回合要拉起的角色。
        """
        try:
            from .pi_runtime import spawn_slot_diagnostics
            diag = spawn_slot_diagnostics(self.project_id)
        except Exception:
            return 0
        try:
            limit = int(diag.get("per_project_limit") or 0)
            used = int(diag.get("project_hunt_used") or 0)
        except (TypeError, ValueError):
            return 0
        # 「接近上限」：只剩 ≤1 个空槽时先清理，避免本回合 spawn 直接排队等到超时。
        if limit <= 0 or used < max(1, limit - 1):
            return 0
        keep = {str(r).strip().lower() for r in (scheduled_roles or ()) if str(r).strip()}
        keep.add("lead")
        try:
            queued = list(getattr(self.ctx, "delegated_tasks", None) or [])
        except Exception:
            queued = []
        for item in queued:
            if isinstance(item, dict):
                role = str(item.get("role") or "").strip().lower()
                if role:
                    keep.add(role)
        reaped: list[str] = []
        for role, sess in list(self._pi_pool.items()):
            name = str(role or "").strip().lower()
            # 只回收真正的旧猎面 Worker：绝不碰 lead/research/review；
            # 正在执行 prompt 的会话即使不在本回合 scheduled 也必须保留。
            if not _is_hunt_worker_role(name) or name in keep:
                continue
            lock = self._prompt_locks.get(role) or self._prompt_locks.get(name)
            if lock is not None and lock.locked():
                continue
            self._pi_pool.pop(role, None)
            try:
                self._sessions.remove(sess)
            except (ValueError, AttributeError):
                pass
            try:
                await sess.close()
            except Exception:
                pass
            reaped.append(name)
        if reaped:
            try:
                await emit(
                    self.project_id, "log",
                    {"level": "info", "message": (
                        "项目内 Pi 槽接近上限，先回收旧 worker 会话："
                        + "、".join(reaped)
                    )},
                    run_id=self.ctx.run_id,
                )
            except Exception:
                pass
        return len(reaped)

    async def _drop_pi(self, role: str, sess: PiSession) -> None:
        """只摘除并关闭指定角色会话，绝不碰 lead/其它 worker。"""
        if self._pi_pool.get(role) is sess:
            self._pi_pool.pop(role, None)
        try:
            self._sessions.remove(sess)
        except (ValueError, AttributeError):
            pass
        try:
            await sess.close()
        except Exception:
            pass

    async def _successor_handoff(self, role: str, reason: str) -> str:
        from .memory_layers import build_successor_brief
        graph = getattr(self, "_turn_graph", None)
        if not isinstance(graph, dict):
            try:
                from ..graph import store as gstore
                graph = await gstore.get_graph(self.project_id) or {}
            except Exception:
                graph = {}
        ctx = self.ctx
        progress = (
            f"flags={int(getattr(ctx, 'flags_correct', 0) or 0)}/"
            f"{int(getattr(ctx, 'flags_needed', 1) or 1)}; "
            f"goal_reached={bool(getattr(ctx, 'goal_reached', False))}"
        )
        return f"role={role}; rotation={reason}\n" + build_successor_brief(
            self.workspace_dir, graph, current_progress=progress,
        )

    async def _acquire_pi(self, role: str, system_prompt: str) -> PiSession:
        async with self._pi_lock(role):
            prompt_hash = hashlib.sha256(system_prompt.encode("utf-8")).hexdigest()
            project = getattr(self, "project", None) or {}
            project_cfg = project.get("config") if isinstance(project, dict) else {}
            chain_provider = str(
                (project_cfg or {}).get("model_provider")
                or (project_cfg or {}).get("model_chain_provider") or ""
            ).strip()
            if not chain_provider and str(self.model or "") in DEFAULT_MODEL_CHAIN:
                chain_provider = DEFAULT_MODEL_PROVIDER
            if chain_provider:
                provider, model = resolve_pi_route(
                    role, self.model, current_provider=chain_provider,
                )
            else:
                provider, model = resolve_pi_route(role, self.model)
            # 仅在实际 provider 故障后启用回退；绝不再用 settings.pi_model 覆盖路由。
            if self._pass_provider and self._pass_model:
                provider, model = self._pass_provider, self._pass_model
            sess = self._pi_pool.get(role)
            successor_brief = ""
            route_changed = bool(
                sess is not None and sess.alive()
                and (
                    str(getattr(sess, "provider", "") or "") != str(provider or "")
                    or str(getattr(sess, "model", "") or "") != str(model or "")
                )
            )
            if (
                sess is not None
                and sess.alive()
                and (getattr(sess, "_system_prompt_hash", "") != prompt_hash or route_changed)
            ):
                # system 已不含动态 focus；这里只响应真实职责/边界或 provider/model 变化。
                try:
                    await sess.close()
                except Exception:
                    pass
                self._pi_pool.pop(role, None)
                try:
                    self._sessions.remove(sess)
                except ValueError:
                    pass
                sess = None
            if sess is not None and sess.alive():
                # 轮换只看最近一次 usage 的上下文水位。total_tokens/cumulative_tokens
                # 是历史累计账单，含重复历史前缀，拿它当 KV 窗口会过早重开会话。
                try:
                    token_budget = max(0, int(getattr(settings, "session_token_budget", 250000) or 0))
                except (TypeError, ValueError):
                    token_budget = 250000
                try:
                    max_rounds = max(0, int(getattr(settings, "session_max_rounds", 0) or 0))
                except (TypeError, ValueError):
                    max_rounds = 0
                cumulative_tokens = max(0, int(
                    getattr(sess, "cumulative_tokens", None)
                    if getattr(sess, "cumulative_tokens", None) is not None
                    else (getattr(sess, "total_tokens", 0) or 0)
                ))
                last_context_tokens = max(0, int(getattr(sess, "last_context_tokens", 0) or 0))
                prompt_rounds = max(0, int(getattr(sess, "prompt_rounds", 0) or 0))
                has_usage = bool(getattr(sess, "usage_seen", False) or last_context_tokens > 0)
                reason = ""
                if token_budget > 0 and last_context_tokens >= token_budget:
                    reason = "token_budget"
                elif (token_budget == 0 or not has_usage) and max_rounds and prompt_rounds >= max_rounds:
                    reason = "round_budget"
                if reason:
                    try:
                        successor_brief = await self._successor_handoff(role, reason)
                    except Exception:
                        successor_brief = "【SUCCESSOR HANDOFF】读取分层状态失败；以攻击图和 FINDINGS.md 为准。"
                    await self._drop_pi(role, sess)
                    sess = None
                    try:
                        await emit(self.project_id, "session_rotation", {
                            "role": role, "reason": reason,
                            # 兼容旧账单字段，同时给出轮换实际使用的窗口水位。
                            "total_tokens": cumulative_tokens,
                            "cumulative_tokens": cumulative_tokens,
                            "last_context_tokens": last_context_tokens,
                            "token_budget": token_budget,
                            "prompt_rounds": prompt_rounds, "max_rounds": max_rounds,
                            "handoff_chars": len(successor_brief),
                            "handoff_sha256": hashlib.sha256(successor_brief.encode("utf-8")).hexdigest(),
                        }, run_id=self.ctx.run_id)
                        await emit(self.project_id, "log", {
                            "level": "info",
                            "message": f"[轮换][压缩] {role} 因 {reason} 重开会话；分层 handoff 只注入新会话首条 user instruction。",
                        }, run_id=self.ctx.run_id)
                    except Exception:
                        pass
            if sess is not None and sess.alive():
                sess.run_id = self.ctx.run_id
                self._bind_session_activity(sess)
                sess._emit = emit
                return sess
            if sess is not None:
                try:
                    await sess.close()
                except Exception:
                    pass
                self._pi_pool.pop(role, None)
                try:
                    self._sessions.remove(sess)
                except ValueError:
                    pass
            self._role_provider_cur = provider
            sess = PiSession(
                cwd=self.workspace_dir,
                system_prompt=system_prompt,
                project_id=self.project_id,
                role=role,
                tools=True,
                emit=emit,
                run_id=self.ctx.run_id,
                on_activity=self.ctx.mark_activity,
                model=model,
                provider=provider,
                skill_paths=skill_abs_paths(self.workspace_dir, self._project_skill_names),
            )
            sess._system_prompt_hash = prompt_hash
            try:
                await sess.start()
            except Exception as e:
                if self._fallback_to_deepseek(f"start: {e}", provider=provider):
                    provider, model = "deepseek", "deepseek-flash"
                    sess = PiSession(
                        cwd=self.workspace_dir,
                        system_prompt=system_prompt,
                        project_id=self.project_id,
                        role=role,
                        tools=True,
                        emit=emit,
                        run_id=self.ctx.run_id,
                        on_activity=self.ctx.mark_activity,
                        model=model,
                        provider=provider,
                        skill_paths=skill_abs_paths(self.workspace_dir, self._project_skill_names),
                    )
                    sess._system_prompt_hash = prompt_hash
                    await sess.start()
                else:
                    raise
            if successor_brief:
                sess._successor_brief = successor_brief
            self._pi_pool[role] = sess
            if sess not in self._sessions:
                self._sessions.append(sess)
            self._bind_session_activity(sess)
            return sess

    def _fallback_to_deepseek(self, why: str, *, provider: str = "") -> bool:
        """实际非 deepseek provider 故障时，以原子 pair 回退 DeepSeek Flash。"""
        cur = (provider or self._role_provider_cur or "").strip().lower()
        if cur in ("", "deepseek"):
            return False
        self._pass_provider = "deepseek"
        self._pass_model = "deepseek-flash"
        print(f"[route] {self.project_id} 回退 deepseek（{why[:120]}）", flush=True)
        return True

    async def _run_one(self, role: str, system_prompt: str, instruction: str, *, job_id: str = "") -> dict:
        # _pi_lock 只保护 acquire；这里必须把 prompt 也锁住，否则同回合多个
        # delegate 会在同一个池化 PiSession 上并发 prompt、清空彼此 texts/_settled。
        async with self._prompt_lock(role):
            _cur = asyncio.current_task()
            if _cur is not None:
                self._prompt_owner_view()[str(role)] = _cur
                self._prompt_started_view()[_cur] = time.monotonic()
            instruction = self._focused_instruction(role, instruction)
            explore = role.strip().lower() in explore_role_names()
            explore_timeout = 0.0
            if explore:
                reset_explore_budget(self.project_id, role)
                try:
                    explore_timeout = max(0.01, float(getattr(settings, "explore_max_seconds", 240) or 240))
                except (TypeError, ValueError):
                    explore_timeout = 240.0
                instruction = (
                    "【短 Explore · 一个明确任务】只处理本条指令中的一个 Intent，不扩展新路线。\n"
                    "终止时只选一种结果：verified fact（已验证事实）、artifact（可复核产物）、"
                    "disproved（已否证）或 blocked（受阻），并附证据路径/hash 或关键输出。\n"
                    f"动作工具最多 {int(getattr(settings, 'explore_max_tool_calls', 12) or 12)} 次；"
                    "图/笔记不占动作预算。预算耗尽或达到时限就立即收尾，不要继续探索。\n\n"
                    + str(instruction or "")
                )
            try:
                sess = await self._acquire_pi(role, system_prompt)
            except Exception as e:
                # 项目槽被占满时不要再排队等到超时后只落一条 warn：
                # 非从者角色记录快速收口信号，外层当前 slice 即收掉剩余 hunt，
                # 下一回合腾出槽位后重新派工；本回合已得结果保留、run 不判失败。
                if _is_hunt_worker_role(role) and is_spawn_slot_timeout(e):
                    self._note_force_turn_close(role, e)
                    return {
                        "text": "", "tool_uses": 0, "role": role,
                        "error": "spawn_slot_timeout", "forced_close": True,
                    }
                raise
            handoff = str(getattr(sess, "_successor_brief", "") or "")
            if handoff:
                # 只注入 successor 的第一条 user 消息；池化后续 prompt 不再重复。
                sess._successor_brief = ""
                instruction = handoff + "\n\n【CURRENT USER TASK】\n" + instruction
            dedicated = explore or role == "research" or (is_review_role(role) and role != FINDING_REVIEW_ROLE)
            if job_id:
                try:
                    sess.review_job_id = job_id
                except Exception:
                    pass
                from ..review.jobs import mark_running, note_review_pid
                proc = getattr(sess, "proc", None)
                note_review_pid(job_id, int(getattr(proc, "pid", 0) or 0))
                mark_running(job_id, "等待模型回复")
            before_tools = int(getattr(sess, "tool_uses", 0) or 0)
            try:
                sess._ctf_cancel_requested = False
                self._clear_worker_finishing()
                self._bind_session_activity(sess)
                pending_prompt = sess.prompt(instruction, timeout=0)
                text = await (
                    asyncio.wait_for(pending_prompt, timeout=explore_timeout)
                    if explore else pending_prompt
                )
                if getattr(sess, "_ctf_cancel_requested", False):
                    raise asyncio.CancelledError()
                after_tools = int(getattr(sess, "tool_uses", 0) or 0)
                self._note_worker_finishing()
                return {
                    "text": text,
                    # PiSession.tool_uses 是进程累计值；串行复用时只能收集本次增量。
                    "tool_uses": max(0, after_tools - before_tools),
                    "role": role,
                }
            except Exception as e:
                if isinstance(e, asyncio.TimeoutError) and explore:
                    # wait_for 已取消当前 prompt；finally 只关闭这个 Explore Pi。
                    # 已生成的文本/工具增量作为 partial 交回，绝不让 lead 一起失败。
                    partial = "".join(getattr(sess, "texts", []) or []).strip()
                    after_tools = int(getattr(sess, "tool_uses", 0) or 0)
                    self._note_worker_finishing()
                    return {
                        "text": partial, "tool_uses": max(0, after_tools - before_tools),
                        "role": role, "partial": True, "error": "timeout",
                    }
                if is_pi_session_busy_error(e):
                    # 防御外层锁之外的意外并发：绝不能关掉正在正常工作的池化会话。
                    raise
                if is_prompt_ack_cancel(sess, e):
                    # abort 先于 ACK 到达不是 provider/模型故障，按普通取消结果处理。
                    raise asyncio.CancelledError() from e
                self._fallback_to_deepseek(
                    f"prompt: {e}", provider=str(getattr(sess, "provider", "") or ""),
                )
                if is_dead_cli_error(e):
                    self._connected = False
                await self._drop_pi(role, sess)
                raise
            finally:
                if job_id:
                    try:
                        sess.review_job_id = ""
                    except Exception:
                        pass
                if dedicated:
                    await self._drop_pi(role, sess)

    async def run_turn(
        self, instruction: str, *,
        worker_splits: dict[str, str] | None = None,
        worker_instruction: str = "",
    ) -> dict:
        # 上一次回合若有未终结任务，禁止直接复用 AgentContext/PiSession 开下一轮。
        previous_live = {
            t for t in getattr(self, "_hunt_tasks", set()) if not t.done()
        }
        if previous_live:
            raise asyncio.TimeoutError("previous turn tasks are still running")
        try:
            self.ctx.task_subagents = []
        except Exception:
            pass
        self._research_turn_calls = 0
        self._research_turn_started = False
        # 每轮只读一次图；focus 与 research_trigger 必须消费同一快照。
        graph = await self._refresh_focus_graph()
        await self.begin_fresh_session(connect=True)
        try:
            research_request = await self._prepare_research(graph)
        except Exception as e:
            await self._research_emit("failed", error=f"prepare: {type(e).__name__}: {e}")
            research_request = None
        try:
            self.ctx.mark_activity()
        except Exception:
            pass
        roles = self._fanout_roles()
        try:
            self.ctx.task_subagents = list(roles)
        except Exception:
            pass
        leftover = 0
        try:
            from ..graph.store import findings_pending_secondary
            leftover = len(await findings_pending_secondary(self.project_id))
        except Exception:
            leftover = 0
        pi_names = ["从者"] + list(roles)
        await emit(
            self.project_id, "log",
            {
                "level": "info",
                "message": "本回合并发 Pi：" + "、".join(pi_names)
                + "（新入库漏洞立刻交专职二次验证"
                + (f"；上回合残留 {leftover} 条马上复核" if leftover else "")
                + "）",
            },
            run_id=self.ctx.run_id,
        )
        lead_instr = instruction
        extra_lead = []
        if bool(getattr(settings, "plain_agent_mode", False)):
            extra_lead.append(
                "普通单 Agent 模式：本回合只有你（lead），不要 delegate 或等待 worker/research；"
                "直接完成侦察、验证、证据保存与交旗。原有目标、缓存和整场时间预算仍然有效。"
            )
        else:
            if roles:
                extra_lead.append(
                    "本回合调度已并发拉起角色会话："
                    + "、".join(f"`{r}`" for r in roles)
                    + "。你是主智能体：这条链由你负责到底，**自己用 `http_request`/`run_cmd` 打洞**；"
                    "工人只做信息收集，他们的结论是线索不是事实，复核后再写图；不要再开子进程。"
                )
            extra_lead.append(
                f"从者或工人一 `report_finding`，专职 `{FINDING_REVIEW_ROLE}` 在后台二次验证；"
                "你不要等复核、不要把二次验证当本回合主线。未复核洞是 pending_review，不能当已结案。"
            )
            extra_lead.append(
                "报出漏洞后工人继续读页面和脚本。从者写完小结只结束你自己，不要因此结束工人。"
            )
        lead_instr = instruction + "\n\n" + "\n".join(extra_lead)
        named = [("lead", self._run_one("lead", self._lead_system(), lead_instr))]
        worker_note = (
            "报出一条漏洞后继续。把入口页和同站内容页里的脚本、图片、下载地址读完，"
            "再沿着这些地址验证。不要因为已经有发现就停。"
            "一种调用形式在同站别的入口上改变了响应，还没在已确认入口上用过，就继续补，不要新造方法名或参数名。"
        )
        # P26：工人拿**自己视角**的底稿（不含「你是从者/调度工人」这类句子），
        # 而不是复用从者的 instruction —— 本场实测 25 条 thought 在吐槽指令矛盾，
        # g-04 甚至推出「没有派工人的工具，我自己单干」。
        worker_base = str(worker_instruction or "").strip() or instruction
        worker_instr = worker_base + "\n\n" + worker_note
        # P24-3：工人差异化分工。此前所有工人拿同一份 instruction
        # （P15 实测动作重复率 25%-70%）。loop 侧按角色亲和度把 assigned
        # 意图拆成正交子任务，这里按角色注入。
        for role in roles:
            split = ""
            try:
                split = str((worker_splits or {}).get(role) or "")
            except Exception:
                split = ""
            instr = worker_instr + ("\n\n" + split if split else "")
            # 覆盖键按"角色 + 本次分工"取，避免同角色多路工人共用一个键
            # （共键会让 board 把不同方向的结果挤成一条）。
            _auto_seed = (split or worker_note)[:400]
            step = self._board_new_step(
                role, split or worker_note[:200],
                expected_observable="", stop_condition="",
                coverage_key=f"{role}:auto:" + hashlib.sha1(
                    _auto_seed.encode("utf-8", "replace")).hexdigest()[:8],
            )
            contract = self._board_contract(step)
            if contract:
                instr = instr + "\n\n" + contract
            named.append((role, self._run_one(role, self._role_system(role), instr), step))

        self.ctx.wake_finding_review = self._kick_review
        self._ensure_review_loop()
        if leftover:
            self._kick_review()
        results: list = []
        pending: set[asyncio.Task] = set()
        task_roles: dict[asyncio.Task, str] = {}
        task_labels: dict[asyncio.Task, str] = {}
        task_steps: dict[asyncio.Task, dict] = {}
        initial_tasks: set[asyncio.Task] = set()
        delegated_results: list[object] = []
        by_role: dict[str, object] = {}
        scheduled_roles = list(roles)
        orphaned = False
        delegate_wake = asyncio.Event()
        previous_wake = getattr(self.ctx, "_delegate_wake", None)
        self.ctx._delegate_wake = delegate_wake
        wake_task: asyncio.Task | None = None
        self._hunt_tasks = set()
        try:
            from ..engine.turn_close import WORKER_ABORT_GRACE_SEC, turn_must_close
            t0 = time.monotonic()
            task_created: dict[asyncio.Task, float] = {}
            lead_done_at: float | None = None
            try:
                from ..project_status import uses_ctf_hunt_clocks
                if uses_ctf_hunt_clocks(getattr(self, "objective", None)):
                    cap = float(getattr(settings, "turn_must_close_sec", 0) or 0)
                else:
                    cap = 0.0
            except (TypeError, ValueError):
                cap = 0.0
            try:
                idle_grace = max(
                    0.05, float(getattr(settings, "worker_after_lead_idle_sec", 30) or 30)
                )
            except (TypeError, ValueError):
                idle_grace = 30.0
            thinking_grace = _thinking_grace_sec()
            # 不再使用 worker_after_lead_max_sec 对活跃 worker 做 180s 硬砍。
            # 活跃任务由自身进展、turn_must_close 和现有遍次/整场预算收口。

            def _spawn(role: str, coro, *, delegated: bool = False, label: str = "",
                       step: dict | None = None) -> asyncio.Task:
                task = asyncio.create_task(coro)
                task_roles[task] = role
                task_labels[task] = label
                if step:
                    task_steps[task] = step
                task_created[task] = time.monotonic()
                pending.add(task)
                self._hunt_tasks.add(task)
                if not delegated:
                    initial_tasks.add(task)
                return task

            def _admit_delegate(role: str) -> bool:
                """同角色串行不增加 fanout；新角色沿用既有角色/资源 admission。"""
                if bool(getattr(settings, "plain_agent_mode", False)):
                    return False
                if role in scheduled_roles:
                    return True
                if role == "lead" or role == "research" or is_review_role(role) or role not in self._roles:
                    return False
                old_fanout = getattr(self.ctx, "fanout_roles", None)
                try:
                    self.ctx.fanout_roles = [*scheduled_roles, role]
                    return role in set(self._fanout_roles())
                except Exception:
                    return False
                finally:
                    try:
                        self.ctx.fanout_roles = old_fanout
                    except Exception:
                        pass

            def _drain_delegated() -> list[dict]:
                """原子取队列并立即登记任务；未获 admission 的留下回合兜底。"""
                queued = list(getattr(self.ctx, "delegated_tasks", None) or [])
                if not queued:
                    return []
                if bool(getattr(settings, "plain_agent_mode", False)):
                    # 包括伪造/切换模式前留下的队列：plain 只允许 lead。
                    self.ctx.delegated_tasks = []
                    return []
                # 此段没有 await，delegate 工具不会在读取与清空之间插入新项。
                self.ctx.delegated_tasks = []
                deferred: list[dict] = []
                started: list[dict] = []
                for raw in queued:
                    if not isinstance(raw, dict):
                        continue
                    role = str(raw.get("role") or "").strip().lower()
                    task_text = " ".join(str(raw.get("task") or "").split())
                    if not role or not task_text:
                        continue
                    if not _admit_delegate(role):
                        # 合法但本回合资源已满的保留；非法角色由 delegate 工具提前拒绝。
                        if role in self._roles and role not in ("lead", "research") and not is_review_role(role):
                            deferred.append({
                                "role": role, "task": task_text,
                                "step_id": raw.get("step_id", ""),
                                "expected_observable": raw.get("expected_observable", ""),
                                "stop_condition": raw.get("stop_condition", ""),
                                "coverage_key": raw.get("coverage_key", ""),
                            })
                        continue
                    if role not in scheduled_roles:
                        scheduled_roles.append(role)
                    step = {
                        "id": str(raw.get("step_id") or ""),
                        "role": role,
                        "goal": task_text,
                        "expected_observable": str(raw.get("expected_observable") or ""),
                        "stop_condition": str(raw.get("stop_condition") or ""),
                        "coverage_key": str(raw.get("coverage_key") or ""),
                    }
                    if not step["id"]:
                        # 队列来自旧版本/其它入口时补登一次，保证结果有处可落。
                        step = self._board_new_step(
                            role, task_text,
                            expected_observable=step["expected_observable"],
                            stop_condition=step["stop_condition"],
                            coverage_key=step["coverage_key"],
                        ) or step
                    contract = self._board_contract(step)
                    instr = (
                        worker_base + "\n\n" + worker_note
                        + f"\n\n【主手指派·本回合新增】{task_text}\n"
                        + "完成这条指派后返回结果；同角色其它指派会按顺序接续，不要并发调用本会话。"
                        + (("\n\n" + contract) if contract else "")
                    )
                    _spawn(
                        role, self._run_one(role, self._role_system(role), instr),
                        delegated=True, label=task_text, step=step,
                    )
                    started.append({"role": role, "task": task_text})
                    names = list(getattr(self.ctx, "task_subagents", None) or [])
                    if role not in names:
                        names.append(role)
                        self.ctx.task_subagents = names
                # 只把未消费项放回；已登记任务绝不会在下回合重复执行。
                self.ctx.delegated_tasks = deferred
                return started

            async def _announce_delegated(started: list[dict]) -> None:
                for item in started:
                    try:
                        await emit(
                            self.project_id, "log",
                            {"level": "info", "message": (
                                f"本回合指派已启动：{item['role']}（{item['task'][:80]}）；"
                                "同角色串行复用 PiSession。"
                            )},
                            run_id=self.ctx.run_id,
                        )
                    except Exception:
                        pass

            async def _take(done_set: set[asyncio.Task]) -> None:
                nonlocal lead_done_at
                for t in done_set:
                    name = task_roles.get(t)
                    if not name:
                        continue
                    try:
                        value = t.result()
                    except asyncio.CancelledError as e:
                        value = e
                    except Exception as e:
                        value = e
                    if t in initial_tasks:
                        by_role[name] = value
                    else:
                        delegated_results.append(value)
                    self._note_board_result(task_steps.get(t), value, role=name)
                    if name == "lead" and lead_done_at is None:
                        lead_done_at = time.monotonic()
                    if t not in initial_tasks and not isinstance(value, asyncio.CancelledError):
                        label = task_labels.get(t, "")[:80]
                        try:
                            if isinstance(value, Exception):
                                message = f"本回合指派失败：{name}（{label}）：{value}"
                                level = "warn"
                            else:
                                message = f"本回合指派结果已收集：{name}（{label}）"
                                level = "info"
                            await emit(
                                self.project_id, "log",
                                {"level": level, "message": message},
                                run_id=self.ctx.run_id,
                            )
                        except Exception:
                            pass

            async def _stop_tasks(tasks: set[asyncio.Task], *, halt_all: bool = False) -> set[asyncio.Task]:
                """abort 后 cancel，并只返回仍未终结的任务；绝不把僵尸藏到下一轮。"""
                requested = set(tasks)
                already_done = {t for t in requested if t.done()}
                if already_done:
                    await _take(already_done)
                    pending.difference_update(already_done)
                tasks = {t for t in requested if not t.done()}
                if not tasks:
                    return set()
                role_set = {task_roles.get(t, "") for t in tasks}
                try:
                    if halt_all:
                        await self.interrupt(halt=False)
                    else:
                        await self._abort_roles({r for r in role_set if r and r != "lead"})
                except Exception:
                    pass
                for t in tasks:
                    t.cancel()
                done, left = await asyncio.wait(tasks, timeout=WORKER_ABORT_GRACE_SEC)
                await _take(done)
                pending.difference_update(done)
                return set(left)

            async def _force_close_remaining() -> None:
                """进程闸抢槽超时：当前 slice 收掉剩余 hunt 后 break，保留 lead 与结果。"""
                nonlocal orphaned
                reason = str(getattr(self, "_force_turn_close_reason", "") or "")
                try:
                    await emit(
                        self.project_id, "log",
                        {"level": "warn", "message": (
                            "Pi 进程闸抢槽超时，快速收口本回合（"
                            + reason[:200]
                            + "）；已收集结果保留，下一回合重新派工。"
                        )},
                        run_id=self.ctx.run_id,
                    )
                except Exception:
                    pass
                # 只中止其余 hunt worker；从者（lead）不在这里 interrupt/强杀，
                # 交给回合正常收口，已产出的文本与已收集结果继续返回。
                non_lead = {t for t in pending if task_roles.get(t) != "lead"}
                if non_lead:
                    left = await _stop_tasks(non_lead)
                    if left:
                        orphaned = True
                # lead 此刻可能仍在跑（它才是本回合结论的来源）。快速收口若直接
                # break，随后 finally 会把 lead 一起 cancel 掉，本回合已生成的
                # 总结/证据就丢了（R1）。这里给 lead 一个有界宽限：先等它自然
                # 返回并收集结果；确实不返回才兜底取消。
                lead_tasks = {t for t in pending if task_roles.get(t) == "lead"}
                if lead_tasks:
                    try:
                        grace = max(
                            0.0,
                            float(getattr(settings, "force_close_lead_grace_sec", 20.0) or 0),
                        )
                    except (TypeError, ValueError):
                        grace = 20.0
                    if grace > 0:
                        done, left = await asyncio.wait(lead_tasks, timeout=grace)
                        if done:
                            await _take(done)
                            pending.difference_update(done)
                        if not left:
                            return
                    # 仍未返回：兜底取消（保持“回合必须终结”的既有语义）。
                    left = await _stop_tasks(
                        {t for t in pending if task_roles.get(t) == "lead"},
                    )
                    if left:
                        orphaned = True

            # 回合开始 / 初始 spawn 前：项目槽接近上限时先回收旧 worker 会话。
            await self._reclaim_stale_worker_slots(scheduled_roles)
            for entry in named:
                name, coro = entry[0], entry[1]
                _spawn(name, coro, step=(entry[2] if len(entry) > 2 else None))
            if research_request:
                r_reason, r_previous, r_stats = research_request
                _spawn(
                    "research",
                    self._research_worker(graph, r_previous, r_stats, r_reason),
                )
            if getattr(self.ctx, "delegated_tasks", None):
                await self._reclaim_stale_worker_slots(scheduled_roles)
            await _announce_delegated(_drain_delegated())

            while pending:
                # 若 spawn 在进入循环前就抢槽超时，本 slice 直接收口。
                if self._take_force_turn_close():
                    await _force_close_remaining()
                    break
                now = time.monotonic()
                if self.ctx.goal_reached:
                    # flag/goal 永远优先于 lead/worker grace，立即取消剩余 hunt。
                    left = await _stop_tasks(set(pending), halt_all=True)
                    if left:
                        orphaned = True
                    break
                if turn_must_close(now - t0, cap):
                    try:
                        await emit(
                            self.project_id, "log",
                            {"level": "info", "message": (
                                f"本轮已满 {int(cap)}s，强制收口以让御主开口。"
                                "CTF / SRC / 红队同一条。"
                            )},
                            run_id=self.ctx.run_id,
                        )
                    except Exception:
                        pass
                    left = await _stop_tasks(set(pending), halt_all=True)
                    if left:
                        orphaned = True
                    break

                if lead_done_at is not None:
                    due: dict[str, str] = {}
                    self._prune_task_marks()
                    for task in pending:
                        role = task_roles.get(task, "")
                        if not role or role in ("lead", "research"):
                            continue
                        # 已完成、只是还没被 wait() 取回的任务不是"无活动 worker"。
                        if task.done():
                            self._finishing_tasks_view().discard(task)
                            self._idle_seen_view().pop(task, None)
                            continue
                        # 已拿到模型结果、正在收尾的 worker 同样不是"卡死"。
                        if task in self._finishing_tasks_view():
                            continue
                        # 任务挂在一个已完成的 future 上（典型：wait_for 的内层
                        # prompt 任务刚结束）：下一步就会被唤醒。这中间没有任何
                        # 心跳，但绝不是"无活动 worker"，收掉它就等于丢结果。
                        _waiter = getattr(task, "_fut_waiter", None)
                        if _waiter is not None and _waiter.done():
                            continue
                        # 同角色另一个任务正持有该会话（本任务在等 prompt 锁）：
                        # 排队等待不是"worker 卡死"；按无活动收口它还会 abort 共享
                        # 会话，连带丢掉正在跑的那个任务刚产出的结果。
                        _owner = self._prompt_owner_view().get(str(role))
                        if _owner is not None and _owner is not task:
                            continue
                        sess = self._pi_pool.get(role)
                        fallback = float(
                            getattr(sess, "_last_activity_mono", 0)
                            or getattr(sess, "last_prompt_at", 0)
                            or task_created.get(task, lead_done_at)
                        )
                        # 排队任务不得继承上一个任务很早以前的时间戳。
                        fallback = max(fallback, float(task_created.get(task, fallback) or fallback))
                        # DB 事件是权威兜底：内存心跳失效时，持续 usage/thought/tool
                        # 仍应视为活跃，而不是按首次 prompt 时间误杀。
                        last = await self._activity_mono(role, fallback)
                        # 刚拿到会话、还没发出第一条 prompt 的任务不算"无活动"：
                        # 它继承的是上一个任务的会话时间戳。
                        last = max(
                            last,
                            float(self._prompt_started_view().get(task, 0.0) or 0.0),
                        )
                        try:
                            inflight = (
                                int(getattr(self.ctx, "cmd_inflight", 0) or 0)
                                + int(getattr(self.ctx, "http_inflight", 0) or 0)
                                + int(getattr(self.ctx, "outbound_inflight", 0) or 0)
                                + int(getattr(sess, "_outbound_inflight", 0) or 0)
                            )
                            if inflight > 0:
                                # 长 HTTP/命令可能完全没有 RPC delta，必须保护。
                                last = now
                            elif bool(getattr(sess, "_thinking_active", False)):
                                # 思考只在最近一次真实活动后的宽限内保护：
                                # 静默卡住的 _thinking_active 不能无限阻止 idle
                                # 收口；正常 delta/usage 会把 last 继续推前。
                                if now - last < thinking_grace:
                                    last = now
                        except Exception:
                            pass
                        # idle 只处理确实无进展的 worker；活跃任务没有 lead 后总宽限硬顶。
                        # 双次观测才算 idle：worker 刚被唤醒（wait_for 内层任务已
                        # 结束、外层还没恢复）时 last 不会推进，单次观测会误杀并
                        # 丢掉刚产出的结果。连续两轮 last 不变才是真的没有进展。
                        _seen = self._idle_seen_view()
                        _prev = _seen.get(task)
                        _seen[task] = last
                        if (
                            now - last >= idle_grace
                            and _prev is not None
                            and abs(_prev - last) < 1e-6
                        ):
                            due.setdefault(role, f"worker 已无活动 {now - last:.1f}s")
                    if due:
                        for role, why in due.items():
                            try:
                                await emit(
                                    self.project_id, "log",
                                    {"level": "info", "message": f"收口 worker {role}：{why}。"},
                                    run_id=self.ctx.run_id,
                                )
                            except Exception:
                                pass
                        due_tasks = {t for t in pending if task_roles.get(t) in due}
                        left = await _stop_tasks(due_tasks)
                        if left:
                            orphaned = True
                            break
                        continue

                slice_wait = 2.0
                if cap > 0:
                    slice_wait = max(0.05, min(2.0, cap - (time.monotonic() - t0)))
                if lead_done_at is not None:
                    slice_wait = min(slice_wait, 0.1)
                if wake_task is None or wake_task.done():
                    wake_task = asyncio.create_task(delegate_wake.wait())
                waiting = set(pending)
                waiting.add(wake_task)
                done, still = await asyncio.wait(
                    waiting, timeout=slice_wait, return_when=asyncio.FIRST_COMPLETED,
                )
                # still 还包含独立 wake_task；它不是 hunt worker，不能混入 pending。
                pending = {t for t in still if t in task_roles}
                if wake_task in done:
                    delegate_wake.clear()
                    wake_task = None
                hunt_done = {t for t in done if t in task_roles}
                if hunt_done:
                    await _take(hunt_done)
                    pending.difference_update(hunt_done)
                # 本 slice 里若有 spawn 抢槽超时，立即收掉剩余 hunt 并收口，
                # 不再空等其它 worker 或等到 8 分钟后的宽限。
                if self._take_force_turn_close():
                    await _force_close_remaining()
                    break
                # 每次唤醒都 drain；drain delegated 前按项目槽压力回收旧 worker。
                if getattr(self.ctx, "delegated_tasks", None):
                    await self._reclaim_stale_worker_slots(scheduled_roles)
                await _announce_delegated(_drain_delegated())
            results = (
                [by_role.get("lead")]
                + [by_role.get(r) for r in roles]
                + delegated_results
            )
        finally:
            if wake_task is not None and not wake_task.done():
                wake_task.cancel()
            try:
                if previous_wake is None:
                    delattr(self.ctx, "_delegate_wake")
                else:
                    self.ctx._delegate_wake = previous_wake
            except Exception:
                pass
            if pending:
                # 正常路径 pending 已空；异常/外部 cancel 也必须收掉全部子任务。
                left = await _stop_tasks(set(pending), halt_all=True)
                if left:
                    orphaned = True
            if orphaned or any(not t.done() for t in self._hunt_tasks):
                # _run_turn_guarded 会再做 restart/close；无法确认终结时停止本 run。
                raise asyncio.TimeoutError("turn tasks did not terminate after cancel")
            try:
                await self._reap_idle_workers(used_roles={"lead", *scheduled_roles})
            except Exception:
                pass
            self._kick_review()
            self.ctx.wake_finding_review = self._kick_review
        texts: list[str] = []
        tool_uses = 0
        first_err: BaseException | None = None
        for item in results:
            if item is None:
                continue
            if isinstance(item, BaseException):
                if first_err is None:
                    first_err = item
                continue
            texts.append(str(item.get("text") or ""))
            tool_uses += int(item.get("tool_uses") or 0)
        if self.ctx.goal_reached:
            try:
                await self.interrupt()
            except Exception:
                pass
        if isinstance(first_err, asyncio.CancelledError):
            current = asyncio.current_task()
            if current is not None and current.cancelling():
                raise first_err
            first_err = None
        if first_err and not texts and not self.ctx.goal_reached:
            raise first_err
        return {
            "text": "\n".join(t for t in texts if t).strip(),
            "tool_uses": tool_uses,
            "goal_reached": self.ctx.goal_reached,
            "task_subagents": list(getattr(self.ctx, "task_subagents", None) or []),
            "research_calls": int(getattr(self, "_research_turn_calls", 0) or 0),
            "research_total_calls": int(getattr(self, "_research_calls", 0) or 0),
        }


    async def _reap_idle_workers(self, used_roles: set[str] | None = None) -> None:
        """工人连续未 prompt 或闲置超时则关进程；从者与复核保活。"""
        used = {str(x) for x in (used_roles or ())}
        try:
            idle_sec = float(getattr(settings, "pi_worker_idle_sec", 180) or 180)
        except (TypeError, ValueError):
            idle_sec = 180.0
        try:
            idle_turns = int(getattr(settings, "pi_worker_idle_turns", 2) or 2)
        except (TypeError, ValueError):
            idle_turns = 2
        now = time.monotonic()
        drop: list[tuple[str, PiSession]] = []
        for role, sess in list(self._pi_pool.items()):
            if role == "lead" or is_review_role(role):
                continue
            if role in used:
                sess.idle_turns = 0
                continue
            sess.idle_turns = int(getattr(sess, "idle_turns", 0) or 0) + 1
            last = float(getattr(sess, "last_prompt_at", 0) or 0)
            aged = last > 0 and (now - last) >= idle_sec
            if sess.idle_turns >= max(1, idle_turns) or aged:
                drop.append((role, sess))
        for role, sess in drop:
            self._pi_pool.pop(role, None)
            try:
                self._sessions.remove(sess)
            except ValueError:
                pass
            try:
                await sess.close()
            except Exception:
                pass


def _preview(obj) -> str:
    try:
        import json
        s = json.dumps(obj, ensure_ascii=False)
    except Exception:
        s = str(obj)
    return s[:400]

