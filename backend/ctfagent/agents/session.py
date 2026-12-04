"""ProjectAgent：每个项目独立的 Pi 猎面。

- 从者与角色工人都是全新 Pi RPC：每轮不续接旧对话，局面只靠攻击图/简报。
- 项目内从者+工人有闸（默认 4）；Python 按御主方案并发拉起，截断到闸门内。
- 图工具经 HTTP /agent-tools 由 Pi 扩展调用。
"""
from __future__ import annotations

import asyncio
import os
import re
import time

from ..config import settings
from ..events import emit
from ..exec.guard import Guard
from ..objective import objective_allows_flag
from ..scope import Scope
from .context import AgentContext
from .mcp_http import register_project_mcp, unregister_project_mcp
from .pi_runtime import PiSession, cap_hunt_workers, kill_live_for_project, project_model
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


def _brief_looks_binary(brief: str | None) -> bool:
    """题面是否下发可执行文件/固件/字节码（复用攻击图的二进制识别）。"""
    from ..graph.hypothesize import looks_like_served_binary
    return bool(looks_like_served_binary("", "", brief or ""))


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
        flags_needed = int(cfg.get("flag_count") or 1) if _allows_flag else 1
        bm = cfg.get("benchmark") if (_allows_flag and isinstance(cfg.get("benchmark"), dict)) else None
        self.ctx = AgentContext(
            project_id=self.project_id, workspace_dir=self.workspace_dir,
            loot_dir=os.path.join(self.workspace_dir, "loot"),
            scope=scope, guard=self.guard,
            objective=self.objective, project=project, flags_needed=flags_needed,
            benchmark=bm,
        )
        self._sessions: list[PiSession] = []
        self._pi_pool: dict[str, PiSession] = {}
        self._pi_locks: dict[str, asyncio.Lock] = {}
        self._review_wake = asyncio.Event()
        self._review_lock = asyncio.Lock()
        self._owns_mcp = True
        self._review_task: asyncio.Task | None = None
        self._page_task: asyncio.Task | None = None
        self._stopped = False
        self._full_score_aborting = False
        self.ctx.abort_run = self._abort_on_full_score
        self.brief = build_brief(project)
        self._write_brief()
        self._project_skill_names = self._write_skills()
        self.model = project_model(cfg.get("model"))
        # 第二遍起重路由：在首次建会话时按「已完成的 run 数」判定（attempts 在 run 启动时就被 +1，不可靠）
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
        self.binary_mode = (
            _allows_flag
            and _brief_looks_binary(self.brief)
        )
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
        self.binary_mode = (
            objective_allows_flag(self.objective)
            and _brief_looks_binary(self.brief)
        )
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

    async def _refresh_focus_graph(self) -> None:
        """每轮开始时取一次攻击图节点快照，供 _lead_focus() 裁剪能力索引。

        2026-11-18 新增。失败一律吞掉（拿不到就退回"题面+台账"的 focus，
        最差退回全量索引 —— 绝不能因为图查询失败就丢能力）。
        """
        try:
            from ..graph import store as gstore
            graph = await gstore.get_graph(self.project_id)
            nodes = (graph or {}).get("nodes") or []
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

    def _lead_system(self) -> str:
        return build_system_prompt(
            self.scope, self.workspace_dir, self.objective, self.brief,
            output_lang=self._output_lang(),
            binary=getattr(self, "binary_mode", False),
            project_cfg=(self.project or {}).get("config")
            if isinstance(self.project, dict) else None,
            focus=self._lead_focus(),
        )

    def _role_system(self, role: str) -> str:
        spec = self._roles.get(role) or {}
        prompt = str(spec.get("prompt") or "")
        # 2026-11-18：工���的能力索引按「角色 + 当前局面」在运行时重渲染。
        # 此前是 build 期写死的全量 237 条（limit 是死参数），工人会话占
        # 74-80%（P15 实测 108 会话里 74 个是工人），是上下文最大的一块。
        prompt = self._render_worker_capability(role, prompt)
        tools = ", ".join(tool_names(self.objective))
        from ..i18n.prompts import with_output_lang
        return with_output_lang(
            f"{prompt}\n\n"
            f"工作目录：{self.workspace_dir}\n"
            f"可用工具：{tools}。禁止再开子进程或套娃。\n"
            "越界与破坏性写入由平台硬拦，不要改业务状态。",
            self._output_lang(),
        )

    def _render_worker_capability(self, role: str, prompt: str) -> str:
        """把工人提示里的能力索引块换成按局面裁剪的版本。

        - 优先用 build 期保存的**含标记原文**（_worker_templates）；
        - 渲染失败时保持原样（宁可全量也不能没有索引）。
        """
        from .prompts import _WORKER_CAP_BLOCK_MARKER, worker_capability_block
        tpl = str((self._worker_templates or {}).get(role) or "")
        if not tpl or _WORKER_CAP_BLOCK_MARKER not in tpl:
            return prompt
        try:
            block = worker_capability_block(
                role,
                focus=self._lead_focus(),
                project_cfg=(self.project or {}).get("config")
                if isinstance(self.project, dict) else None,
            )
        except Exception:
            return prompt
        if not block:
            return prompt
        return tpl.replace(_WORKER_CAP_BLOCK_MARKER, block)

    def _fanout_roles(self) -> list[str]:
        raw = list(getattr(self.ctx, "fanout_roles", None) or [])
        known = set(self._roles)
        binary = bool(getattr(self, "binary_mode", False))
        binary_whitelist = {"reverse", "protocol-model"}
        out: list[str] = []
        seen: set[str] = set()
        for r in raw:
            n = str(r or "").strip().lower()
            if is_review_role(n):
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

        只在「真做出来了」时抽：有正确 flag 或有已验证 vuln/goal ——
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
        await asyncio.gather(*(s.close() for s in drop), return_exceptions=True)

    async def reset_session(self) -> None:
        await self.begin_fresh_session(connect=False)

    async def begin_fresh_session(self, *, connect: bool = True) -> None:
        await self._abort_hunt_prompts()
        self.last_session_id = None
        self._connected = bool(connect)

    async def resume_session(self) -> bool:
        await self.begin_fresh_session(connect=True)
        return False

    async def recover_dead_cli(self) -> None:
        await self._abort_hunt_prompts()
        dead: list[PiSession] = []
        for role, sess in list(self._pi_pool.items()):
            if is_review_role(role):
                continue
            dead.append(sess)
            self._pi_pool.pop(role, None)
        for sess in dead:
            try:
                await sess.close()
            except Exception:
                pass
            try:
                self._sessions.remove(sess)
            except ValueError:
                pass
        try:
            kill_live_for_project(self.project_id, keep_roles={FINDING_REVIEW_ROLE})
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

    def _kick_review(self) -> None:
        try:
            self._review_wake.set()
        except Exception:
            return
        self._ensure_review_loop()

    def _ensure_review_loop(self) -> None:
        if self._stopped:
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
            await self._review_wake.wait()
            if self._stopped:
                return
            self._review_wake.clear()
            while not self._stopped:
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
        if self._stopped:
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
        """只广播真正在���������的复核，排队不算进行中。"""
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

    async def _acquire_pi(self, role: str, system_prompt: str) -> PiSession:
        async with self._pi_lock(role):
            sess = self._pi_pool.get(role)
            if sess is not None and sess.alive():
                # P67-F4：主动压缩——同一角色的会话连续跑了太多轮就换新会话，
                # 把最近结论（黑板 + 图）带进新会话的第一条指令，而不是让上下文无限膨胀。
                # D@wnEdg3 的做法：只保留最近 10 轮 + 模型主动摘要。
                try:
                    _max_rounds = int(getattr(settings, "session_max_rounds", 0) or 0)
                    if _max_rounds and int(getattr(sess, "prompt_rounds", 0) or 0) >= _max_rounds:
                        await sess.close()
                        self._pi_pool.pop(role, None)
                        try:
                            self._sessions.remove(sess)
                        except ValueError:
                            pass
                        sess = None
                        try:
                            from ..events import emit as _emit_ev

                            await _emit_ev(self.project_id, "log", {
                                "level": "info",
                                "message": (f"[压缩] {role} 会话已跑 {_max_rounds} 轮 → 重开会话，"
                                            "上下文只带黑板/攻击图里的结论"),
                            }, run_id=self.ctx.run_id)
                        except Exception:
                            pass
                except Exception:
                    pass
            if sess is not None and sess.alive():
                sess.run_id = self.ctx.run_id
                sess.on_activity = self.ctx.mark_activity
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
            try:
                from .pi_runtime import role_route

                _role_provider, _role_model = role_route(role)
            except Exception:
                _role_provider, _role_model = "", ""
            self._role_provider_cur = _role_provider or ""
            # 模型选择：默认全部 DeepSeek Flash（P66：弃用"按遍切模型"，
            # 那种做法以"第几遍"为界而非题目难度，简单题白烧旗舰、难题起步就弱。
            # 保留 role_route 作为可选的角色级路由（如把 recon 切到别的 provider）。
            if self._pass_provider is None:
                self._pass_provider, self._pass_model = "", ""
                try:
                    from ..config import settings as _st

                    self._pass_model = str(getattr(_st, "pi_model", "") or "deepseek-flash").strip()
                    print(f"[route] {self.project_id} model={self._pass_model}", flush=True)
                except Exception:
                    pass
            if self._pass_model:
                _role_model = self._pass_model
            sess = PiSession(
                cwd=self.workspace_dir,
                system_prompt=system_prompt,
                project_id=self.project_id,
                role=role,
                tools=True,
                emit=emit,
                run_id=self.ctx.run_id,
                on_activity=self.ctx.mark_activity,
                model=_role_model or self.model,
                provider=_role_provider,
                skill_paths=skill_abs_paths(self.workspace_dir, self._project_skill_names),
            )
            try:
                await sess.start()
            except Exception as e:
                if self._fallback_to_deepseek(f"start: {e}"):
                    sess = PiSession(
                        cwd=self.workspace_dir,
                        system_prompt=system_prompt,
                        project_id=self.project_id,
                        role=role,
                        tools=True,
                        emit=emit,
                        run_id=self.ctx.run_id,
                        on_activity=self.ctx.mark_activity,
                        model=(self._pass_model or self.model),
                        provider=self._pass_provider,
                        skill_paths=skill_abs_paths(self.workspace_dir, self._project_skill_names),
                    )
                    await sess.start()
                else:
                    raise
            self._pi_pool[role] = sess
            if sess not in self._sessions:
                self._sessions.append(sess)
            return sess

    def _fallback_to_deepseek(self, why: str) -> bool:
        """任何非 deepseek 的 provider 启动或调用失败时，切回 DeepSeek Flash。"""
        try:
            cur = (self._role_provider_cur or "").strip().lower()
        except Exception:
            cur = ""
        if cur in ("", "deepseek"):
            return False
        try:
            from ..config import settings as _st
            self._pass_provider = "deepseek"
            self._pass_model = str(getattr(_st, "pi_model", "") or "deepseek-flash").strip()
            print(f"[route] {self.project_id} 回退 deepseek（{why[:120]}）", flush=True)
            return True
        except Exception:
            return False

    async def _run_one(self, role: str, system_prompt: str, instruction: str, *, job_id: str = "") -> dict:
        sess = await self._acquire_pi(role, system_prompt)
        dedicated = is_review_role(role) and role != FINDING_REVIEW_ROLE
        if job_id:
            try:
                sess.review_job_id = job_id
            except Exception:
                pass
            from ..review.jobs import mark_running, note_review_pid
            proc = getattr(sess, "proc", None)
            note_review_pid(job_id, int(getattr(proc, "pid", 0) or 0))
            mark_running(job_id, "等待模型回复")
        try:
            text = await sess.prompt(instruction, timeout=0)
            return {"text": text, "tool_uses": int(sess.tool_uses or 0), "role": role}
        except Exception as e:
            self._fallback_to_deepseek(f"prompt: {e}")
            if is_dead_cli_error(e):
                self._connected = False
            try:
                await sess.close()
            except Exception:
                pass
            self._pi_pool.pop(role, None)
            try:
                self._sessions.remove(sess)
            except ValueError:
                pass
            raise
        finally:
            if job_id:
                try:
                    sess.review_job_id = ""
                except Exception:
                    pass
            if dedicated:
                self._pi_pool.pop(role, None)
                try:
                    self._sessions.remove(sess)
                except ValueError:
                    pass
                try:
                    await sess.close()
                except Exception:
                    pass

    async def run_turn(
        self, instruction: str, *,
        worker_splits: dict[str, str] | None = None,
        worker_instruction: str = "",
    ) -> dict:
        try:
            self.ctx.task_subagents = []
        except Exception:
            pass
        # 2026-11-18：先刷一次攻击图快照，供 _lead_focus()（同步）按局面
        # 裁剪能力索引。图节点是"当前局面的形状"最直接的信号。
        await self._refresh_focus_graph()
        await self.begin_fresh_session(connect=True)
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
            named.append((role, self._run_one(role, self._role_system(role), instr)))

        self.ctx.wake_finding_review = self._kick_review
        self._ensure_review_loop()
        if leftover:
            self._kick_review()
        results: list = []
        try:
            from ..engine.turn_close import WORKER_ABORT_GRACE_SEC, turn_must_close
            task_roles = {asyncio.create_task(coro): name for name, coro in named}
            by_role: dict[str, object] = {}
            pending: set[asyncio.Task] = set(task_roles)
            t0 = time.monotonic()
            try:
                from ..project_status import uses_ctf_hunt_clocks
                if uses_ctf_hunt_clocks(getattr(self, "objective", None)):
                    cap = float(getattr(settings, "turn_must_close_sec", 0) or 0)
                else:
                    cap = 0.0
            except (TypeError, ValueError):
                cap = 0.0

            def _take(done_set: set[asyncio.Task]) -> None:
                for t in done_set:
                    name = task_roles.get(t)
                    if not name or name in by_role:
                        try:
                            t.result()
                        except (Exception, asyncio.CancelledError):
                            pass
                        continue
                    try:
                        by_role[name] = t.result()
                    except asyncio.CancelledError as e:
                        by_role[name] = e
                    except Exception as e:
                        by_role[name] = e

            while pending:
                if turn_must_close(time.monotonic() - t0, cap):
                    try:
                        await emit(
                            self.project_id, "log",
                            {"level": "info",
                             "message": (
                                 f"本轮已满 {int(cap)}s，强制收口以让御主开口。"
                                 "CTF / SRC / 红队同一条。"
                             )},
                            run_id=self.ctx.run_id,
                        )
                    except Exception:
                        pass
                    try:
                        await self.interrupt(halt=False)
                    except Exception:
                        pass
                    for t in list(pending):
                        t.cancel()
                    await self._abort_roles(
                        {r for r in (task_roles.get(p) for p in pending) if r}
                    )
                    leftover, pending = await asyncio.wait(pending, timeout=WORKER_ABORT_GRACE_SEC)
                    _take(leftover)
                    break
                slice_wait = 2.0
                if cap > 0:
                    slice_wait = max(0.05, min(2.0, cap - (time.monotonic() - t0)))
                done, pending = await asyncio.wait(
                    pending, timeout=slice_wait, return_when=asyncio.FIRST_COMPLETED,
                )
                if not done:
                    continue
                _take(done)
            results = [by_role.get("lead")] + [by_role.get(r) for r in roles]
        finally:
            try:
                await self._reap_idle_workers(used_roles={"lead", *roles})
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

