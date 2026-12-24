"""单条二次验证 / 红队评级：内存任务；活猎复用 ProjectAgent，idle 开短会话。"""
from __future__ import annotations

import asyncio
import os
import time
import uuid
from typing import Any

from ..i18n.strings import msg

_JOBS: dict[str, dict[str, Any]] = {}
_ACTIVE: dict[tuple[str, str, str], str] = {}
# session 的自动复核循环遇 DB 读取失败时，原本的局部 attempts 可能记不到数。
# 这里按本次进程再记一道硬上限，保证异常也不会形成无界 create_task 循环。
_AUTO_ATTEMPTS: dict[tuple[str, str, str], int] = {}
_IDLE_LOCKS: dict[str, asyncio.Lock] = {}
_JOBS_LOCK = asyncio.Lock()

REVIEW_JOB_TIMEOUT_SEC = 15 * 60
REVIEW_PAGE_TIMEOUT_SEC = 10 * 60


class ReviewBusy(Exception):
    def __init__(self, message: str = "") -> None:
        super().__init__(message or msg("review_busy"))


def _modes_conflict(held: str, want: str) -> bool:
    if held == want:
        return True
    return held == "both" or want == "both"


def _busy_for(pid: str, fid: str, mode: str) -> str | None:
    for (p, f, m), jid in _ACTIVE.items():
        if p == pid and f == fid and _modes_conflict(m, mode):
            return jid
    return None


def snapshot(job_id: str) -> dict[str, Any] | None:
    job = _JOBS.get(job_id)
    if not job:
        return None
    return dict(job)


def list_active() -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for jid in _ACTIVE.values():
        job = _JOBS.get(jid)
        if job and job.get("status") in ("queued", "running"):
            out.append(dict(job))
    return out


_WAIT_DETAILS = {"已拉起 Pi，等待模型", "等待模型回复"}


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    return True


def note_review_pid(job_id: str, pid: int) -> None:
    job = _JOBS.get(job_id)
    if not job or pid <= 0:
        return
    job["pi_pid"] = int(pid)


def pulse_review(job_id: str) -> None:
    """进程还在等模型时刷新时间。不把正在调用的工具盖掉。"""
    job = _JOBS.get(job_id)
    if not job or job.get("status") != "running":
        return
    job["updated_at"] = time.time()
    cur = str(job.get("detail") or "")
    if not cur or cur in _WAIT_DETAILS:
        job["detail"] = "等待模型回复"


def note_review_beat(job_id: str, detail: str) -> None:
    """Pi 已经在跑时刷新动作。排队中的任务不因心跳变成进行中。"""
    job = _JOBS.get(job_id)
    if not job or job.get("status") != "running":
        return
    text = str(detail or "").strip()
    if not text:
        return
    job["detail"] = text[:80]
    job["updated_at"] = time.time()


def mark_running(job_id: str, detail: str) -> None:
    job = _JOBS.get(job_id)
    if not job or job.get("status") not in ("queued", "running"):
        return
    now = time.time()
    job["status"] = "running"
    if not job.get("started_at"):
        job["started_at"] = now
    text = str(detail or "").strip()
    if text:
        job["detail"] = text[:80]
    job["updated_at"] = now


def review_state(pid: str, fid: str) -> dict[str, dict[str, Any]]:
    """这条漏洞上二次验证 / 红队评级各自的真实状态。排队和进行中分开。"""
    out: dict[str, dict[str, Any]] = {}
    now = time.time()
    for (p, f, m), jid in list(_ACTIVE.items()):
        if p != pid or f != fid:
            continue
        job = _JOBS.get(jid)
        if not job or job.get("status") not in ("queued", "running"):
            continue
        modes = ["secondary", "rating"] if m == "both" else [m]
        created = float(job.get("created_at") or now)
        started = float(job.get("started_at") or 0) or created
        updated = float(job.get("updated_at") or created)
        status = str(job.get("status") or "")
        detail = str(job.get("detail") or "")
        pi_pid = int(job.get("pi_pid") or 0)
        if status == "running" and pi_pid and not _pid_alive(pi_pid):
            status = "dead"
            detail = "Pi 进程已退出"
            release(jid, status="error", error="pi exited")
        view = {
            "status": status,
            "started_at": started if status == "running" else created,
            "updated_at": updated,
            "detail": detail,
        }
        for mode in modes:
            if mode in ("secondary", "rating"):
                out[mode] = view
    return out


def reviewing_modes(pid: str, fid: str) -> set[str]:
    modes: set[str] = set()
    for (p, f, m), jid in _ACTIVE.items():
        if p != pid or f != fid:
            continue
        job = _JOBS.get(jid)
        if not job or job.get("status") != "running":
            continue
        if m == "both":
            modes.add("secondary")
            modes.add("rating")
        else:
            modes.add(m)
    return modes


def _done_modes(pid: str, fid: str) -> set[str]:
    done: set[str] = set()
    for job in _JOBS.values():
        if str(job.get("project_id") or "") != pid or str(job.get("finding_id") or "") != fid:
            continue
        if job.get("status") != "done":
            continue
        mode = str(job.get("mode") or "")
        if mode == "both":
            done.update(("secondary", "rating"))
        elif mode in ("secondary", "rating"):
            done.add(mode)
    return done


def _already_done(pid: str, fid: str, mode: str) -> bool:
    done = _done_modes(pid, fid)
    if mode == "both":
        return {"secondary", "rating"}.issubset(done)
    return mode in done


def _auto_attempt_open(pid: str, fid: str, mode: str) -> bool:
    key = (pid, fid, mode)
    return int(_AUTO_ATTEMPTS.get(key, 0) or 0) < REVIEW_ATTEMPT_CAP


def _note_auto_claim(pid: str, fid: str, mode: str) -> None:
    key = (pid, fid, mode)
    _AUTO_ATTEMPTS[key] = int(_AUTO_ATTEMPTS.get(key, 0) or 0) + 1


def _live_goal_reached(agent: Any) -> bool:
    """只用 live agent 已有快照做同步判断；不在 claim 里查库或等待 I/O。"""
    ctx = getattr(agent, "ctx", None)
    if bool(getattr(ctx, "goal_reached", False)):
        return True
    project = getattr(ctx, "project", None) or getattr(agent, "project", None) or {}
    cfg = project.get("config") or {} if isinstance(project, dict) else {}
    if not isinstance(cfg, dict):
        return False
    objective = getattr(agent, "objective", None) or cfg.get("objective") or cfg.get("track")
    try:
        from ..objective import ctf_full_score, objective_allows_flag
        if not objective_allows_flag(objective):
            return False
        benchmark = cfg.get("benchmark") if isinstance(cfg.get("benchmark"), dict) else {}
        got = benchmark.get("correct_flag_count")
        if got is None:
            got = getattr(ctx, "flags_correct", 0)
        needed = cfg.get("flag_count") or getattr(ctx, "flags_needed", 1)
        return bool(ctf_full_score(flags_correct=int(got or 0), flag_count=needed))
    except (TypeError, ValueError, AttributeError):
        return False


def defer_heavy_review(pid: str) -> bool:
    """活猎未收口时，NVD/CVSS 与完整漏洞页都让位给继续利用。"""
    try:
        live = live_hunt_agent(str(pid or ""))
        return live is not None and not _live_goal_reached(live)
    except Exception:
        # 状态快照异常不能拖垮主猎或永久禁用最终撰稿；退回既有行为。
        return False


def _install_report_gate() -> None:
    """挡住 tools/session 的两条既有撰稿入口；实现仍只落在 jobs。

    返回未改写的 finding 表示本次跳过，调用方不会当失败，也不会再重试刷屏。
    停猎 drain 或通关后 gate 自动放开，最终报告导出仍读同一组 DB 字段。
    """
    from ..report import pi_finding_page as pages

    if getattr(pages, "_review_defer_gate_installed", False):
        return
    original = pages.ensure_pi_page

    async def gated(project_id: str, finding: dict, *, project: dict | None = None) -> dict:
        if defer_heavy_review(project_id):
            return dict(finding or {})
        return await original(project_id, finding, project=project)

    pages._review_defer_gate_installed = True
    pages.ensure_pi_page = gated


def claim(pid: str, fid: str, mode: str, *, source: str = "manual") -> dict[str, Any]:
    mode = str(mode or "").strip().lower()
    if mode not in ("secondary", "rating", "both"):
        raise ValueError("mode")
    if _busy_for(pid, fid, mode) or _already_done(pid, fid, mode):
        raise ReviewBusy()
    if mode in ("rating", "both") and defer_heavy_review(pid):
        # pending 保留在 DB，通关/停猎后的 drain 会接手；自动任务不消耗失败次数。
        raise ReviewBusy()
    if source == "auto" and not _auto_attempt_open(pid, fid, mode):
        raise ReviewBusy()
    jid = uuid.uuid4().hex[:16]
    job = {
        "id": jid,
        "job_id": jid,
        "project_id": pid,
        "finding_id": fid,
        "mode": mode,
        "source": source,
        "status": "queued",
        "error": "",
        "detail": "排队，尚未拉起 Pi",
        "created_at": time.time(),
        "updated_at": time.time(),
        "started_at": 0.0,
    }
    _JOBS[jid] = job
    _ACTIVE[(pid, fid, mode)] = jid
    if source == "auto":
        _note_auto_claim(pid, fid, mode)
    return dict(job)


def try_claim(pid: str, fid: str, mode: str, *, source: str = "auto") -> dict[str, Any] | None:
    try:
        return claim(pid, fid, mode, source=source)
    except ReviewBusy:
        return None


def release(job_id: str, *, status: str = "done", error: str = "") -> None:
    job = _JOBS.get(job_id)
    if not job:
        return
    job["status"] = status
    job["error"] = error or ""
    job["updated_at"] = time.time()
    key = (str(job.get("project_id") or ""), str(job.get("finding_id") or ""), str(job.get("mode") or ""))
    if _ACTIVE.get(key) == job_id:
        _ACTIVE.pop(key, None)


def _idle_lock(pid: str) -> asyncio.Lock:
    lock = _IDLE_LOCKS.get(pid)
    if lock is None:
        lock = asyncio.Lock()
        _IDLE_LOCKS[pid] = lock
    return lock


def live_hunt_agent(pid: str) -> Any | None:
    from ..engine.scheduler import manager

    if not manager.is_running(pid):
        return None
    handle = manager.get(pid)
    agent = getattr(handle, "agent", None) if handle else None
    if agent is None or getattr(agent, "_stopped", False):
        return None
    return agent


async def _run_on_live(agent: Any, finding: dict, mode: str, job_id: str = "") -> None:
    await agent.review_one(finding, mode, job_id=job_id)


async def _run_idle(project: dict, finding: dict, mode: str, job_id: str = "") -> None:
    from ..agents.session import ProjectAgent
    from ..projects import build_scope

    pid = str(project.get("id") or "")
    live = live_hunt_agent(pid)
    if live is not None:
        await _run_on_live(live, finding, mode, job_id)
        return
    agent = ProjectAgent(project, build_scope(project))
    agent._owns_mcp = True
    try:
        await agent.connect()
        await agent.review_one(finding, mode, job_id=job_id)
    finally:
        live_now = live_hunt_agent(pid)
        if live_now is not None and live_now is not agent:
            agent._owns_mcp = False
        try:
            await agent.close()
        except Exception:
            pass


def _job_timeout() -> float:
    try:
        from ..config import settings
        configured = float(getattr(settings, "review_job_timeout_sec", 0) or 0)
    except Exception:
        configured = 0.0
    return max(0.001, configured or float(REVIEW_JOB_TIMEOUT_SEC))


async def _execute(job_id: str, project: dict, finding: dict, mode: str) -> None:
    pid = str(project.get("id") or "")
    try:
        live = live_hunt_agent(pid)
        run = (
            _run_on_live(live, finding, mode, job_id)
            if live is not None else _run_idle(project, finding, mode, job_id)
        )
        await asyncio.wait_for(run, timeout=_job_timeout())
        release(job_id, status="done")
    except asyncio.CancelledError:
        release(job_id, status="error", error="cancelled")
        raise
    except Exception as e:
        release(job_id, status="error", error=(str(e)[:240] or type(e).__name__))


_DRAINING: set[str] = set()
_DRAIN_SEM = asyncio.Semaphore(2)
# 同一条、同一种复核连续没写回库，就先搁下，换下一条。避免一条卡死整队。
REVIEW_ATTEMPT_CAP = 3


def review_attempt_key(fid: str, mode: str) -> tuple[str, str]:
    return (str(fid or ""), str(mode or "both"))


def review_attempt_open(attempts: dict[tuple[str, str], int], fid: str, mode: str) -> bool:
    key = review_attempt_key(fid, mode)
    try:
        n = int(attempts.get(key, 0) or 0)
    except (TypeError, ValueError):
        n = 0
    return n < REVIEW_ATTEMPT_CAP


def note_review_attempt(attempts: dict[tuple[str, str], int], fid: str, mode: str) -> int:
    key = review_attempt_key(fid, mode)
    try:
        n = int(attempts.get(key, 0) or 0) + 1
    except (TypeError, ValueError):
        n = 1
    attempts[key] = n
    return n


def schedule_drain(project: dict | None) -> None:
    """猎停后或启动时，把还没二次验证/没评级的漏洞一条条做完。不在关机时新开 Pi。"""
    if not isinstance(project, dict):
        return
    pid = str(project.get("id") or "")
    if not pid or pid in _DRAINING:
        return
    try:
        from ..engine.scheduler import manager
        if getattr(manager, "shutting_down", False):
            return
    except Exception:
        return
    live = live_hunt_agent(pid)
    if live is not None:
        kick = getattr(live, "_kick_review", None)
        if callable(kick):
            try:
                kick()
            except Exception:
                pass
        return
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        return
    _DRAINING.add(pid)
    loop.create_task(_drain(project))


async def _drain(project: dict) -> None:
    from ..graph.store import findings_pending_review

    pid = str(project.get("id") or "")
    # P37-1：猎面没在跑就别开复核会话。实测 g-series 那轮 `hunt stopped`
    # 出现 858 次（681 条 thought 全是复核会话在反复试工具），
    # 却一条 finding 也没验出来 —— 会话起得来、工具全是死的，纯烧往返。
    try:
        from ..config import settings as _st
        idle_ok = bool(getattr(_st, "review_idle_sessions", False))
    except Exception:
        idle_ok = False
    if not idle_ok:
        _DRAINING.discard(pid)
        try:
            from ..events import emit as _emit
            await _emit(
                pid, "log",
                {"level": "info",
                 "message": "本题未在跑：跳过停跑后的二次验证/评级（避免工具被 hunt stopped "
                            "挡回白烧往返）。需要复核请先续跑本题。"},
            )
        except Exception:
            pass
        return
    attempts: dict[tuple[str, str], int] = {}
    try:
        async with _DRAIN_SEM:
            while True:
                try:
                    from ..engine.scheduler import manager
                    if getattr(manager, "shutting_down", False):
                        return
                except Exception:
                    pass
                live = live_hunt_agent(pid)
                if live is not None:
                    kick = getattr(live, "_kick_review", None)
                    if callable(kick):
                        try:
                            kick()
                        except Exception:
                            pass
                    return
                try:
                    pending = await findings_pending_review(pid)
                except Exception:
                    return
                item = None
                mode = ""
                for f in pending:
                    fid = str(f.get("id") or "")
                    raw = str(f.get("_review_mode") or "both")
                    modes = ["secondary", "rating"] if raw == "both" else [raw]
                    picked = ""
                    for cand in modes:
                        if cand in ("secondary", "rating") and review_attempt_open(attempts, fid, cand):
                            picked = cand
                            break
                    if not fid or not picked:
                        continue
                    item = f
                    mode = picked
                    break
                if item is None or not mode:
                    return
                fid = str(item.get("id") or "")
                job = try_claim(pid, fid, mode, source="auto")
                if job is None:
                    note_review_attempt(attempts, fid, mode)
                    continue
                one = dict(item)
                one["_review_mode"] = mode
                one["_job_id"] = job["id"]
                try:
                    await asyncio.wait_for(
                        _run_idle(project, one, mode, job["id"]), timeout=_job_timeout(),
                    )
                    release(job["id"], status="done")
                except asyncio.CancelledError:
                    release(job["id"], status="error", error="cancelled")
                    raise
                except Exception as e:
                    release(job["id"], status="error", error=(str(e)[:240] or type(e).__name__))
                still = []
                try:
                    still = await findings_pending_review(pid)
                except Exception:
                    still = []
                still_needs = False
                for row in still:
                    if str(row.get("id") or "") != fid:
                        continue
                    need = str(row.get("_review_mode") or "both")
                    if need == mode or need == "both":
                        still_needs = True
                if still_needs:
                    n = note_review_attempt(attempts, fid, mode)
                    if n >= REVIEW_ATTEMPT_CAP:
                        print(f"[review] {pid} {fid} {mode} 已试 {n} 次仍未写回，先验下一条")
    finally:
        _DRAINING.discard(pid)
        # 五段完整报告同样后置；即使 rating 已 done，也不能漏掉最后的页面补写。
        try:
            from ..engine.scheduler import manager
            shutting_down = bool(getattr(manager, "shutting_down", False))
        except Exception:
            shutting_down = True
        if not shutting_down and live_hunt_agent(pid) is None:
            try:
                from ..report.pi_finding_page import fill_missing_pi_pages
                await asyncio.wait_for(
                    fill_missing_pi_pages(pid, project=project),
                    timeout=float(REVIEW_PAGE_TIMEOUT_SEC),
                )
            except asyncio.CancelledError:
                raise
            except Exception:
                # 撰稿失败只影响这次补写；最终导出仍可回退到 evidence/rating 字段。
                pass


async def resume_pending_reviews() -> None:
    """进程起来后，把**刚收尾**的项目里没做完的复核接着做。

    正在跑的猎自己会拉起复核（`status == running` 直接跳过）。

    ## P35-6b：为什么要有时间窗与数量上限

    三大试题集重启实测：这里原来会遍历**所有**历史项目，把陈年 findings 的复核
    重新拉起来 —— 而它们几乎必然失败（日志里成片
    `[review] … 已试 3 次仍未写回，先验下一条`），于是一次重启就白开几十上百个
    Pi 进程、烧掉对应 LLM token，还跟正常做题抢 `pi_max_live` 槽位。

    现在只救「最近 grace 时间内收尾」的项目（默认 30 分钟），且每次启动最多救
    `review_resume_max_projects` 个（默认 3）。早年的 findings 不再反复重试。
    """
    await asyncio.sleep(3)
    try:
        from ..engine.scheduler import manager
        if getattr(manager, "shutting_down", False):
            return
    except Exception:
        return
    from ..config import settings as _settings
    from ..db import db
    from ..graph.store import findings_pending_review
    from ..projects import get_project

    try:
        grace = float(getattr(_settings, "review_resume_grace_sec", 1800) or 0)
        cap = int(getattr(_settings, "review_resume_max_projects", 3) or 3)
    except Exception:
        grace, cap = 1800.0, 3

    try:
        rows = await db.fetchall("SELECT id, status FROM projects")
    except Exception:
        return
    picked = 0
    now = time.time()
    for row in rows or []:
        if picked >= max(0, cap):
            break
        if str(row.get("status") or "") == "running":
            continue
        pid = str(row.get("id") or "")
        if not pid:
            continue
        if grace > 0:
            try:
                last = await db.fetchone(
                    "SELECT MAX(ended_at) AS e FROM runs WHERE project_id=?", (pid,),
                )
                ts = float((last or {}).get("e") or 0)
            except Exception:
                continue
            if ts <= 0 or (now - ts) > grace:
                continue
        try:
            pending = await findings_pending_review(pid)
        except Exception:
            continue
        if not pending:
            continue
        try:
            proj = await get_project(pid)
        except Exception:
            proj = None
        if proj:
            schedule_drain(proj)
            picked += 1


def start_manual(project: dict, finding: dict, mode: str) -> dict[str, Any]:
    pid = str(project.get("id") or "")
    fid = str(finding.get("id") or "")
    job = claim(pid, fid, mode, source="manual")
    try:
        loop = asyncio.get_running_loop()
        loop.create_task(_execute(job["id"], project, finding, mode))
    except RuntimeError:
        release(job["id"], status="error", error="no event loop")
        raise
    return snapshot(job["id"]) or job


# main 启动时即安装，保证首次 report_finding 的同步撰稿也受后置策略约束。
_install_report_gate()
