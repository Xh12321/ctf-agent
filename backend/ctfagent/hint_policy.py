"""提示成本、提示后行动与转化的本地测量辅助函数。

本模块不决定是否真的调用平台；``benchmark.fetch_hint`` 仍负责项目锁、缓存和
重复查看上限。这里只保存提示哈希，不在 ``hint_state`` 中复制提示明文。
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import time

ACTION_DUE_SEC = 120
FIRST_PASS_STALL_SEC = 900
CONVERSION_WINDOWS_SEC = (300, 600)

_STATE_LOCKS: dict[str, asyncio.Lock] = {}


def _state_lock(pid: str) -> asyncio.Lock:
    lock = _STATE_LOCKS.get(pid)
    if lock is None:
        lock = asyncio.Lock()
        _STATE_LOCKS[pid] = lock
    return lock


def _config(project: dict) -> dict:
    raw = (project or {}).get("config") or {}
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except (TypeError, ValueError):
            raw = {}
    return dict(raw) if isinstance(raw, dict) else {}


def evidence_baseline(project: dict):
    """取调用方已维护的证据基线；没有图上下文时保持为空，不伪造新证据。"""
    cfg = _config(project)
    for key in ("evidence_baseline", "evidence_keys", "last_evidence_key", "evidence_key"):
        if cfg.get(key) is not None:
            return cfg.get(key)
    return ""


def build_hint_state(
    hint: str,
    *,
    cost=0,
    baseline="",
    fetched_at: float | None = None,
) -> dict:
    """构造首次成功取提示的状态；提示正文只用于计算 SHA-256。"""
    ts = float(time.time() if fetched_at is None else fetched_at)
    return {
        "fetched_at": ts,
        "cost": 0 if cost is None else cost,
        "hint_hash": hashlib.sha256(str(hint).encode("utf-8")).hexdigest(),
        "evidence_baseline": baseline,
        "action_due_at": ts + ACTION_DUE_SEC,
        "status": "pending",
    }


async def _fresh_project(project: dict) -> dict:
    pid = str((project or {}).get("id") or "")
    if pid:
        try:
            from .projects import get_project
            fresh = await get_project(pid)
            if isinstance(fresh, dict) and fresh.get("id"):
                return fresh
        except Exception:
            pass
    return project


async def _save(project: dict, cfg: dict) -> None:
    pid = str((project or {}).get("id") or "")
    if pid:
        from .projects import update_config
        await update_config(pid, cfg)
    project["config"] = cfg


def _baseline_contains(baseline, evidence_key: str) -> bool:
    if isinstance(baseline, str):
        return bool(evidence_key) and baseline.strip() == evidence_key
    if isinstance(baseline, dict):
        if evidence_key in baseline:
            return True
        return any(_baseline_contains(baseline.get(k), evidence_key)
                   for k in ("evidence_baseline", "evidence_keys", "last_evidence_key", "evidence_key"))
    if isinstance(baseline, (list, tuple, set)):
        return any(_baseline_contains(item, evidence_key) for item in baseline)
    return False


async def note_hint_action(project: dict, kind: str, evidence_key: str) -> bool:
    """记录提示后的首个具体行动；后续行动不会覆盖第一次。"""
    kind = str(kind or "").strip()
    evidence_key = str(evidence_key or "").strip()
    if not kind or not evidence_key:
        return False
    pid = str((project or {}).get("id") or "")
    async with _state_lock(pid):
        current = await _fresh_project(project)
        cfg = _config(current)
        state = cfg.get("hint_state")
        if not isinstance(state, dict) or state.get("fetched_at") is None:
            return False
        state = dict(state)
        if state.get("action_at") is not None:
            return False
        state.update({
            "action_at": time.time(),
            "action_kind": kind,
            "action_evidence_key": evidence_key,
            "status": "acted",
        })
        cfg["hint_state"] = state
        await _save(current, cfg)
        project["config"] = cfg
        return True


async def note_hint_conversion(
    project: dict,
    kind: str,
    evidence_key: str,
    score: bool = False,
) -> bool:
    """记录取提示后 5/10 分钟内的新证据或得分，并发出一次转化事件。

    同一 ``(kind, evidence_key, score)`` 只记一次；基线里已有的证据不算转化。
    """
    kind = str(kind or "").strip()
    evidence_key = str(evidence_key or "").strip()
    if not kind or not evidence_key:
        return False
    pid = str((project or {}).get("id") or "")
    event = None
    async with _state_lock(pid):
        current = await _fresh_project(project)
        cfg = _config(current)
        state = cfg.get("hint_state")
        if not isinstance(state, dict) or state.get("fetched_at") is None:
            return False
        state = dict(state)
        if not score and _baseline_contains(state.get("evidence_baseline"), evidence_key):
            return False
        elapsed = max(0.0, time.time() - float(state["fetched_at"]))
        if elapsed > CONVERSION_WINDOWS_SEC[-1]:
            return False
        conversions = [dict(x) for x in (state.get("conversions") or []) if isinstance(x, dict)]
        if any(x.get("kind") == kind and x.get("evidence_key") == evidence_key
               and bool(x.get("score")) == bool(score) for x in conversions):
            return False
        event = {
            "kind": kind,
            "evidence_key": evidence_key,
            "score": bool(score),
            "window": "5m" if elapsed <= CONVERSION_WINDOWS_SEC[0] else "10m",
            "elapsed_sec": elapsed,
            "hint_hash": state.get("hint_hash") or "",
            "cost": state.get("cost", 0),
        }
        conversions.append(dict(event))
        state["conversions"] = conversions
        state["status"] = "converted"
        cfg["hint_state"] = state
        await _save(current, cfg)
        project["config"] = cfg
    try:
        from .events import emit
        await emit(pid, "hint_conversion", event)
    except Exception:
        # 本地测量事件不可阻断解题主流程；状态已落库，因此重试也不会重复计数。
        pass
    return True


def should_consider_hint(
    pass_n: int,
    no_new_evidence_sec: float,
    correct_flags: int,
    has_route: bool,
    already_fetched: bool,
) -> bool:
    """提示门控纯函数：首遍停滞 15 分钟，或第二遍起仍无路线才考虑。"""
    try:
        pass_n = max(1, int(pass_n or 1))
    except (TypeError, ValueError):
        pass_n = 1
    try:
        correct_flags = int(correct_flags or 0)
    except (TypeError, ValueError):
        correct_flags = 0
    if already_fetched or has_route or correct_flags > 0:
        return False
    if pass_n >= 2:
        return True
    try:
        stalled = max(0.0, float(no_new_evidence_sec or 0))
    except (TypeError, ValueError):
        stalled = 0.0
    return stalled >= FIRST_PASS_STALL_SEC
