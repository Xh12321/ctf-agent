"""项目收口状态。

CTF（含评测子题）：不限轮次、不做御主运行时审查。
墙钟硬停按遍次累计：第 1 遍 20 分钟、第 2 遍 40 分钟、第 3 遍 60 分钟。
每遍预算独立计时，三遍最多累计 120 分钟；第三遍是最终遍，第四遍绝不自动开启。
图空转：连续 6 个御主方案仍无新节点、无交旗、也无本地长计算 → 失败。
评测覆盖期按第 1 遍墙钟让槽，全部开过一轮后再回头啃未出/未齐 flag。
agent 测试：墙钟、连续 30 轮无新节点且无新漏洞、或手动停止。不以拿到 shell 收工。
入口不可达、会话故障、轮次上限都不停。
"""
from __future__ import annotations

# P45-7（2026-11-29）：`runtime_cap` / `turn_cap` 不再算"失败"。
#
# 背景：BCTF 第 4 轮实测有 **5 道题**在撞 40 分钟硬上限后被落成 `error`，
# 而 `error` 状态**不会被 autopilot 自动重排** —— 于是这些题直接丢掉了
# 第二遍的机会（第二遍墙钟上限 120 分钟）。01 号题历史上正是靠第二遍才通关。
# 更糟的是它还占着 3 个并发名额直到收尾。
#
# 修法：撞墙（时间/轮数）属于"这一遍打完了"，不是"这题失败了" → 落 `idle`，
# 让 autopilot 能重新排队、进入下一遍。只有"图空转"（真的没东西可打）才算失败。
HUNT_FAILED_REASONS = frozenset({
    "graph_idle", "empty_rounds",
})
# 撞墙类原因：落 idle（可重排 / 进下一遍），不落 error
HUNT_WALL_REASONS = frozenset({
    "runtime_cap", "turn_cap",
})
# 环境证据收口不是 goal_reached，也不是可自动重排的普通撞墙。
ENVIRONMENT_BLOCKED_REASON = "environment_blocked"
EMPTY_ROUND_STOP = 30


def uses_ctf_hunt_clocks(objective: str | None = None) -> bool:
    """图空转只给 CTF（含评测子题）。墙钟红队与 CTF 各自有上限。CTF 不限轮次、不审查。"""
    from .objective import FLAG, normalize_objective
    return normalize_objective(objective) == FLAG


def ctf_pass_hard_stop_sec(pass_n: int | None = None) -> int:
    """当前遍的独立累计硬预算：1=20min、2=40min、3=60min；4+ 一律为 0。"""
    from .config import settings
    try:
        n = max(1, int(pass_n or 1))
    except (TypeError, ValueError):
        n = 1
    try:
        p1 = max(0, int(getattr(settings, "runtime_hard_stop_sec", 20 * 60) or 0))
    except (TypeError, ValueError):
        p1 = 20 * 60
    try:
        p2 = max(0, int(getattr(settings, "runtime_hard_stop_pass2_sec", 40 * 60) or 0))
    except (TypeError, ValueError):
        p2 = 40 * 60
    try:
        p3 = max(0, int(getattr(settings, "runtime_hard_stop_pass3_sec", 60 * 60) or 0))
    except (TypeError, ValueError):
        p3 = 60 * 60
    if n <= 1:
        return p1
    if n == 2:
        return p2
    if n == 3:
        return p3
    # pass_step 仅保留配置兼容，不能制造第四遍。
    return 0


def pass_has_room_for_turn(elapsed_sec: float, hard_sec: float, need_sec: float) -> bool:
    """本遍剩下的时间还够不够再开一个回合。

    2026-12-10 实测：首遍 20 分钟里如果还剩 90 秒，开一个回合必然被
    `turn_must_close_sec` 砍在半路，模型拿不到结果、上下文还被污染一次。
    宁可提前结束本遍，把这段时间让给「收尾沉淀」，也不要开一个注定被砍的回合。
    `hard_sec <= 0` 表示本遍不限时 → 恒为 True。
    """
    try:
        hard = float(hard_sec or 0)
        elapsed = float(elapsed_sec or 0)
        need = float(need_sec or 0)
    except (TypeError, ValueError):
        return True
    if hard <= 0:
        return True
    if need <= 0:
        return elapsed < hard
    return (hard - elapsed) >= need


def ctf_pass_index(*, ended_real_attempts: int = 0) -> int:
    """已结束的真正 attempt 数 + 1 = 本猎遍次。"""
    try:
        n = max(0, int(ended_real_attempts or 0))
    except (TypeError, ValueError):
        n = 0
    return n + 1


def resolve_pass_state(
    cfg: dict | None,
    *,
    ended_real_attempts: int = 0,
    completion_reason: str | None = None,
    hard_restart: bool = False,
) -> dict:
    """解析本次 run 的遍次，新版 ``hunt.pass_*`` 是唯一权威状态。

    同遍重启保留 ``pass_elapsed_sec``；持久化的 exhausted 被消费后立刻清零并只
    前进一遍。第二遍耗尽自动进入第三遍，不再需要 targeted_retry；第三遍耗尽或
    任何 pass_n>3 都拒绝启动。旧 DB 仅在没有任何 pass 字段时按已结束 run 数迁移。
    返回副本，数据库由调用方在创建 run 后持久化。
    """
    from .engine.hunt_clock import (
        empty_hunt, has_pass_state, parse_hunt, targeted_retry_enabled,
    )

    config = cfg if isinstance(cfg, dict) else {}
    reason = str(completion_reason or "").strip()
    targeted = targeted_retry_enabled(config)  # 仅保留旧 UI/日志元数据，不再是第三遍门票。
    targeted_reason = str(config.get("targeted_retry_reason") or "").strip()
    if hard_restart:
        return {
            "hunt": empty_hunt(), "advanced": False, "allowed": True,
            "block_reason": "", "legacy": False, "targeted_retry": targeted,
            "targeted_retry_reason": targeted_reason,
        }

    h = parse_hunt(config)
    persisted = has_pass_state(config)
    try:
        ended = max(0, int(ended_real_attempts or 0))
    except (TypeError, ValueError):
        ended = 0
    legacy_budget_boundary = False
    if not persisted:
        # ended_real_attempts 已包含上一遍，不能在 runtime_cap 上再额外 +1。
        h["pass_n"] = max(1, ended + 1)
        if reason == "runtime_cap":
            # 旧短预算可能不足 real-attempt 最小时长，至少迁移到第二遍。
            h["pass_n"] = max(2, int(h["pass_n"]))
            h["pass_elapsed_sec"] = 0.0
            legacy_budget_boundary = True
        elif ended <= 0:
            h["pass_elapsed_sec"] = max(0.0, float(h.get("elapsed_sec") or 0))
        else:
            h["pass_elapsed_sec"] = 0.0
        h["pass_budget_exhausted"] = False
    elif reason == "runtime_cap" and not h.get("pass_budget_exhausted"):
        # 只兼容「时间确实到顶但 exhausted 未来得及落盘」的崩溃窗口。
        # 已推进状态若还带着旧 runtime_cap，pass_elapsed=0，绝不会连跳两遍。
        current_cap = ctf_pass_hard_stop_sec(int(h.get("pass_n") or 1))
        if current_cap > 0 and float(h.get("pass_elapsed_sec") or 0) >= current_cap:
            h["pass_budget_exhausted"] = True

    advanced = False
    allowed = True
    block_reason = ""
    current = max(1, int(h.get("pass_n") or 1))
    if h.get("pass_budget_exhausted"):
        if current < 3:
            h["pass_n"] = current + 1
            h["pass_elapsed_sec"] = 0.0
            h["pass_budget_exhausted"] = False
            advanced = True
        else:
            allowed = False
            block_reason = "pass_budget_exhausted"
    current = max(1, int(h.get("pass_n") or 1))
    if current > 3:
        allowed = False
        block_reason = "pass_budget_exhausted"
    if legacy_budget_boundary and allowed:
        advanced = True
    return {
        "hunt": h,
        "advanced": advanced,
        "allowed": allowed,
        "block_reason": block_reason,
        "legacy": not persisted,
        "targeted_retry": targeted,
        "targeted_retry_reason": targeted_reason,
    }


def pass_state_overrides_hunt_reset(
    pass_plan: dict | None, *, hard_restart: bool, completion_reason: str | None,
) -> bool:
    """新版遍次状态是否压住旧 HUNT_RESET；只有显式 hard restart 才能清零。"""
    if hard_restart:
        return False
    plan = pass_plan if isinstance(pass_plan, dict) else {}
    return bool(
        plan.get("advanced") or plan.get("legacy") is False
        or str(completion_reason or "") == "runtime_cap"
    )


def hunt_runtime_hard_stop_sec(objective: str | None = None, *, pass_n: int | None = None) -> int:
    """本猎墙钟硬上限（秒）。CTF 按遍次；agent 测试用同一口钟；0 表示不限。"""
    from .config import settings
    if uses_ctf_hunt_clocks(objective):
        return ctf_pass_hard_stop_sec(pass_n)
    try:
        return max(0, int(getattr(settings, "agent_runtime_hard_stop_sec", 6 * 60 * 60) or 0))
    except (TypeError, ValueError):
        return 6 * 60 * 60


def format_duration(sec: int | float | None, lang: str | None = None) -> str:
    from .i18n.locale import get_locale, normalize_locale
    from .i18n.strings import msg

    loc = normalize_locale(lang or get_locale())
    try:
        n = max(0, int(sec or 0))
    except (TypeError, ValueError):
        n = 0
    if n <= 0:
        return msg("hs.unlimited", loc)
    if loc == "en":
        if n % 3600 == 0:
            h = n // 3600
            return f"{h} hour" if h == 1 else f"{h} hours"
        if n % 60 == 0:
            m = n // 60
            return f"{m} minute" if m == 1 else f"{m} minutes"
        return f"{n} second" if n == 1 else f"{n} seconds"
    if n % 3600 == 0:
        return f"{n // 3600} 小时"
    if n % 60 == 0:
        return f"{n // 60} 分钟"
    return f"{n} 秒"


def format_duration_zh(sec: int | float | None) -> str:
    return format_duration(sec, "zh")


def _setting_int(name: str, default: int) -> int:
    from .config import settings
    try:
        return max(0, int(getattr(settings, name, default) or 0))
    except (TypeError, ValueError):
        return max(0, int(default or 0))


def hunt_hard_stop_info(objective: str | None = None, *, pass_n: int | None = None, lang: str | None = None) -> dict:
    """给 UI / 开猎日志的停猎条件：当前遍累计硬停、暂停可再开、本 run 故障同遍续跑。"""
    from .i18n.locale import get_locale, normalize_locale
    from .i18n.strings import msg
    from .objective import FLAG, normalize_objective

    loc = normalize_locale(lang or get_locale())
    runtime = hunt_runtime_hard_stop_sec(objective, pass_n=pass_n)
    turns = hunt_max_turns(objective)
    cap = format_duration(runtime, loc)
    hang = format_duration(_setting_int("turn_hang_sec", 8 * 60), loc)
    ctf_entry_sec = _setting_int("benchmark_entry_down_yield_sec", 8 * 60)
    o = normalize_objective(objective)
    retry = msg("hs.retry", loc, hang=hang)
    if o == FLAG:
        idle_n = max(1, _setting_int("graph_idle_empty_plans", 6) or 6)
        conditions = [
            msg("hs.ctf_wall", loc, cap=cap),
            msg("hs.ctf_idle", loc, n=idle_n),
            retry,
        ]
        if ctf_entry_sec > 0:
            conditions.insert(2, msg("hs.ctf_entry", loc, dur=format_duration(ctf_entry_sec, loc)))
        conditions.insert(-1, msg("hs.ctf_env", loc))
        label = msg("hs.ctf_label", loc, cap=cap, n=idle_n)
    else:
        conditions = [
            msg("hs.wall_fail", loc, cap=cap),
            msg("hs.empty_rounds", loc, n=EMPTY_ROUND_STOP),
            msg("hs.manual", loc),
        ]
        label = msg("hs.src_label", loc, cap=cap, n=EMPTY_ROUND_STOP)
    return {
        "track": o,
        "runtime_sec": runtime,
        "max_turns": turns,
        "conditions": conditions,
        "label": label,
    }


def hunt_max_turns(objective: str | None = None, *, is_benchmark: bool = False) -> int:
    """本猎最大编排轮次。0=不限。agent 测试共用一口轮次钟。"""
    del is_benchmark
    if uses_ctf_hunt_clocks(objective):
        return _setting_int("loop_max_turns", 0)
    return _setting_int("loop_max_turns_agent", 0)


def anchor_hunt_elapsed(
    hunt: dict | None,
    *,
    running: bool,
    run_started_at: float | None = None,
    now_ts: float | None = None,
) -> dict:
    """给页面的运行时间。进行中从上次落点继续走，不把硬停上限写进这行。"""
    import time as _time

    out = dict(hunt or {})
    now = float(now_ts if now_ts is not None else _time.time())
    try:
        elapsed = max(0.0, float(out.get("elapsed_sec") or 0))
    except (TypeError, ValueError):
        elapsed = 0.0
    try:
        pass_elapsed = max(0.0, float(out.get("pass_elapsed_sec") or 0))
    except (TypeError, ValueError):
        pass_elapsed = 0.0
    if not running:
        out["elapsed_sec"] = elapsed
        out.pop("elapsed_as_of", None)
        return out
    try:
        as_of = float(out.get("elapsed_as_of") or 0)
    except (TypeError, ValueError):
        as_of = 0.0
    if as_of > 0:
        delta = max(0.0, now - as_of)
        elapsed += delta
        pass_elapsed += delta
    else:
        try:
            started = float(run_started_at or 0)
        except (TypeError, ValueError):
            started = 0.0
        if started > 0:
            before = elapsed
            elapsed = max(elapsed, now - started)
            pass_elapsed += max(0.0, elapsed - before)
    out["elapsed_sec"] = elapsed
    out["pass_elapsed_sec"] = pass_elapsed
    out["elapsed_as_of"] = now
    return out


def _environment_event_payload(row) -> dict:
    import json
    raw = row.get("payload") if isinstance(row, dict) else row
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except Exception:
            return {}
    return dict(raw) if isinstance(raw, dict) else {}


def _actionable_alternate_hosts(
    graph: dict | None, intents: list[dict] | None, current_host: str,
) -> list[str]:
    """仅有明确映射到其它主机的可执行 Intent 才算仍能推进。

    多画一个 target 节点并不等于还有可行路线；没有开放前沿时宁可按环境阻塞
    收口，也不能让模型在已证明坏掉的环境里继续空转。
    """
    from .host_triage import intent_hosts, triage_hosts

    rows = triage_hosts(graph or {})
    known = {str(row.get("host") or "") for row in rows if row.get("host")}
    current = str(current_host or "").strip().lower().rstrip(".")
    if len(known) < 2:
        return []
    out: set[str] = set()
    for intent in intents or []:
        if not isinstance(intent, dict):
            continue
        status = str(intent.get("status") or "open").strip().lower()
        if status not in {"open", "active"} or intent.get("paused") or intent.get("_blocked"):
            continue
        for host in intent_hosts(intent, graph or {}, triages=rows):
            clean = str(host or "").strip().lower().rstrip(".")
            if clean and clean != current:
                out.add(clean)
    return sorted(out)


def environment_closure_decision(
    events: list,
    *,
    graph: dict | None = None,
    intents: list[dict] | None = None,
    current_host: str = "",
) -> dict:
    """把现有 environment_integrity 事件变成路线级/整题级收口决策。

    触发条件同时要求：某一类 issue 出现 ``stop_recommended``，且该类事件内至少
    有两个不同的 ``evidence_key``。不能跨 issue 拼证据，也不能相信可伪造的计数。
    若另有主机存在可执行 Intent，只返回 ``route_blocked``；否则返回
    ``environment_blocked``，由 run loop 做非成功终态收口。
    """
    payloads = [_environment_event_payload(row) for row in (events or [])]
    payloads = [p for p in payloads if p]
    keys_by_kind: dict[str, set[str]] = {}
    for payload in payloads:
        kind = str(payload.get("kind") or "").strip()
        key = str(payload.get("evidence_key") or "").strip()
        if kind and key:
            keys_by_kind.setdefault(kind, set()).add(key)
    candidate = None
    for payload in payloads:
        kind = str(payload.get("kind") or "").strip()
        if payload.get("stop_recommended") is True and len(keys_by_kind.get(kind) or ()) >= 2:
            candidate = payload
    if candidate is None:
        return {"action": "continue", "recommended": False, "evidence_keys": []}

    kind = str(candidate.get("kind") or "environment")
    keys = sorted(keys_by_kind.get(kind) or ())
    host = str(candidate.get("host") or current_host or "").strip().lower().rstrip(".")
    evidence = " ".join(str(candidate.get("evidence") or "").split())
    if not host and evidence:
        from .host_triage import triage_hosts
        for row in triage_hosts(graph or {}):
            named = str(row.get("host") or "")
            if named and named.lower() in evidence.lower():
                host = named.lower()
                break
    alternates = _actionable_alternate_hosts(graph, intents, host)
    base = {
        "recommended": True,
        "kind": kind,
        "host": host,
        "evidence": evidence,
        "evidence_keys": keys,
        "independent_evidence": len(keys),
        "alternate_hosts": alternates,
    }
    if alternates:
        return {**base, "action": "route_blocked"}
    return {**base, "action": ENVIRONMENT_BLOCKED_REASON}


def displayed_status(
    db_status: str | None, *, running: bool = False, queued: bool = False,
) -> str:
    """给 UI 的状态：以活句柄为准。DB 里残留的 running 在没进程时算空闲。"""
    if queued:
        return "queued"
    if running:
        return "running"
    st = (db_status or "idle").strip().lower()
    if st == "running":
        return "idle"
    if st == "goal_reached":
        return "completed"
    return st or "idle"


def final_project_status(
    *, goal: bool, exhausted: bool = False, pause_reason: str | None = None,
) -> str:
    """最终状态。

    - `completed`：拿到目标（flag/满分）
    - `error`：图空转等"真失败"
    - `idle`：撞墙（`runtime_cap`/`turn_cap`）或其它可重排的原因
      → P45-7：撞墙不再是 error，autopilot 可以重新排队并进入下一遍。
    - `environment_blocked`：外部依赖被独立证据判死，非成功且禁止自动重排。
    """
    if pause_reason == ENVIRONMENT_BLOCKED_REASON:
        return "error"
    if goal:
        return "completed"
    if pause_reason in HUNT_WALL_REASONS:
        return "idle"
    if exhausted or (pause_reason in HUNT_FAILED_REASONS):
        return "error"
    return "idle"
