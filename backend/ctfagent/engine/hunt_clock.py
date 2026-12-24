"""猎程时钟：轮次、总活跃时长与当前遍预算跨 run 续跑。

人工暂停 / 进程被杀 / systemd 重启继承同一遍的 ``pass_elapsed_sec``。
只有明确消费 ``pass_budget_exhausted`` 进入下一遍才把该字段清零；
``elapsed_sec`` 始终保留为整题总活跃时间。硬重启才开一场全新猎程。
"""
from __future__ import annotations

from typing import Any

# 这些收口表示「这一猎已经按策略结束」，下次启动是新猎，轮次与时长从零计。
# entry_dead 除外：已有命令执行立足点时入口 HTTP 挂了不该开新猎。
HUNT_RESET_REASONS = frozenset({
    "runtime_cap",
    "turn_cap",
    "empty_rounds",
    "graph_idle",
    "goal_reached",
    "entry_dead",
    "env_closed",
    "env_unreachable",
    "runtime_review_stop",
})


def empty_hunt() -> dict[str, Any]:
    return {
        "turn": 0,
        "elapsed_sec": 0.0,
        "reviewed_elapsed_sec": None,
        "idle_sec": 0.0,
        "idle_plans": 0,
        "empty_rounds": 0,
        "pass_n": 1,
        "pass_elapsed_sec": 0.0,
        "pass_budget_exhausted": False,
    }


def has_pass_state(cfg: dict | None) -> bool:
    """是否已有新版遍次状态；旧 hunt 只有 turn/elapsed 时必须走 legacy 回退。"""
    raw = (cfg or {}).get("hunt") if isinstance(cfg, dict) else None
    return isinstance(raw, dict) and any(
        key in raw for key in ("pass_n", "pass_elapsed_sec", "pass_budget_exhausted")
    )


def targeted_retry_enabled(cfg: dict | None) -> bool:
    """第三遍是显式人工策略，不是普通自动重排；reason 本身也构成明确授权。"""
    config = cfg if isinstance(cfg, dict) else {}
    raw = config.get("targeted_retry")
    enabled = raw is True or str(raw or "").strip().lower() in {"1", "true", "yes", "on"}
    return bool(enabled or str(config.get("targeted_retry_reason") or "").strip())


def hunt_should_reset(
    *,
    hard_restart: bool,
    completion_reason: str | None,
    has_live_foothold: bool = False,
) -> bool:
    if hard_restart:
        return True
    reason = str(completion_reason or "")
    if reason == "entry_dead" and has_live_foothold:
        return False
    return reason in HUNT_RESET_REASONS


def parse_hunt(cfg: dict | None) -> dict[str, Any]:
    raw = (cfg or {}).get("hunt") if isinstance(cfg, dict) else None
    base = empty_hunt()
    if not isinstance(raw, dict):
        return base
    try:
        base["turn"] = max(0, int(raw.get("turn") or 0))
    except (TypeError, ValueError):
        pass
    try:
        base["elapsed_sec"] = max(0.0, float(raw.get("elapsed_sec") or 0))
    except (TypeError, ValueError):
        pass
    rev = raw.get("reviewed_elapsed_sec")
    if rev is not None:
        try:
            base["reviewed_elapsed_sec"] = max(0.0, float(rev))
        except (TypeError, ValueError):
            base["reviewed_elapsed_sec"] = None
    try:
        base["idle_sec"] = max(0.0, float(raw.get("idle_sec") or 0))
    except (TypeError, ValueError):
        pass
    try:
        base["idle_plans"] = max(0, int(raw.get("idle_plans") or 0))
    except (TypeError, ValueError):
        base["idle_plans"] = 0
    try:
        base["empty_rounds"] = max(0, int(raw.get("empty_rounds") or 0))
    except (TypeError, ValueError):
        base["empty_rounds"] = 0
    try:
        base["pass_n"] = max(1, int(raw.get("pass_n") or 1))
    except (TypeError, ValueError):
        base["pass_n"] = 1
    try:
        base["pass_elapsed_sec"] = max(0.0, float(raw.get("pass_elapsed_sec") or 0))
    except (TypeError, ValueError):
        base["pass_elapsed_sec"] = 0.0
    exhausted = raw.get("pass_budget_exhausted")
    base["pass_budget_exhausted"] = bool(
        exhausted is True or str(exhausted or "").strip().lower() in {"1", "true", "yes", "on"}
    )
    return base


def resolve_pass_state(
    cfg: dict | None,
    *,
    ended_real_attempts: int = 0,
    completion_reason: str | None = None,
    hard_restart: bool = False,
) -> dict[str, Any]:
    """解析本次 run 的遍次；新版状态优先，只有无新版字段才回退 ended attempts。

    持久化的 exhausted 至多被消费一次：第一遍可进第二遍，第二遍只有 targeted
    retry 可进第三遍，第三遍之后不再自动延伸。返回的是副本，不写数据库。
    """
    reason = str(completion_reason or "").strip()
    targeted = targeted_retry_enabled(cfg)
    if hard_restart:
        return {
            "hunt": empty_hunt(), "advanced": False, "allowed": True,
            "block_reason": "", "legacy": False, "targeted_retry": targeted,
            "targeted_retry_reason": str((cfg or {}).get("targeted_retry_reason") or "").strip(),
        }
    h = parse_hunt(cfg)
    persisted = has_pass_state(cfg)
    try:
        ended = max(0, int(ended_real_attempts or 0))
    except (TypeError, ValueError):
        ended = 0
    legacy_budget_boundary = False
    if not persisted:
        # 旧版已完成 run 数已包含上一遍，不能在 runtime_cap 上再额外 +1。
        h["pass_n"] = max(1, ended + 1)
        if reason == "runtime_cap":
            # 旧短预算可能不足 benchmark_min_attempt_sec；至少迁移到第二遍。
            h["pass_n"] = max(2, int(h["pass_n"]))
            h["pass_elapsed_sec"] = 0.0
            legacy_budget_boundary = True
        elif ended <= 0:
            # 旧中断 run 的 hunt.elapsed 是当前唯一可恢复的本遍已耗时间。
            h["pass_elapsed_sec"] = max(0.0, float(h.get("elapsed_sec") or 0))
        else:
            h["pass_elapsed_sec"] = 0.0
        h["pass_budget_exhausted"] = False
    elif reason == "runtime_cap":
        # 兼容写过 pass 字段、尚未来得及写 exhausted 的中间版本/崩溃窗口。
        h["pass_budget_exhausted"] = True

    advanced = False
    allowed = True
    block_reason = ""
    current = max(1, int(h.get("pass_n") or 1))
    if h.get("pass_budget_exhausted"):
        if current <= 1 or (current == 2 and targeted):
            h["pass_n"] = current + 1
            h["pass_elapsed_sec"] = 0.0
            h["pass_budget_exhausted"] = False
            advanced = True
        else:
            allowed = False
            block_reason = "targeted_retry_required" if current == 2 else "pass_budget_exhausted"
    current = max(1, int(h.get("pass_n") or 1))
    if current > 3:
        allowed = False
        block_reason = "pass_budget_exhausted"
    elif current == 3 and not targeted:
        allowed = False
        block_reason = "targeted_retry_required"
    if legacy_budget_boundary and allowed:
        advanced = True
    return {
        "hunt": h,
        "advanced": advanced,
        "allowed": allowed,
        "block_reason": block_reason,
        "legacy": not persisted,
        "targeted_retry": targeted,
        "targeted_retry_reason": str((cfg or {}).get("targeted_retry_reason") or "").strip(),
    }


def reconstruct_hunt(
    *,
    last_run: dict | None,
    last_turn: int = 0,
    now_ts: float,
) -> dict[str, Any]:
    """config.hunt 尚未写入时，用最近一次被打断的 run 兜底（只接这一段，不把更早已结束的猎加进来）。"""
    h = empty_hunt()
    run_turns = 0
    try:
        run_turns = int((last_run or {}).get("turns") or 0)
    except (TypeError, ValueError):
        run_turns = 0
    try:
        ev_turns = int(last_turn or 0)
    except (TypeError, ValueError):
        ev_turns = 0
    h["turn"] = max(0, run_turns, ev_turns)
    if not last_run:
        return h
    try:
        started = float(last_run.get("started_at") or 0)
    except (TypeError, ValueError):
        return h
    ended_raw = last_run.get("ended_at")
    try:
        ended = float(ended_raw) if ended_raw else float(now_ts)
    except (TypeError, ValueError):
        ended = float(now_ts)
    if started > 0 and ended >= started:
        h["elapsed_sec"] = ended - started
    return h


def fill_hunt_from_last_run(hunt: dict | None, *, reconstructed: dict | None) -> dict:
    """config.hunt 若把进行中轮次写成 0，用上一 run 的轮次/墙钟补上，不要因为 elapsed>0 就跳过。"""
    out = dict(hunt or empty_hunt())
    recon = dict(reconstructed or empty_hunt())
    try:
        cur_turn = int(out.get("turn") or 0)
    except (TypeError, ValueError):
        cur_turn = 0
    try:
        recon_turn = int(recon.get("turn") or 0)
    except (TypeError, ValueError):
        recon_turn = 0
    try:
        cur_el = float(out.get("elapsed_sec") or 0)
    except (TypeError, ValueError):
        cur_el = 0.0
    try:
        recon_el = float(recon.get("elapsed_sec") or 0)
    except (TypeError, ValueError):
        recon_el = 0.0
    if cur_turn <= 0 and recon_turn > 0:
        out["turn"] = recon_turn
    if cur_turn <= 0:
        out["elapsed_sec"] = max(0.0, cur_el, recon_el)
    return out


def resume_completed_turn(*, persisted_turn: int, supervised_turns: Any) -> int:
    """猎钟里的 turn 若还没有监督记录，视为进行中被打断。

    旧逻辑在回合一开始就把 in-progress 轮次落盘，重启后续跑再 +1，会把第 13 轮直接跳成 14。
    续跑时应重跑这一轮，而不是跳号。
    """
    t = max(0, int(persisted_turn or 0))
    have: set[int] = set()
    for x in supervised_turns or ():
        try:
            n = int(x or 0)
        except (TypeError, ValueError):
            continue
        if n > 0:
            have.add(n)
    if t <= 0:
        return max(have) if have else 0
    if t not in have:
        return t - 1
    return t


def snapshot_hunt(
    *,
    turn: int,
    elapsed_sec: float,
    reviewed_elapsed_sec: float | None,
    idle_sec: float,
    idle_plans: int = 0,
    empty_rounds: int = 0,
    pass_n: int = 1,
    pass_elapsed_sec: float = 0.0,
    pass_budget_exhausted: bool = False,
) -> dict[str, Any]:
    return {
        "turn": max(0, int(turn)),
        "elapsed_sec": max(0.0, float(elapsed_sec)),
        "reviewed_elapsed_sec": (
            None if reviewed_elapsed_sec is None else max(0.0, float(reviewed_elapsed_sec))
        ),
        "idle_sec": max(0.0, float(idle_sec)),
        "idle_plans": max(0, int(idle_plans or 0)),
        "empty_rounds": max(0, int(empty_rounds or 0)),
        "pass_n": max(1, int(pass_n or 1)),
        "pass_elapsed_sec": max(0.0, float(pass_elapsed_sec or 0)),
        "pass_budget_exhausted": bool(pass_budget_exhausted),
    }


def should_reset_graph_idle(
    *, node_grew: bool, new_flag_event: bool, local_progress: bool = False,
) -> bool:
    """交旗、新节点、或长时间本地计算/新产物，都视为图上仍在推进。"""
    return bool(node_grew or new_flag_event or local_progress)


def hunt_elapsed_meets_min(elapsed_sec: float, min_sec: float) -> bool:
    """猎面墙钟是否已达到最短时长。min_sec<=0 视为不限制。"""
    try:
        need = float(min_sec or 0)
    except (TypeError, ValueError):
        need = 0.0
    if need <= 0:
        return True
    try:
        got = float(elapsed_sec or 0)
    except (TypeError, ValueError):
        got = 0.0
    return got >= need


def looks_like_api_key_missing(text: str, *, tool_uses: int = 0) -> bool:
    """是否像 DeepSeek/API 密钥缺失。禁止用泛「authentication fail」匹配御主规划。"""
    try:
        uses = int(tool_uses or 0)
    except (TypeError, ValueError):
        uses = 0
    if uses > 0:
        return False
    t = (text or "").strip().lower()
    if not t or len(t) >= 400:
        return False
    if "deepseek_api_key" in t:
        return True
    if "api key" in t or "apikey" in t:
        return any(
            x in t for x in ("missing", "not set", "not configured", "invalid", "unauthorized")
        )
    return False


def should_end_hunt_fault(
    *,
    elapsed_sec: float,
    min_hunt_sec: float,
    goal_reached: bool = False,
    env_closed: bool = False,
) -> bool:
    """鉴权误判 / 回合卡死 / 会话故障是否结束本 run。

    评测 0 分且未满最短猎面时继续重建，避免十几秒关容器。
    已夺旗或环境关闭仍立即收口。
    """
    if goal_reached or env_closed:
        return True
    return hunt_elapsed_meets_min(elapsed_sec, min_hunt_sec)


def should_end_empty_streak(
    *,
    empty_streak: int,
    elapsed_sec: float,
    min_hunt_sec: float,
    goal_reached: bool = False,
    env_closed: bool = False,
    streak_limit: int = 5,
) -> bool:
    """连续空回合/会话故障是否结束本 run。

    评测 0 分且未满最短猎面时继续重建会话，避免十几秒就关容器。
    已夺旗或环境关闭仍立即收口。
    """
    try:
        streak = int(empty_streak or 0)
    except (TypeError, ValueError):
        streak = 0
    try:
        limit = int(streak_limit or 5)
    except (TypeError, ValueError):
        limit = 5
    if limit <= 0:
        limit = 5
    if streak < limit:
        return False
    if goal_reached or env_closed:
        return True
    return hunt_elapsed_meets_min(elapsed_sec, min_hunt_sec)


def env_probe_halt_reason(
    *,
    probe: str,
    tcp_ok: bool,
    marked: bool = False,
    closed_hits: int = 0,
    confirm_need: int = 2,
) -> tuple[str | None, int]:
    """平台探活要不要结束本猎。返回 (halt_env 或 None, 累计 closed 次数)。

    靶机 TCP 还通时，单次「closed」不当成比赛结束——14661 在 turn 1
    入口仍活就被连坐关箱。入口已死才认 closed；未标记时要连续确认。
    unreachable 只在父任务已标记且入口已死时让槽，不把整场判死。
    """
    p = str(probe or "").strip().lower()
    try:
        hits = max(0, int(closed_hits or 0))
    except (TypeError, ValueError):
        hits = 0
    try:
        need = int(confirm_need or 2)
    except (TypeError, ValueError):
        need = 2
    if need < 2:
        need = 2
    if p == "ok":
        return None, 0
    if p == "closed":
        hits += 1
        if marked:
            return "env_closed", hits
        if tcp_ok:
            return None, hits
        if hits >= need:
            return "env_closed", hits
        return None, hits
    if p == "unreachable":
        if marked and not tcp_ok:
            return "env_unreachable", hits
        return None, hits
    return None, hits


def should_mark_parent_env_closed(halt_env: str | None) -> bool:
    """只有平台明确到期才标父任务关停并连坐停兄弟题。

    env_unreachable 只让本猎让槽，不能把整场评测判死。
    """
    return str(halt_env or "").strip() == "env_closed"


def autopilot_env_gate_action(*, marked_closed: bool, probe: str) -> str:
    """父任务已标 env_closed 时，本 tick 怎么处理。

    resume = 平台仍活，清标记并继续填槽；drain = 仍关着/探不到，停子题；
    continue = 从未标记，走正常调度。
    """
    if not marked_closed:
        return "continue"
    if str(probe or "").strip() == "ok":
        return "resume"
    return "drain"


def parent_keep_alive_status(
    status: str | None,
    *,
    env_closed: bool,
    has_unfinished: bool,
) -> str | None:
    """环境未关且还有未完成子题时，不要把父项目留在 completed/error。"""
    if env_closed or not has_unfinished:
        return None
    st = str(status or "").strip().lower()
    if st in ("completed", "error"):
        return "idle"
    return None


def note_autopilot_watchdog(
    *,
    running: int,
    started: int,
    remaining_fresh: int,
    prev_ticks: int,
    trip_after: int,
) -> tuple[int, bool]:
    """空槽且仍有从未开过的题：累计 tick。返回 (新计数, 是否触发告警)。"""
    try:
        fresh = int(remaining_fresh or 0)
        run_n = int(running or 0)
        start_n = int(started or 0)
        prev = int(prev_ticks or 0)
        need = int(trip_after or 0)
    except (TypeError, ValueError):
        return 0, False
    if fresh > 0 and run_n <= 0 and start_n <= 0:
        ticks = prev + 1
        return ticks, bool(need > 0 and ticks >= need)
    return 0, False


def session_hang_due(
    *,
    idle_for: float,
    hang_sec: float,
    cmd_inflight: int = 0,
) -> bool:
    """回合内无活动才当卡死。命令仍在跑不算；hang_sec<=0 关闭。"""
    if int(cmd_inflight or 0) > 0:
        return False
    try:
        lim = float(hang_sec or 0)
    except (TypeError, ValueError):
        lim = 0.0
    if lim <= 0:
        return False
    try:
        idle = float(idle_for or 0)
    except (TypeError, ValueError):
        idle = 0.0
    return idle >= lim


def turn_event_idle_sec(
    *,
    now_wall: float,
    turn_started_wall: float,
    last_event_ts: float | None,
) -> float:
    """本回合有意义事件（思考/工具）的静默时长。SDK 心跳不算。"""
    try:
        now = float(now_wall or 0)
        started = float(turn_started_wall or 0)
    except (TypeError, ValueError):
        return 0.0
    try:
        last = float(last_event_ts or 0)
    except (TypeError, ValueError):
        last = 0.0
    if last < started - 1.0:
        return max(0.0, now - started)
    return max(0.0, now - last)


def graph_idle_pause_due(idle_for: float, limit: float) -> bool:
    try:
        lim = float(limit or 0)
    except (TypeError, ValueError):
        lim = 0.0
    if lim <= 0:
        return False
    try:
        idle = float(idle_for or 0)
    except (TypeError, ValueError):
        idle = 0.0
    return idle >= lim


def graph_idle_plans_due(empty_plans: int, limit: int) -> bool:
    """连续这么多御主方案仍无新节点/交旗/本地长计算 → 图空转。limit<=0 关闭。"""
    try:
        cap = int(limit or 0)
    except (TypeError, ValueError):
        cap = 0
    if cap <= 0:
        return False
    try:
        n = int(empty_plans or 0)
    except (TypeError, ValueError):
        n = 0
    return n >= cap


def note_graph_idle_plans(
    *,
    idle_plans: int,
    pivots: int,
    last_counted_pivots: int,
    progressed: bool,
    count_hold: bool = False,
) -> tuple[int, int]:
    """方案空转计数：有进展清零；新方案（pivots 增加）+1。

    count_hold=True 时连续 hold（无新方案、无进展）也每次 +1。**默认 False，行为不变**：
    先用 graph_idle_count_hold 观测「真实空转里有多少是 hold」，确认不会误伤多旗攻坚后再谈阈值。"""
    try:
        n = max(0, int(idle_plans or 0))
    except (TypeError, ValueError):
        n = 0
    try:
        p = max(0, int(pivots or 0))
    except (TypeError, ValueError):
        p = 0
    try:
        last = max(0, int(last_counted_pivots or 0))
    except (TypeError, ValueError):
        last = 0
    if progressed:
        return 0, p
    if p > last:
        n += p - last
    elif count_hold:
        n += 1
    return n, p


_WS_SKIP_DIR = frozenset({
    "__pycache__", ".git", ".claude", ".agents", "skills", "agent-transcripts", ".pycache",
})
_WS_SKIP_NAME = frozenset({
    "shells.json",
})


def workspace_has_fresh_artifact(path: str | None, since_wall: float) -> bool:
    """工作区在 since_wall（epoch 秒）之后出现过非噪声文件，视为本地仍在推进。"""
    import os
    root = str(path or "").strip()
    if not root or since_wall <= 0:
        return False
    try:
        cutoff = float(since_wall)
    except (TypeError, ValueError):
        return False
    try:
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in _WS_SKIP_DIR and not d.startswith(".")]
            for name in filenames:
                if name.startswith(".") or name in _WS_SKIP_NAME:
                    continue
                if name.endswith((".pyc", ".pyo", ".log")):
                    continue
                fp = os.path.join(dirpath, name)
                try:
                    if os.path.getmtime(fp) >= cutoff:
                        return True
                except OSError:
                    continue
    except OSError:
        return False
    return False
