"""按失败原因重试，并在后续遍保留事实、切换探索角度。

本模块不拥有攻击图、flag 或工作区，也绝不调用清图/清工作区逻辑。
``fresh_angle_frontier`` 是纯函数：verified/disproved 只作为历史评分证据，
不会从输入或数据库删除；返回值仅是可供执行的非终态 Intent 子集。
"""
from __future__ import annotations

import time
from typing import Any

from .graph.intentsched import rank_intents

RECOGNITION_ERROR = "识别错误"
EXECUTION_ERROR = "执行错误"
OBSERVATION_ERROR = "观察错误"
STATE_ERROR = "状态错误"
CAPABILITY_MISSING = "能力缺失"
BUDGET_EXHAUSTED = "预算耗尽"

# 平台/终局原因可以照常由既有调度处理，但不能进入 fresh-angle。
_NO_FRESH_REASONS = frozenset({
    "goal_reached", "no_attachments", "wrong_flag_cap",
    "env_closed", "env_unreachable", "environment_blocked", "entry_dead",
    "platform_transient", "platform_suspect", "resource_transient",
})
_NO_FRESH_STATUSES = frozenset({"completed", "goal_reached"})
_TERMINAL_INTENT_STATUSES = frozenset({"verified", "disproved"})
_STALE_AFTER_SEC = 600.0


def _text(value: Any) -> str:
    return str(value or "").strip().lower()


def classify_failure(
    summary: str = "", completion_reason: str = "", status: str = "",
) -> str:
    """把一次非成功 run 归为六类之一；成功本身返回空串。

    completion_reason 优先于自然语言摘要，避免摘要中的 tool/command 等词
    把明确的预算或状态收口误分类。未知错误保守归为执行错误。
    """
    reason = _text(completion_reason)
    state = _text(status)
    blob = _text(f"{reason} {state} {summary}")
    if reason == "goal_reached" or state in _NO_FRESH_STATUSES:
        return ""
    if reason in {"runtime_cap", "turn_cap", "budget", "budget_exhausted", "max_turns"} or any(
        x in blob for x in ("预算耗尽", "预算到", "时间预算", "runtime cap", "turn cap", "max turns")
    ):
        return BUDGET_EXHAUSTED
    if reason in {"capability_missing", "missing_tool", "tool_not_found", "unsupported_tool"} or any(
        x in blob for x in (
            "能力缺失", "缺少工具", "补工具", "工具不可用", "工具不存在", "未安装",
            "command not found", "no such tool", "tool not found", "missing tool",
            "unsupported tool", "capability missing", "not installed",
        )
    ):
        return CAPABILITY_MISSING
    if reason in {
        "turn_cleanup_failed", "session_hang", "stale_state", "invalid_state",
        "state_error", "cancelled", "canceled",
    } or any(
        x in blob for x in (
            "状态错误", "状态不一致", "旧会话", "会话卡死", "状态恢复", "上下文不一致",
            "stale session", "stale state", "invalid state", "session hang",
            "turn cleanup", "cleanup failed", "handoff", "replay",
        )
    ):
        return STATE_ERROR
    if reason in {"graph_idle", "empty_rounds", "observation_error", "soliloquy"} or any(
        x in blob for x in (
            "观察错误", "观测错误", "无新证据", "证据不足", "没有证据", "自造观测",
            "未验证", "误报", "幻觉", "响应为空", "无法确认", "解析结果失败",
            "observation", "no evidence", "without evidence", "unverified claim",
            "empty response", "stale output", "soliloquy", "false positive",
        )
    ):
        return OBSERVATION_ERROR
    if reason in {"recognition_error", "wrong_target", "wrong_assumption", "misidentified"} or any(
        x in blob for x in (
            "识别错误", "识别失败", "误判目标", "误判服务", "目标不符", "错误假设",
            "wrong target", "wrong service", "wrong assumption", "misidentif", "fingerprint mismatch",
        )
    ):
        return RECOGNITION_ERROR
    return EXECUTION_ERROR


def _identity(intent: dict, index: int) -> tuple:
    iid = _text(intent.get("id"))
    if iid:
        return ("id", iid)
    strategy = _text(intent.get("strategy_key"))
    description = " ".join(_text(intent.get("description")).split())
    if strategy or description:
        return ("shape", strategy, description)
    return ("position", index)


def _has_new_evidence(intent: dict) -> bool:
    if intent.get("new_evidence") is True or intent.get("has_new_evidence") is True:
        return True
    evidence = _text(intent.get("evidence_fingerprint"))
    failure = _text(intent.get("failure_fingerprint"))
    return bool(evidence and evidence != failure)


def fresh_angle_frontier(intents: list[dict], limit: int = 5) -> list[dict]:
    """返回去重、限量、按现有调度分排序的新角度执行前沿。

    未尝试方向保留原调度优先级。open/active/deferred 中，尝试至少两次、
    超过十分钟无更新且没有新证据指纹的方向额外降权；有新证据则不施加
    这个额外惩罚。verified/disproved 始终留在 ``all_intents`` 中参与先验和
    同族否证计算，且输入对象完全不被修改。
    """
    try:
        cap = max(0, int(limit))
    except (TypeError, ValueError):
        cap = 5
    if cap == 0:
        return []
    unique: list[dict] = []
    seen: set[tuple] = set()
    for index, raw in enumerate(intents or []):
        if not isinstance(raw, dict):
            continue
        key = _identity(raw, index)
        if key in seen:
            continue
        seen.add(key)
        unique.append(raw)

    candidates = [
        item for item in unique
        if _text(item.get("status") or "open") not in _TERMINAL_INTENT_STATUSES
        and _text(item.get("status") or "open") in {"open", "active", "deferred"}
        and not bool(item.get("paused"))
    ]
    now_ts = time.time()
    ranked = rank_intents(candidates, all_intents=unique, now=now_ts)
    for row in ranked:
        try:
            attempts = int(row.get("attempt_count") or 0)
        except (TypeError, ValueError):
            attempts = 0
        try:
            updated = float(row.get("updated_at") or row.get("created_at") or 0)
        except (TypeError, ValueError):
            updated = 0.0
        stale = (
            _text(row.get("status") or "open") == "open"
            and attempts >= 2 and not _has_new_evidence(row)
            and (updated <= 0 or now_ts - updated > _STALE_AFTER_SEC)
        )
        row["_fresh_angle_stale"] = stale
        if stale:
            row["_score"] = round(float(row.get("_score") or 0) - 0.75, 3)
            row["_why"] = (str(row.get("_why") or "") + " · 陈旧重试降权（多次失败且无新证据）").strip(" ·")
    # 稳定排序保序；rank_intents 的 blocked-last 语义也保留。
    ready = [row for row in ranked if not row.get("_blocked")]
    blocked = [row for row in ranked if row.get("_blocked")]
    ready.sort(key=lambda row: -float(row.get("_score") or 0))
    blocked.sort(key=lambda row: -float(row.get("_score") or 0))
    return (ready + blocked)[:cap]


def should_fresh_angle_retry(
    config: dict | None, pass_n: int, *, status: str = "", completion_reason: str = "",
) -> bool:
    """项目级开关默认开启；仅第二遍及以后且非终局/平台故障时启用。"""
    cfg = config if isinstance(config, dict) else {}
    if isinstance(cfg.get("config"), dict):
        cfg = cfg["config"]
    try:
        if int(pass_n) < 2:
            return False
    except (TypeError, ValueError):
        return False
    enabled = cfg.get("retry_fresh_angle", True)
    if enabled is False or _text(enabled) in {"0", "false", "off", "no", "disabled"}:
        return False
    reason = _text(completion_reason or cfg.get("completion_reason"))
    if reason in _NO_FRESH_REASONS or _text(status) in _NO_FRESH_STATUSES:
        return False
    return not (
        cfg.get("no_attachments") or cfg.get("env_closed") or cfg.get("environment_blocked")
    )


def reset_fresh_angle_control(supervisor) -> None:
    """只清本进程的过期控制绑定，不清事件历史或任何攻击事实。"""
    if supervisor is None:
        return
    for name in ("pending_steer", "active_steer", "binding"):
        setattr(supervisor, name, None)
    for name in ("assigned_intent_ids", "claimed_ids", "prefer_tactics", "banned", "banned_strategies"):
        setattr(supervisor, name, [])
    for name in ("last_plan_text", "last_diagnosis", "last_plan_outcome", "last_emitted_steer"):
        setattr(supervisor, name, "")
    supervisor.plan_history = []
    supervisor.last_steer_turn = None
    supervisor.plan_exec_turns = 0
    supervisor.no_progress = 0
    supervisor.stall_class = "none"
    supervisor.force_bundle_review = True


def fresh_angle_instruction(pass_n: int, failure_class: str) -> str:
    """给 lead 的一次性指令；事实保留与动作优先级都写成显式约束。"""
    lines = [
        f"【fresh-angle 重试｜第 {max(2, int(pass_n or 2))} 遍】上次失败分类：{failure_class}。",
        "保留并复用攻击图、正确 flag、证据及 verified/disproved 结论；禁止清除工作区，禁止重打已否定路径。",
        "不要沿用旧 supervisor 方案或重复旧 open 池：从 fresh frontier 选高价值、未尝试且正交的方向；陈旧失败只有出现新证据才重试。",
        "本路径不强制升级模型，也不改变既有预算轮换。",
    ]
    if failure_class == CAPABILITY_MISSING:
        lines.append("能力缺失：先查能力索引并补齐/适配工具或最小依赖，再用工具取得证据；不要把模型升级当作首要处理。")
    elif failure_class == STATE_ERROR:
        lines.append("状态错误：优先依据 replay 脚本和 handoff 恢复现场，核对当前入口/会话状态后再探索。")
    elif failure_class == BUDGET_EXHAUSTED:
        lines.append("预算耗尽：继续由既有轮换分配本遍预算，不额外抢槽；优先推进新的可验证方向。")
    elif failure_class == OBSERVATION_ERROR:
        lines.append("观察错误：先设计可证伪的新观测，区分真实目标响应、旧缓存与推测，再据此换路。")
    elif failure_class == RECOGNITION_ERROR:
        lines.append("识别错误：重新核对入口、产品/协议与题面假设，选择与旧识别正交的验证路径。")
    else:
        lines.append("执行错误：先修正失败动作及其输入，再把执行转到不同战术面；不要原样重放失败命令。")
    return "\n".join(lines)


def prepare_fresh_angle(
    config: dict | None, pass_n: int, *, status: str = "", summary: str = "",
    completion_reason: str = "", supervisor=None,
) -> tuple[str, str]:
    """统一的 pass2+ 入口：返回 (lead 指令, 失败分类)，不合格则返回空。"""
    if not should_fresh_angle_retry(
        config, pass_n, status=status, completion_reason=completion_reason,
    ):
        return "", ""
    failure_class = classify_failure(summary, completion_reason, status) or EXECUTION_ERROR
    reset_fresh_angle_control(supervisor)
    return fresh_angle_instruction(pass_n, failure_class), failure_class
