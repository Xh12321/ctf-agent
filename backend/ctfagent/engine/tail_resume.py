"""动作口续跑：上一回合停在「调用已发出、结果没回来」的地方时，下一回合先重放它。

## 为什么（T-Vuls 2026-12-08 那一轮，96 份 self-log）

- **18/96 个会话的最后一条就是 `tool_call`**：模型发出了动作，引擎那边再没有结果。
- 004 是最贵的一例：worker 已经找到 `/api/diag?path=` 这条真转发，写好了 `diagfuzz.py`，
  **13:59:26 把 fuzz 命令发出去，然后整题静默 8 分 47 秒**，没有结论、没有换轮、没有再打。
  而这正是随附满分参照解里 004 的制胜一步（`path=/FUZZ` → `/api/flag`、`/api/render` → SSTI）。
- 另一侧同样致命：**12 个会话有 >3 分钟的"静默尾巴"**（最后一步之后到 session 结束），
  合计 111.5 分钟；有会话是被轮切之后**再没被唤醒**。

这两种形状的共同点是「下一次开口时没人说清上一枪打到哪」。这个模块只做一件事：
把上一回合的尾巴翻出来，判出「有没有一发已经上膛却没击发」，并给出一行必须重放的指令。

## 口径

- `pending_call`：最后一个 `tool_call` 之后没有配对的 `tool_result`（按序号配对，容错重试）。
- `cut_mid_action`：结果回来了，但回的是**执行器把它砍了**（`exit_code=-1` 或
  `reason` 属于 timeout/no_activity/killed）—— 或回合被 `turn_stat.forced_close` 标成强制收口。
  这是"被墙钟砍断"那条路；T-Vuls 96 份日志里 30 个会话以 timeout 关、占全部会话时间 70%。
  **只认执行器证据，不认文本**：`curl timed out`、`timeout 15s …`（exit 124）是目标慢/自己设的超时，
  要换手法而不是重放。
- `silent_tail`：最后一步与 session 收尾之间超过 `min_silence` 秒。
- 只回"该重放什么"，不判"为什么断"——断因可能是墙钟、可能是 abort、可能是挂死。
"""
from __future__ import annotations

import datetime as _dt
import json
import re
from typing import Any, Iterable

DEFAULT_MIN_SILENCE = 180.0

# 记账类工具：它们没有结果也**不该**让下一回合"原样重放"。
# 2026-12-29 hideonbush 那一轮唯一一次命中 `⏱ 上一回合停在动作口`，pending 是 `coverage_mark`
# —— 模型被要求先重放一个不影响解题的记账调用。真正该续的是动作。
BOOKKEEPING_TOOLS = frozenset({
    "coverage_mark", "note_scan_coverage", "add_node", "add_edge", "note",
    "resolve_intent", "propose_intents", "search_intent_log", "intel_read", "intel_share",
    "kb_search", "vuln_search", "submit_methods", "write_handoff",
    "report_finding", "report_shell", "report_pivot_capability", "lease_workspace",
})


def is_bookkeeping(name: object) -> bool:
    """这个工具是不是记账/查询类（是就不该触发"重放上一发"）。"""
    return str(name or "").strip().lower() in BOOKKEEPING_TOOLS

# 「这一发不是失败了，是被砍了」的标记。普通失败（connection refused / exit 1）不算 ——
# 那种要换手法，不是要重放。
_CUT_REASONS = {"timeout", "no_activity", "killed", "cancelled", "aborted", "forced"}


def _result_of(items: list[dict[str, Any]]) -> dict[str, Any] | None:
    for it in reversed(items):
        if str(it.get("kind") or "") == "tool_result":
            return it
    return None


def _last_call_of(items: list[dict[str, Any]]) -> dict[str, Any] | None:
    for it in reversed(items):
        if str(it.get("kind") or "") == "tool_call":
            return it
    return None


def _cut_error(res: dict[str, Any] | None) -> str:
    """结果里能证明"这一发是被执行器砍的"的标签（空串=不像被砍）。

    **判据只有两条**（都不能靠"文本里出现 timeout"）：

    1. `exit_code == -1`：执行器的超时/硬限路径就是 `exit_code=-1` + stderr
       `timeout after Ns … process group killed`（`exec/runner.py`）；
    2. `reason` 属于执行器自己的分类（timeout / no_activity / killed …）。

    为什么不用文本：`curl: (7) timed out`、`timeout 15s curl …`（exit 124）都是
    **目标慢**或**模型自己设的超时**，那是要换手法/调参数，不是"回合被砍，
    下一回合接着打"。误报一次，模型就会把整段推理重做一遍。
    """
    if not isinstance(res, dict):
        return ""
    reason = str(res.get("reason") or "").strip().lower()
    if reason in _CUT_REASONS:
        return reason
    try:
        code = res.get("exit_code")
        if code is not None and int(code) == -1:
            return "killed(exit=-1)"
    except (TypeError, ValueError):
        pass
    return ""


def cut_at(items: list[dict[str, Any]], *, forced: bool = False) -> dict[str, Any] | None:
    """回合是否"干到一半被砍断"（结果回来了，但回的是超时/被杀）。

    ## 为什么单列这一种

    `pending_call` 只覆盖"结果根本没回来"。但墙钟砍断更常见的形状是**结果回来了**，
    内容是 timeout / killed / 进程组已结束 —— 这时 `pending_call` 是 None，
    `silent_tail` 也未必够 180s，于是下一回合**一句提示都没有**，模型只能重读日志。
    T-Vuls 96 份日志里 30 个会话以 timeout 关、占全部会话时间 70%，就是这一类。

    `forced=True`（回合被 `turn_stat.forced_close` 标成强制收口）时同样命中：
    即便结果文本没写超时，只要"最后一条动作之后没有新动作"就按被砍处理。
    """
    if not items:
        return None
    call = _last_call_of(items)
    if call is None:
        return None
    res = _result_of(items)
    err = _cut_error(res)
    if not err and not forced:
        return None
    return {
        "name": str(call.get("name") or ""),
        "args": call.get("args") if isinstance(call.get("args"), dict) else {},
        "error": err or "forced_close",
        "forced": bool(forced),
    }


def _items(steps: Iterable[Any]) -> list[dict[str, Any]]:
    """接受两种输入：steps 列表（每项含 items）或已展开的 items 列表。"""
    out: list[dict[str, Any]] = []
    for step in steps or []:
        if isinstance(step, dict) and isinstance(step.get("items"), list):
            out.extend([it for it in step["items"] if isinstance(it, dict)])
        elif isinstance(step, dict):
            out.append(step)
    return out


def pending_call(steps: Iterable[Any]) -> dict[str, Any] | None:
    """最后一个没有结果的 tool_call（没有就返回 None）。"""
    items = _items(steps)
    calls = [it for it in items if str(it.get("kind") or "") == "tool_call"]
    results = [it for it in items if str(it.get("kind") or "") == "tool_result"]
    if len(calls) <= len(results):
        return None
    # 多出来的调用里取最后一个：中间那些一般是被重试吞掉的，最近这一发才是要重放的。
    tail = calls[len(results):]
    last = tail[-1]
    args = last.get("args")
    return {
        "name": str(last.get("name") or ""),
        "args": args if isinstance(args, dict) else {},
        "unanswered": len(tail),
    }


def _ts(value: Any) -> _dt.datetime | None:
    text = str(value or "").strip()
    if not text:
        return None
    got: _dt.datetime | None = None
    try:
        got = _dt.datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S"):
            try:
                got = _dt.datetime.strptime(text, fmt)
                break
            except ValueError:
                continue
    if got is None:
        return None
    # 统一成 naive UTC，避免 aware/naive 相减抛 TypeError
    if got.tzinfo is not None:
        got = got.astimezone(_dt.timezone.utc).replace(tzinfo=None)
    return got


def silent_tail(
    steps: Iterable[Any],
    closed_at: Any = None,
    *,
    min_silence: float = DEFAULT_MIN_SILENCE,
) -> float:
    """最后一步到收尾之间的静默秒数（拿不到时间戳就返回 0）。"""
    items = _items(steps)
    if not items:
        return 0.0
    last_at = _ts(items[-1].get("at"))
    end = _ts(closed_at)
    if last_at is None or end is None:
        return 0.0
    gap = (end - last_at).total_seconds()
    return gap if gap >= float(min_silence or 0) else 0.0


def verdict(
    steps: Iterable[Any],
    closed_at: Any = None,
    *,
    min_silence: float = DEFAULT_MIN_SILENCE,
    forced: bool = False,
) -> dict[str, Any]:
    """这一回合的尾巴形状：`pending_call` / `cut_mid_action` / `silent_tail` / 空。"""
    pend = pending_call(steps)
    if pend is not None:
        return {"reason": "pending_call", "pending": pend, "silence": silent_tail(steps, closed_at, min_silence=min_silence)}
    cut = cut_at(_items(steps), forced=forced)
    if cut is not None:
        return {"reason": "cut_mid_action", "pending": cut,
                "silence": silent_tail(steps, closed_at, min_silence=min_silence)}
    gap = silent_tail(steps, closed_at, min_silence=min_silence)
    if gap:
        return {"reason": "silent_tail", "pending": None, "silence": gap}
    return {"reason": "", "pending": None, "silence": 0.0}


def _brief_args(name: str, args: dict[str, Any], limit: int = 90) -> str:
    for key in ("command", "url", "path", "text"):
        val = args.get(key)
        if val:
            one = " ".join(str(val).split())
            return one if len(one) <= limit else one[: limit - 1] + "…"
    one = " ".join(json.dumps(args, ensure_ascii=False).split()) if args else ""
    return one if len(one) <= limit else one[: limit - 1] + "…"


def line(v: dict[str, Any]) -> str:
    """给下一回合开头的一行（空串=这一回合没断在动作口，不插行）。"""
    reason = str((v or {}).get("reason") or "")
    if reason == "pending_call":
        pend = (v or {}).get("pending") or {}
        name = str(pend.get("name") or "tool")
        extra = ""
        try:
            n = int(pend.get("unanswered") or 1)
            if n > 1:
                extra = f"（这一回合有 {n} 发没有结果）"
        except (TypeError, ValueError):
            pass
        return (
            f"⏱ 上一回合停在动作口：`{name} {_brief_args(name, pend.get('args') or {})}` 发出后没有结果{extra}。"
            "本回合第一条动作必须是**原样重放它**（不改参数、不重新规划）；"
            "若它已知会慢，先降超时/分片，再写结论。"
        )
    if reason == "cut_mid_action":
        pend = (v or {}).get("pending") or {}
        name = str(pend.get("name") or "tool")
        err = str(pend.get("error") or "")
        return (
            f"⏱ 上一回合**干到一半被砍断**（`{name} {_brief_args(name, pend.get('args') or {})}`"
            f"，结果：{err or '强制收口'}，不是它本身失败）。"
            "本回合第一条动作是**接着这一发往下**：慢命令先降超时/分片/加 `timeout 15s`，"
            "长输出先落盘再 `read_file` 指定行；不要从题面重新规划一遍。"
        )
    if reason == "silent_tail":
        sec = float((v or {}).get("silence") or 0)
        return (
            f"⏱ 上一回合最后一步之后静默了 {int(sec)}s 才收尾：先核一次上一枪的落点"
            "（回读 raw/ 里的最后一份输出或重放最后那条命令），再决定续打还是换面。"
        )
    return ""


__all__ = ["DEFAULT_MIN_SILENCE", "BOOKKEEPING_TOOLS", "is_bookkeeping",
           "pending_call", "cut_at", "silent_tail", "verdict", "line"]
