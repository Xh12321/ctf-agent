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
- `silent_tail`：最后一步与 session 收尾之间超过 `min_silence` 秒。
- 只回"该重放什么"，不判"为什么断"——断因可能是墙钟、可能是 abort、可能是挂死。
"""
from __future__ import annotations

import datetime as _dt
import json
from typing import Any, Iterable

DEFAULT_MIN_SILENCE = 180.0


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
) -> dict[str, Any]:
    """这一回合的尾巴形状：`pending_call` / `silent_tail` / 空。"""
    pend = pending_call(steps)
    if pend is not None:
        return {"reason": "pending_call", "pending": pend, "silence": silent_tail(steps, closed_at, min_silence=min_silence)}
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
    if reason == "silent_tail":
        sec = float((v or {}).get("silence") or 0)
        return (
            f"⏱ 上一回合最后一步之后静默了 {int(sec)}s 才收尾：先核一次上一枪的落点"
            "（回读 raw/ 里的最后一份输出或重放最后那条命令），再决定续打还是换面。"
        )
    return ""


__all__ = ["DEFAULT_MIN_SILENCE", "pending_call", "silent_tail", "verdict", "line"]
