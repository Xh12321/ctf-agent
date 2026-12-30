"""提示可观测：把「这一回合到底注入了哪几条提示」记成一行日志。

## 为什么（与具体题目无关）

回合指令里的自动提示（预算 / 动作口续跑 / 入口漂移 / 造工具成本 / 错旗纪律 …）
现在只有两种状态可被判：**写进源码了**、**日志里 grep 得到**。这两件事都不等于
"模型看见了并且照做"。复盘时我们数的其实是同一段文本出现了几次，于是：

- 提示被注入、模型没理 → 和"没有提示"在日志里长得一样（都得人肉去比后面的动作）；
- 提示因为某个条件没满足而没注入 → 也长得一样；
- 两条提示在同一回合互相抵消 → 更看不出来。

## 做法（只记录，不判断、不拦）

`mark()` 在原地把提示文本原样返回，顺手记下 `(key, 字数)`；回合开场把这几条提示
拼进指令之后，`take()` 把这一回合记下的 key 取空，打一行：

    🛈 本回合提示：budget、tail-resume、entry-drift（合计 512 字）

有了这行，下一次复盘就能用**同一批会话**做对照：同一 key 连注三回合而动作没变
= 没接住；某回合一条都没注 = 条件没触发（不是"没接住"）。两者从此可区分。

## 两桶：回合开头那行 vs 回合中那行（2026-12-31）

`mark()` 记的是**拼指令时**注入的（预算/续跑/漂移/成本/纪律），回合开头 `take()` 一次，
打成一行 `🛈 本回合提示：…`。

工具输出里追加的提示发生在**那行打完之后**：验证码指路（`captcha-hint`）、
小于 20 条的集合没扫完就否证（`small-set`）、回合截止夹钳（`deadline-clamp`）、
以及回合墙钟预算（`turn-budget`）。它们进另一个桶（`mark_side`），由工具包装器在
每次工具返回后立刻打成 `🛈 回合中提示（run_cmd）：deadline-clamp（合计 87 字）`。
分出这一桶不是为了好看：混进去会跑到**下一回合**那行里，读起来像"上一回合的提示
是这回合注入的"。

## 没做的事

- 不做"看了没有"的判定（那要读模型动作，属于复盘工具的事）；
- 不拦、不限流、不改提示内容；
- 不进 DB 新表 —— 只打一行日志，schema 零风险。
"""
from __future__ import annotations

import threading

MAX_KEYS = 12          # 一行日志最多点名几条（再多就读不动了）
LINE_PREFIX = "🛈 本回合提示："
SIDE_PREFIX = "🛈 回合中提示"      # 回合进行中注入的（工具输出里、回合墙钟前）

_LOCK = threading.Lock()
_PENDING: dict[str, list[tuple[str, int]]] = {}
_PENDING_SIDE: dict[str, list[tuple[str, int]]] = {}


def reset() -> None:
    with _LOCK:
        _PENDING.clear()
        _PENDING_SIDE.clear()


def _pid(project_id) -> str:
    return str(project_id or "")


def mark(project_id, key: str, text: str = "") -> str:
    """记一条注入，并把 `text` 原样返回 —— 方便写成 `note = mark(pid, key, note)`。"""
    pid = _pid(project_id)
    name = str(key or "").strip()
    if not pid or not name:
        return text
    with _LOCK:
        bucket = _PENDING.setdefault(pid, [])
        for i, (k, n) in enumerate(bucket):
            if k == name:
                bucket[i] = (k, max(n, len(text or "")))
                break
        else:
            bucket.append((name, len(text or "")))
    return text


def mark_side(project_id, key: str, text: str = "") -> str:
    """记一条**回合进行中**注入的提示，并把 `text` 原样返回。

    为什么单独一桶：`mark()` 那桶是"拼指令时"记的，在回合开头被 `take()` 取空打一行；
    工具输出里追加的提示（验证码指路、小集合没扫完就否证、回合截止夹钳）发生在取空**之后**，
    混进同一桶只会跑到下一回合那行里去，读起来像"上一回合的提示是这回合注入的"。
    """
    pid = _pid(project_id)
    name = str(key or "").strip()
    if not pid or not name:
        return text
    with _LOCK:
        bucket = _PENDING_SIDE.setdefault(pid, [])
        for i, (k, n) in enumerate(bucket):
            if k == name:
                bucket[i] = (k, max(n, len(text or "")))
                break
        else:
            bucket.append((name, len(text or "")))
    return text


def take_side(project_id) -> list[tuple[str, int]]:
    """取空这一发里记下的 (key, 字数)。由工具包装器在每次工具返回后调用。"""
    pid = _pid(project_id)
    with _LOCK:
        return _PENDING_SIDE.pop(pid, [])


def line_side(items, source: str = "") -> str:
    """回合中那行；空的返回空串。`source` 是工具名（`run_cmd` / `http_request` …）。"""
    body = line(items)
    if not body:
        return ""
    tail = body[len(LINE_PREFIX):]
    src = str(source or "").strip()
    return f"{SIDE_PREFIX}（{src}）：{tail}" if src else f"{SIDE_PREFIX}：{tail}"


def peek(project_id) -> list[tuple[str, int]]:
    pid = _pid(project_id)
    with _LOCK:
        return list(_PENDING.get(pid) or [])


def take(project_id) -> list[tuple[str, int]]:
    """取空这一回合记下的 (key, 字数)。"""
    pid = _pid(project_id)
    with _LOCK:
        return _PENDING.pop(pid, [])


def line(items) -> str:
    """把 `take()` 的结果拼成一行日志；空的返回空串（那就什么都不打）。"""
    rows = [(str(k), int(n or 0)) for k, n in (items or []) if str(k or "").strip()]
    if not rows:
        return ""
    keys = [k for k, _ in rows[:MAX_KEYS]]
    if len(rows) > MAX_KEYS:
        keys.append(f"等 {len(rows)} 条")
    total = sum(n for _, n in rows)
    return LINE_PREFIX + "、".join(keys) + f"（合计 {total} 字）"


__all__ = ["MAX_KEYS", "LINE_PREFIX", "SIDE_PREFIX", "mark", "peek", "take",
           "line", "reset", "mark_side", "take_side", "line_side"]
