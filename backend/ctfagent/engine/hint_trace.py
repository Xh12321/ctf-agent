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

## 没做的事

- 不做"看了没有"的判定（那要读模型动作，属于复盘工具的事）；
- 不拦、不限流、不改提示内容；
- 不进 DB 新表 —— 只打一行日志，schema 零风险。
"""
from __future__ import annotations

import threading

MAX_KEYS = 12          # 一行日志最多点名几条（再多就读不动了）
LINE_PREFIX = "🛈 本回合提示："

_LOCK = threading.Lock()
_PENDING: dict[str, list[tuple[str, int]]] = {}


def reset() -> None:
    with _LOCK:
        _PENDING.clear()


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


__all__ = ["MAX_KEYS", "LINE_PREFIX", "mark", "peek", "take", "line", "reset"]
