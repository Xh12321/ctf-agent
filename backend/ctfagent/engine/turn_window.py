"""回合预算：让模型知道"这一回合还剩多少秒"，以及时序动作该怎么排。

## 为什么（与具体题目无关）

回合是被**墙钟**砍断的，但模型从来不知道墙钟有多长：它按"我还有时间"的直觉去起手
需要长时间窗口的动作 —— 限频问路（60 秒一条）、迁移窗口（90 秒换端口换密钥）、
"同一连接 10 秒内应答"的握手、只回一次的状态机。一旦被砍在中途，刚问到的量就过期，
下一回合往往要从头再来。

2026-12 那轮的真实形状：一道题 100 分钟里拿到 35 次"问路结果"、算过 20 次签名，
**一次也没把三步串进同一个窗口**，最后收工时还在重核入口页。

这里补的只是一个**事实**：本回合预算多少秒，够不够一次时序动作；不够就先做离线准备。

## 口径

- 只说预算与规矩，不猜题目、不猜协议；没有墙钟（`timeout<=0`）时一个字都不说；
- 命令级的"这一发需要多少秒"由 `parse_need()` 从命令里的显式超时解析
  （`timeout N`、`-w N`、`--max-time N`、`--timeout N`、`sleep N`），取最大值；
  解析不出来就是 `None`（"不知道"，不作推断）。
"""
from __future__ import annotations

import re

# 常见的显式超时形态（只认明确写出来的数字，不猜）
_NEED_PATTERNS = (
    re.compile(r"(?:^|[\s;&|(])timeout\s+(?:-k\s*\d+\s+)?(?P<n>\d+(?:\.\d+)?)\b", re.I),
    re.compile(r"(?:^|\s)-w\s*(?P<n>\d+(?:\.\d+)?)\b"),
    re.compile(r"--max-time[= ](?P<n>\d+(?:\.\d+)?)\b", re.I),
    re.compile(r"--timeout[= ](?P<n>\d+(?:\.\d+)?)\b", re.I),
    re.compile(r"(?:^|[\s;&|(])sleep\s+(?P<n>\d+(?:\.\d+)?)\b"),
)

TIGHT_RATIO = 1.2   # 窗口比"需要的"还紧在一块儿，才叫紧


def note(seconds: object) -> str:
    """本回合预算那一行；没有墙钟时返回空串。"""
    try:
        sec = float(seconds or 0)
    except (TypeError, ValueError):
        return ""
    if sec <= 0:
        return ""
    n = int(round(sec))
    return (
        f"⏱ 本回合预算约 {n} 秒（到点会被墙钟砍在中途）。"
        "需要连续窗口的动作（限频问路/取一次量 → 算密钥 → 限时应答、迁移窗口、只回一次的状态机）"
        "要么在本回合一次做完，要么本回合只做离线准备、把第一发留给下一回合开头；"
        "别让「等限频」吃掉本回合的窗口。"
    )


def parse_need(command: object) -> float | None:
    """从命令里解析"这一发自己要的窗口"（秒）；解析不出来返回 None。"""
    text = str(command or "")
    if not text.strip():
        return None
    best: float | None = None
    for pat in _NEED_PATTERNS:
        for m in pat.finditer(text):
            try:
                v = float(m.group("n"))
            except (TypeError, ValueError):
                continue
            if best is None or v > best:
                best = v
    return best


def fit(need: float | None, remaining: float | None, *, margin: float = 5.0) -> str:
    """`ok` / `tight` / `short` / `unknown`。"""
    if need is None or remaining is None:
        return "unknown"
    try:
        n = float(need)
        r = float(remaining)
    except (TypeError, ValueError):
        return "unknown"
    if r <= 0:
        return "short"
    if n + margin > r:
        return "short"
    if n * TIGHT_RATIO + margin > r:
        return "tight"
    return "ok"


WARN_RATIO = 0.9   # 命令自己要的窗口 ≥ 回合上限的 90%：记一笔


def should_warn(need: float | None, limit: float | None) -> bool:
    """这条命令要的窗口是不是已经到了回合上限的量级（用来记一笔，不拦）。"""
    if need is None or limit is None:
        return False
    try:
        n = float(need)
        lim = float(limit)
    except (TypeError, ValueError):
        return False
    return lim > 0 and n >= lim * WARN_RATIO


__all__ = ["TIGHT_RATIO", "WARN_RATIO", "note", "parse_need", "fit", "should_warn"]
