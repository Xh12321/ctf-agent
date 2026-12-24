"""实测时钟（2026-12-16，Ncode 报告 P0-1）。

## 为什么

时间幻觉的根因是：模型拿一个 **静态锚点**（对话开头/上一次看到的时刻）去反推现在。
实测（Ncode 报告引用的实证）：1h41m 被算成 5h51m —— 误差 3.5 倍，
而 ctf-agent 里有大量"剩余时间/是否该收尾"的判断，时间一漂节奏就崩。

## 做法

每次工具结果尾部贴一行**实测时刻**（20 字符，成本可忽略），
并在提示词里写明"时间判断只信 ⏱ 行"。
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import re

# 时钟行整行形态：`⏱ HH:MM(UTC+8)`
_CLOCK_LINE_RE = re.compile(r"⏱ \d{2}:\d{2}\(UTC\+8\)")

_CST = timezone(timedelta(hours=8))


def now_hhmm(now: datetime | None = None) -> str:
    """UTC+8 的 HH:MM（服务器时区可能是别的，所以显式换算）。"""
    t = now or datetime.now(timezone.utc)
    if t.tzinfo is None:
        t = t.replace(tzinfo=timezone.utc)
    return t.astimezone(_CST).strftime("%H:%M")


def clock_line(now: datetime | None = None) -> str:
    """一行实测时刻，贴在工具结果尾部。

    D-5（2026-12-16 审计）：原来写全 51 个字符（含"勿按各资产耗时累计推算"），
    一回合 60 次工具调用 = 3,060 字符 ≈ 1.5~2.5k tok，还会随上下文前缀重发。
    长解释只在 prompts.py 里放一次，这里只留 14 字符的时刻本身。
    """
    return f"⏱ {now_hhmm(now)}(UTC+8)"


def append_clock(text: str, *, now: datetime | None = None) -> str:
    """给工具结果文本追加时钟行（幂等：已以 ⏱ 结尾就不重复加）。"""
    body = str(text or "")
    # D-8（2026-12-16 审计）：按「最后一行是否整行匹配时钟行」判幂等。
    # 原来用 `endswith(")") and "(UTC+8)" in tail[-24:]`，于是
    # `Wed Dec 16 10:48:00 CST 2026 (UTC+8)` / `scan done at 2026-12-16 10:48 (UTC+8)`
    # 都被误判成"已经贴过"→ 不贴时钟（恰恰是模型最想拿来判断时间的那类结果）。
    lines = body.rstrip().splitlines()
    if lines and _CLOCK_LINE_RE.fullmatch(lines[-1].strip()):
        return body
    line = clock_line(now)
    if not body:
        return line
    return body.rstrip("\n") + "\n" + line
