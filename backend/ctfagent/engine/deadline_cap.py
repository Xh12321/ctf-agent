"""把"这一发要跑多久"压进本回合剩下的时间 —— 夹住，而不是拒发。

## 为什么（与具体题目无关）

回合有硬截止（`turn_must_close_sec` / 本回合墙钟）。到点那一刻，正在跑的 `run_cmd`
会被连锅端掉：进程被杀、**输出全丢**、模型还白花一次上下文去读一段没有结果的调用。
实测最贵的一类长这样：模型发 `run_cmd timeout=0`（不限时）跑一个本地求解/编译，
40 秒后回合到点，那一发什么都没有。

## 做法：夹住

工具层看得到回合剩余时间（`ctx.turn_remaining()`），于是：

- 请求的超时**没写或写 0（不限时）**，且本回合有截止 → 改成剩余时间；
- 请求的超时**大于剩余时间** → 改成剩余时间；
- 改了就**明说**：日志一行 + 返回文本前面一行，说明"本回合只剩 N 秒，已把超时压到 N 秒，
  要更长的窗口请分片，或把这一步挪到下一回合开头"。

为什么不直接拒发：拒绝 = 这一发什么都不做，而夹住至少能拿到**部分输出**（多数命令在前
几十秒就有可用信息）。真正会丢结果的只有"必须整段跑完才有意义"的动作，那种本来就该分片。

## 没做的事

- 不判断命令"需要多久"（算不出来，也不猜）：只按模型自己写的超时和回合剩余比；
- 不改 `http_request` 的单发超时（它是短请求，超时另有语义）；
- 不动回合截止本身。
"""
from __future__ import annotations

MIN_SEC = 5.0          # 压到比这更短就别压了：给 1 秒的窗口只会制造"每次都超时"
SAFETY_SEC = 2.0       # 留一点收尾余量，别压到"刚好等于剩余"导致边界上被杀

NOTE = (
    "⏱ 本回合只剩 {left:.0f} 秒，已把这条命令的超时从 {asked} 压到 {new:.0f} 秒。"
    "拿到的可能是部分输出 —— 要整段跑完的活请分片，或把第一步挪到下一回合开头。"
)


def _fmt_asked(asked: object) -> str:
    try:
        val = int(asked)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return "不限时"
    return "不限时" if val <= 0 else f"{val} 秒"


def clamp(asked: object, remaining: float | None, *,
          min_sec: float = MIN_SEC, safety_sec: float = SAFETY_SEC) -> tuple[int | None, str]:
    """返回 `(要用的超时, 说明)`；不压时说明为空串。

    `asked` 为空/0 表示"不限时"。`remaining` 为 None 表示本回合没有截止（不压）。
    """
    if remaining is None:
        return (None if asked in (None, "", 0) else int(asked) if str(asked).lstrip("-").isdigit() else None), ""
    try:
        left = float(remaining)
    except (TypeError, ValueError):
        return None, ""
    if left <= 0:
        return 1, NOTE.format(left=0, asked=_fmt_asked(asked), new=1)
    if left <= min_sec:
        # 只剩个位数秒：仍然让这一发跑（夹到 1 秒），但必须说清楚为什么可能是空结果
        return 1, NOTE.format(left=left, asked=_fmt_asked(asked), new=1)
    target = max(1.0, left - float(safety_sec))
    try:
        asked_n = int(asked)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        asked_n = 0
    if asked_n > 0 and asked_n <= target:
        return asked_n, ""              # 模型自己就写得更短 → 不动
    return int(target), NOTE.format(left=left, asked=_fmt_asked(asked_n), new=target)


__all__ = ["MIN_SEC", "SAFETY_SEC", "NOTE", "clamp"]
