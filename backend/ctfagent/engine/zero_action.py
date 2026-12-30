"""零工具回合：只会说话、不动手的回合，不能一直付监督与观察者的钱。

## 为什么（与具体题目无关）

"空回合"这个检测早就有了，但它只认 **`tool_uses == 0` 且 文本 < 20 字** ——
那是"会话已死、秒回空"的形状。真正贵的是另一种：**模型每回合都写一大段话，一次工具都不调**。
它长得像在思考，所以躲过了空回合检测，于是：

- 每回合照样起监督、观察者、Critic、意图调度（都是真调用）；
- 真正打题的时间被吃光，日志上却看不到"空转"；
- 真平台那轮的 204 份日志里，**78 个会话 0 次工具调用**就是这个形状。

2026-12-31 用本地靶场（`tools/local_range/e2e_demo.py` + 只回文本的剧本）把它复现成一个数：
**40 秒 94 个回合、0 次工具调用**，期间只有 2 条"空转"提示，什么都拦不住。

## 做法（两段，都很保守）

1. **先要它动手**（`FORCE_AFTER=2`）：连续 2 个零工具回合之后，下一回合的指令最前面加一句
   "这一回合必须至少调用一次工具"；给了 `suggest` 就用它点名一个具体动作。
2. **再收这一遍**（`STOP_AFTER=6`）：连续 6 个零工具回合并已过最短猎面时间 → 结束本遍，
   把时间让给自动重试的"全新会话"，而不是继续每回合付费。

## 没做的事

- 不改"空回合/会话已死"那条既有判据（它管的是另一种故障）；
- 不按题型/项目区分阈值；
- 不在第一、二个零工具回合就动手 —— 有时真的就只是在读、在想。
"""
from __future__ import annotations

FORCE_AFTER = 2
STOP_AFTER = 6

FORCE_LINE = (
    "⛔ 上一回合一次工具都没调用（连续 {n} 回合）。这一回合**必须至少调用一次工具**："
    "把「下一步要验证什么」直接变成一发 `run_cmd`/`http_request`/`read_file`，"
    "不要再用文字分析同一件事。"
)
FORCE_LINE_WITH_SUGGEST = FORCE_LINE + "建议先发：{suggest}。"
STOP_LINE = "连续 {n} 个回合没有任何工具调用（只有文字），结束本遍，交由自动重试的新会话。"


def note(streak: int, *, suggest: str = "", force_after: int = FORCE_AFTER) -> str:
    """连续零工具回合够多了 → 返回一句"必须动手"的硬指令；否则空串。"""
    try:
        n = int(streak or 0)
    except (TypeError, ValueError):
        n = 0
    if n < int(force_after or FORCE_AFTER):
        return ""
    text = str(suggest or "").strip()
    if text:
        return FORCE_LINE_WITH_SUGGEST.format(n=n, suggest=text)
    return FORCE_LINE.format(n=n)


def should_stop(streak: int, *, elapsed_sec: float, min_hunt_sec: float,
                goal_reached: bool = False, env_closed: bool = False,
                stop_after: int = STOP_AFTER) -> bool:
    """连续零工具回合够多、且已过最短猎面 → 结束本遍。

    最短猎面这道闸是既有纪律：评测开局十几秒就关容器会白丢分。没有它，
    一个慢模型连着几个"想一想"就会被判死。
    """
    try:
        n = int(streak or 0)
    except (TypeError, ValueError):
        n = 0
    if n < int(stop_after or STOP_AFTER):
        return False
    if goal_reached or env_closed:
        return True
    try:
        if float(elapsed_sec or 0) < float(min_hunt_sec or 0):
            return False
    except (TypeError, ValueError):
        return False
    return True


__all__ = ["FORCE_AFTER", "STOP_AFTER", "note", "should_stop"]
