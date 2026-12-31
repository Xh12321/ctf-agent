"""多旗题的首遍墙钟预算：**只出读数，不改行为**（2026-12-31）。

## 为什么（来自真跑，不是推演）

CourseCrack（`com-2-001`，**一道题 9 面旗**）那一轮：会话 `15:02:51` 开跑，`15:09:51`
编排器广播【遍末 wrap_up｜只读收尾】「攻击阶段已经结束，不得侦察、扫描、利用、提交 flag」，
攻击窗口正好 **420 秒**；而工人们自己的回合倒计时还剩 **1714 秒**（`11208917#49`），
lead 第一轮 `15:03:32` 就收口了（`11208912#27`，原话还写着 "so workers return next round"）
——**第二轮根本没开**。3 面旗就是在这 420 秒里拿到的。

代码里本来有放宽：`flag_count >= 3` 且首遍，把 `runtime_hard_stop_sec` 抬到
`benchmark_multiflag_hard_stop_sec`（默认 1800）。但它有两条**静默失效**路径：

1. `template_clocks.runtime_hard_stop_sec` 被模板钉死 → 直接跳过放宽（`_pinned`）；
2. `benchmark_multiflag_hard_stop_sec` 被配成 0 → 放宽等于没有。

两条都不留痕：日志只写「本猎第 1 遍，墙钟硬停 7 分钟」，复盘时**看不出这是 9 面旗的题**。
所以这里加一行 `🛈 多旗预算读数：`，把"几面旗 / 拿到多少秒 / 放宽为什么没生效"写出来。

## 判据

纯函数 `plan()`：给定旗数、当前墙钟、放宽值、是否被模板钉死，算出**最终墙钟**与**原因**。
行为必须与旧代码逐字等价（读数不许改变跑法），`test_multiflag_budget.py` 里用表驱动锁住。

原因取值：

- `single`：旗数 < 3，本来就不该放宽（**不打读数**）；
- `applied`：放宽生效，墙钟被抬高；
- `pinned`：模板把这一遍的墙钟钉死了，放宽被跳过；
- `off`：放宽配置为 0；
- `already`：原墙钟已经 ≥ 放宽值（例如模板给了 3600）。
"""
from __future__ import annotations

MULTIFLAG_MIN_FLAGS = 3


def plan(*, flag_count: int, runtime_hard: int, multiflag_sec: int,
         pinned: bool) -> dict:
    """算出这一遍最终用多长的墙钟，以及为什么。**不改任何外部状态。**"""
    final = int(runtime_hard or 0)
    try:
        n = int(flag_count or 0)
    except (TypeError, ValueError):
        n = 0
    try:
        multi = int(multiflag_sec or 0)
    except (TypeError, ValueError):
        multi = 0
    if n < MULTIFLAG_MIN_FLAGS:
        return {"final": final, "multi": multi, "flags": n, "reason": "single"}
    if pinned:
        return {"final": final, "multi": multi, "flags": n, "reason": "pinned"}
    if multi <= 0:
        return {"final": final, "multi": multi, "flags": n, "reason": "off"}
    if multi > final:
        return {"final": multi, "multi": multi, "flags": n, "reason": "applied"}
    return {"final": final, "multi": multi, "flags": n, "reason": "already"}


_REASON_TXT = {
    "pinned": "**没生效**：这一遍的墙钟被模板时钟钉死（`template_clocks.runtime_hard_stop_sec`），放宽被跳过",
    "off": "**没生效**：`benchmark_multiflag_hard_stop_sec=0`（放宽被关掉）",
    "already": "没需要：原墙钟已经不比放宽值短",
}


def line(p: dict) -> str:
    """一行读数。`single`（不是多旗题）时返回空串——"没发生"不刷日志。"""
    if not p or p.get("reason") == "single":
        return ""
    flags = p.get("flags") or 0
    final = int(p.get("final") or 0)
    multi = int(p.get("multi") or 0)
    head = (f"🛈 多旗预算读数：本题 **{flags} 面旗**，第 1 遍墙钟 **{final // 60} 分钟**"
            f"（{final} 秒）")
    if p.get("reason") == "applied":
        return (head + f" —— 已按多旗放宽抬到 {multi} 秒。"
                "面多、改动面也大，收旗动作要排在每遍的前半段。")
    return (head + f"；多旗放宽 {multi} 秒 {_REASON_TXT.get(p.get('reason'), '没生效')}。"
            "按单旗时长跑多旗题，**遍末 wrap_up 会把收旗动作砍在半路**——"
            "这条读数只报账，不改时钟。")
