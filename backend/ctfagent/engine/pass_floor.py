"""收工读数的**下限**：这一遍是在预算的百分之几处收的（2026-12-24）。

## 为什么（与具体题目无关）

时间盒这一族现在只有**上限**：`timebox.render()` 到点讲一句、`timebox_cap` 超支到 150% 才真的挡。
两条都只管"花超了"。可 T-Vuls 那轮的病正好相反 —— **预算根本没用完就收工**：
最贵的形状是「一遍在预算的 10% 处停，下一遍回来只打两道题」。
上限闸对这种"提前放手"一句都不会说，日志里也看不出来 —— 因为**什么都没发生**。

所以这里补一条**下限读数**（不是闸）：一遍结束时，如果预算几乎没动、又不是被外部原因砍的，
就记一行 `🛈 本遍收工读数：预算只用了 N%（原因 …）`，并指明下一遍该换的是**进入方式**。

## 判据（纯函数）

- `pct = used_sec / budget_sec * 100`；`budget_sec <= 0` 或 `used_sec` 未知 → **不打**（"不知道"不等于"用得少"）；
- `goal=True`（这一遍通关了）→ **不打**；
- `pct >= LOW_PCT`（默认 25）→ 不打：预算用掉四分之一以上，属于正常消耗，不是"提前放手"；
- 原因落在 `EXTERNAL_REASONS`（墙钟硬停/轮次上限/环境到期/人手停/错旗熔断…）→ 不打：
  那些是**外部**结束的，不是放弃；把它们混进来只会让读数变成噪声。

## 不做事

- 不拦、不改流程、不改任何"该不该收工"的判断（读数不是闸，别把两件事混在一起）；
- 不猜"打不动还是没靶子"（那是模型该写的，机制只把数字摆出来）；
- 不按题目知识打标，不进 DB 新表。
"""
from __future__ import annotations

import threading

LOW_PCT = 25.0          # 预算用掉不到 1/4 就收工 → 记一笔"提前收"

# 这些原因是**外部/规则**结束的，不是"提前放手"。混进来读数就全是噪声。
EXTERNAL_REASONS = frozenset({
    "goal_reached", "runtime_cap", "turn_cap", "env_closed", "env_unreachable",
    "environment_blocked", "wrong_flag_cap", "user_stop", "shutdown", "cancelled",
    "entry_dead", "no_attachments",
})

# 原因码 → 人话（只影响措辞，不影响判据）
_REASON_TEXT = {
    "empty_rounds": "空转停的",
    "graph_idle": "图空闲停的",
    "stall": "停滞判停的",
    "runtime_review_stop": "御主审查停的",
    "run_end": "自然跑完的",
    "zero_action_stop": "只说话不动手停的",
}

# 同一项目同一遍只打一行：`pct` 会随回合往上爬，,按文本去重等于没去重
# （本地实测同一个跑几十遍各打一行，把日志刷满）。换遍就重新给一次。
_SEEN: dict[tuple[str, int], str] = {}
_LOCK = threading.Lock()


def reset() -> None:
    """清空去重记忆（测试用）。"""
    with _LOCK:
        _SEEN.clear()


def note(project_id, pass_n, text: str) -> bool:
    """这一遍的读数值不值得打：同一项目同一遍已经打过就返回 False。"""
    pid = str(project_id or "")
    if not pid or not str(text or ""):
        return False
    try:
        pn = int(pass_n or 1)
    except (TypeError, ValueError):
        pn = 1
    key = (pid, pn)
    with _LOCK:
        if key in _SEEN:
            return False
        _SEEN[key] = str(text)
    return True


def _num(value) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def pct_of(used_sec, budget_sec) -> float | None:
    """预算用了百分之几；算不出来（缺数/预算≤0）返回 None。"""
    used = _num(used_sec)
    budget = _num(budget_sec)
    if used is None or budget is None or budget <= 0:
        return None
    return max(0.0, used) * 100.0 / budget


def classify(*, used_sec, budget_sec, reason, goal: bool = False, low_pct: float = LOW_PCT) -> dict:
    """把一遍的收尾摊成判断（纯函数）：`{"pct", "early", "reason"}`。"""
    pct = pct_of(used_sec, budget_sec)
    code = str(reason or "").strip().lower()
    early = False
    if not goal and pct is not None and pct < float(low_pct) and code not in EXTERNAL_REASONS:
        early = True
    return {"pct": pct, "early": early, "reason": code}


def line(*, used_sec, budget_sec, reason, goal: bool = False, low_pct: float = LOW_PCT) -> str:
    """那一行日志（纯字符串）；不该说话时返回空串。"""
    info = classify(
        used_sec=used_sec, budget_sec=budget_sec, reason=reason,
        goal=goal, low_pct=low_pct,
    )
    if not info["early"]:
        return ""
    code = info["reason"] or "(未记原因)"
    why = _REASON_TEXT.get(info["reason"]) or ""
    head = f"🛈 本遍收工读数：预算只用了 {info['pct']:.0f}%（原因 {code}{'，' + why if why else ''}）"
    return (
        head
        + "—— 这一遍不是被预算砍的，是提前收的。下一遍要换的是**进入方式**"
        "（换入口 / 换视角 / 换维度），不是把同样的动作再排一遍。"
    )
