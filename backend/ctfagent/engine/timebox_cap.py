"""时间盒的"轻量硬闸"：超支到 150% 之后，这一回合只再给 1 次动作。

## 为什么（与具体题目无关）

`timebox.render()` 早就在简报里说"超支了：只允许一击收口或换题"，但那是**一行字**。
实测（hideonbush1）：17 个会话的时间盒 ≥100%、全场均值 279% —— 提示一路都在，
动作一路照发。原因很朴素：文字约束没有代价，模型会继续"再试一发"。

这里补的是一条**会真的挡住第二发**的闸，但只挡最贵的两类动作（`run_cmd` / `http_request`），
并且只在 `stage == "over"`（≥150%）时生效：

- 本回合第 1 次动作照常放行（收口往往就需要那一发）；
- 第 2 次起直接返回错误文本，指路"写结论/写证据/交旗"，**不占用模型再猜一次的机会**；
- `write_file` / `edit_file` / `coverage_mark` / `report_flag` 等记账与交旗动作**永不挡** ——
  否则闸会把"收尾"本身也挡住。

## 没做的事

- 不改 `timebox` 的预算公式与阶段阈值（那是"这题该花多久"，不是闸）；
- 不在 `closing` / `checkpoint` 阶段加闸（那里还该继续干活）；
- 不跨回合累计（每回合重新给 1 次）：闸的目的是"别把这一回合拖成整场"，不是"禁止下一次尝试"。
"""
from __future__ import annotations

import threading

CAP_AT_STAGE = "over"     # 只有这个阶段限流
ACTIONS_PER_TURN = 1      # 超支后每回合还允许几次动作
GATED_TOOLS = ("run_cmd", "http_request")

_COUNT: dict[tuple[str, str], int] = {}
_LOCK = threading.Lock()


def reset() -> None:
    with _LOCK:
        _COUNT.clear()


def stage_of(project, *, now: float | None = None) -> str:
    """项目当前的时间盒阶段；算不出来时返回 `within`（= 不限流）。"""
    try:
        from .. import timebox

        score, difficulty, flags = timebox.score_of(project)
        if score <= 0 and not difficulty:
            return "within"
        budget = timebox.budget_minutes(score, difficulty, flags)
        spent = timebox.elapsed_minutes(project, now=now)
        return timebox.stage(spent, budget)
    except Exception:
        return "within"


def check(tool: str, project, project_id: str, run_id: str, *,
          now: float | None = None) -> str:
    """要挡就返回一段错误文本；放行返回空串。

    只对 `GATED_TOOLS` 计数与限流 —— 其它工具一律放行，连计数都不做。
    """
    if str(tool or "") not in GATED_TOOLS:
        return ""
    if stage_of(project, now=now) != CAP_AT_STAGE:
        return ""
    key = (str(project_id or ""), str(run_id or ""))
    with _LOCK:
        _COUNT[key] = _COUNT.get(key, 0) + 1
        n = _COUNT[key]
    if n <= ACTIONS_PER_TURN:
        return ""
    return (
        f"⏱ 时间盒已超支（≥150%）：本回合的动作预算只有 {ACTIONS_PER_TURN} 次，已经用完。"
        "现在只剩收尾：把这一回合已经拿到的可复核事实写进 FINDINGS/evidence，"
        "有旗就交，没有就写清这条死路与恢复步骤；不要再发命令、不要换题面。"
        "下一次要不要继续，由下一回合重新决定。"
    )


def stats() -> dict:
    with _LOCK:
        return {f"{pid}#{rid}": n for (pid, rid), n in _COUNT.items() if n}


__all__ = ["CAP_AT_STAGE", "ACTIONS_PER_TURN", "GATED_TOOLS", "stage_of", "check", "stats", "reset"]
