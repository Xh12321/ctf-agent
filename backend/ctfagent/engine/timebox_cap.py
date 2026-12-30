"""时间盒的"硬闸"：超支到 150% 之后，这一回合只再给 1 次**动作**（全量，不只两类）。

## 为什么（与具体题目无关）

`timebox.render()` 早就在简报里说"超支了：只允许一击收口或换题"，但那是**一行字**。
实测（hideonbush1）：17 个会话的时间盒 ≥100%、全场均值 279% —— 提示一路都在，
动作一路照发。原因很朴素：文字约束没有代价，模型会继续"再试一发"。

这里补的是一条**会真的挡住第二发**的闸，并且只在 `stage == "over"`（≥150%）时生效。

一开始只挡 `run_cmd` / `http_request` 两类；2026-12-31 扩到"所有会真正动目标/花预算的动作"
（见 `GATED_TOOLS`）—— 因为 `delegate`（开工人）和 `sweep_host`/`lan_sweep` 这类在超支状态下
比再发一条 curl 更贵，却原来完全不受限：

- 本回合第 1 次动作照常放行（收口往往就需要那一发）；
- 第 2 次起直接返回错误文本，指路"写结论/写证据/交旗"，**不占用模型再猜一次的机会**；
- `write_file` / `edit_file` / `coverage_mark` / `report_flag` / `submit_methods`
  等记账、交旗、写结论的动作**永不挡** ——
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

# 会真正花预算/动目标的动作：超支后这些合起来每回合只给 ACTIONS_PER_TURN 次。
# 收口往往只需要一发，所以留 1 次；而 `delegate`/`recon`/`sweep_host` 这类
# 一次就派出工人或扫一片网段，比再发一条 curl 贵得多 —— 原来它们完全不受限。
GATED_TOOLS = (
    "run_cmd", "http_request", "entry_probe", "interactive_session",
    "delegate", "sweep_host", "lan_sweep", "fscan_run",
    "payload_probe", "sensitive_api_probe", "oob_session",
    "channel_request", "relay_http",
)

# 永不挡（也不吃额度）：记账、读盘、交旗、写结论。挡了它们等于把收尾本身挡掉。
# `submit_methods` 也在这里：它写的是方法卡（已经核过的打法），属于收尾，不是动作。
FREE_TOOLS = (
    "read_file", "write_file", "edit_file", "coverage_mark", "note_scan_coverage",
    "report_flag", "report_finding", "report_shell", "report_pivot_capability",
    "add_node", "add_edge", "note", "resolve_intent", "propose_intents",
    "intel_read", "intel_share", "kb_search", "vuln_search", "search_intent_log",
    "write_handoff", "submit_methods", "mark_honeypot", "lease_workspace",
    "request_hint",
)

_COUNT: dict[tuple[str, str], int] = {}
# 被挡回去的次数（按 run 累计）：这是**唯一**能数出"超支后一直在撞闸"的地方 ——
# 被挡的调用不落 tool_result（没干活就不该进证据），所以不记就完全看不见。
_BLOCKED: dict[tuple[str, str], int] = {}
_LOCK = threading.Lock()


def reset() -> None:
    with _LOCK:
        _COUNT.clear()
        _BLOCKED.clear()


def blocked(project_id, run_id) -> int:
    """这一路（project+run）被这道闸挡回去过几次。"""
    key = (str(project_id or ""), str(run_id or ""))
    with _LOCK:
        return int(_BLOCKED.get(key, 0) or 0)


def reset_turn(project_id: str, run_id: str) -> None:
    """新回合开始：把**这一路**的动作计数清掉（别的 project/run 不动）。

    没有这一步，"每回合 1 次"会退化成"整跑 1 次"——2026-12-31 的本地 e2e 就是这样暴露的：
    回拨到 over 阶段后，entry_probe 连发 25 次全被挡（第一次是上一回合用掉的），
    而正确行为是每个回合开头都重新给 1 次。
    """
    with _LOCK:
        _COUNT.pop((str(project_id or ""), str(run_id or "")), None)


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
    with _LOCK:
        _BLOCKED[key] = _BLOCKED.get(key, 0) + 1
    return (
        f"⏱ 时间盒已超支（≥150%）：本回合的动作预算只有 {ACTIONS_PER_TURN} 次，已经用完。"
        "现在只剩收尾：把这一回合已经拿到的可复核事实写进 FINDINGS/evidence，"
        "有旗就交，没有就写清这条死路与恢复步骤；不要再发命令、不要换题面。"
        "下一次要不要继续，由下一回合重新决定。"
    )


def stats() -> dict:
    with _LOCK:
        return {f"{pid}#{rid}": n for (pid, rid), n in _COUNT.items() if n}


def blocked_stats() -> dict:
    with _LOCK:
        return {f"{pid}#{rid}": n for (pid, rid), n in _BLOCKED.items() if n}


__all__ = ["CAP_AT_STAGE", "ACTIONS_PER_TURN", "GATED_TOOLS", "FREE_TOOLS",
           "stage_of", "check", "stats", "blocked_stats", "blocked", "reset",
           "reset_turn"]
