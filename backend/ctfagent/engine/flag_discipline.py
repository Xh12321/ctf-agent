"""错旗纪律：同一题判错两次以后，不许再用同一个思路重算一遍。

## 为什么（与具体题目无关）

平台把"这一面判错"回执给下来时，最坏的反应不是"再想一步"，而是**再跑一遍同一个重建脚本**：
同一套假设、同一份数据、同一个错法，只是换了个文件名。2026-12 那轮有一题在平台上
**连错 8 次**才成功，日志里能看到的线索是：本地自建仿真器一通过（"185 请求精确恢复"）
就认定答案，而仿真器没建模的细节（段序、诱饵段、字符集）恰恰是判错的原因。

`flag_ledger` 已经把每次回执（accepted / duplicate / rejected / error）和"面"记下来了，
这里只做一件事：**数连续判错**，够 2 次就要求换独立判据，而不是再仿一遍。

## 口径

- 只看 `rejected`；`duplicate`（+0，值不新）和 `error`（平台/网络）都不算判错 ——
  把它们算进来会让纪律在"只是重复提交"时乱喊。
- 连续 = 最近一条 `accepted` 之后的 `rejected` 个数；一旦 `accepted` 就把账清掉。
- 只提醒，不拦 `report_flag`：平台侧仍允许提交（有时人就是要试一下）。
"""
from __future__ import annotations

MIN_REJECTED = 2

_LINE = (
    "⚠ 本题已被平台判错 {n} 次（连错，中间没有新的 accepted）。"
    "不要再跑同一个重建/仿真脚本 —— 那是同一个错法换文件名。"
    "下一次交旗前先换一个**独立判据**：长度/字符集/段序三方交叉、换一条取数路径把同一段重取一次做差分、"
    "或用另一个 oracle 复算；并在 evidence 里写清「这一面是怎么独立确认的」。"
)


def rejected_streak(project: object) -> int:
    """最近一次 accepted 之后连续被判错的次数。"""
    try:
        from .. import flag_ledger

        rows = flag_ledger.entries(project)
    except Exception:
        return 0
    n = 0
    for row in reversed(rows or []):
        verdict = str((row or {}).get("v") or "").strip().lower()
        if verdict == "accepted":
            break
        if verdict == "rejected":
            n += 1
    return n


def note(project: object, *, min_rejected: int = MIN_REJECTED) -> str:
    n = rejected_streak(project)
    if n < int(min_rejected or MIN_REJECTED):
        return ""
    return _LINE.format(n=n)


def surfaces_rejected(project: object) -> list[str]:
    """被判错过的"面"（去重，按最近顺序）—— 用来看"是不是同一面反复错"。"""
    try:
        from .. import flag_ledger

        rows = flag_ledger.entries(project)
    except Exception:
        return []
    out: list[str] = []
    for row in reversed(rows or []):
        if str((row or {}).get("v") or "").strip().lower() != "rejected":
            continue
        name = str((row or {}).get("surface") or "").strip()
        if name and name not in out:
            out.append(name)
    return out


def verdicts_observed(project: object) -> int:
    """账本里有多少条**平台回执**（accepted/duplicate/rejected/error 都算）。

    这个数字是"交旗路径通不通"的体检项：一套部署里旗都是在**平台侧**提交的
    （agent 侧从没调过 `report_flag`）时，账本永远是 0，本模块的纪律也就永远不会触发 ——
    那是接线问题，不是纪律问题。
    """
    try:
        from .. import flag_ledger

        return len(flag_ledger.entries(project))
    except Exception:
        return 0


__all__ = [
    "MIN_REJECTED", "rejected_streak", "note", "surfaces_rejected", "verdicts_observed",
]
