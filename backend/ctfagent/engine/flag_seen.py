"""观察到的候选旗：工具输出里出现过、但从没经 `report_flag` 交出去的值。

## 为什么要这个（交旗回执的第二半，2026-12-24）

`flag_ledger.reconcile()` 已经能在**平台记分牌比账本多**的时候说清「差的几面不是没拿到，
是没记账」。但它到此为止：账本补不出"是哪一面"，因为那些面根本没经过我们。

其实证据里留着一批没被用起来的数据：每个 `tool_result` 都带 `flag_hits`（`flag_hits()`
从输出里挑出来的像旗的串），它们**不在账本里**，于是对账时只在数字上打转。

这里做最小的一件事：工具输出里出现候选值时，按项目记一笔**哈希 + 来处**（不存原文、
不落盘、不写账本行）。对账时把「从没交过、账本里也没有」的那几个摆出来，说清
"差的几面很可能是这几个值，原文在 `flag_hits`/raw 文件里，先核对再交"。

## 一条实测（2026-12-24，本地 e2e）

自动交旗（`_auto_submit_flags`）会把工具输出里扫到的值**当场交上去**，回执无论是
accepted 还是 duplicate，都会在账本里留一行。于是"见过但没交"的集合通常很小 ——
这一支的价值在**交旗被挡/平台报错**的那些发（闸门判"值不在输出里"、网络 5xx、
5 秒间隔排队没走到），那时账本里什么都没有，候选值就是唯一能补的料。

不做的事：
- 不判定哪个值是对的（不替平台做判断）；
- 不写账本行（对齐数字的唯一办法是真交一次，不是补一行）；
- 不存原文（哈希就够对账；原文在证据里，需要时去读）；
- 不跨进程记忆（重启清零，和 `oob_first`/`foothold_view` 一个口径）。
"""
from __future__ import annotations

import threading
import time

_LOCK = threading.Lock()
# project -> {hash: {"where": str, "ts": float}}  —— 只留最早的来处与时间
_SEEN: dict[str, dict[str, dict]] = {}

MAX_PER_PROJECT = 64
MAX_SHOWN = 6


def _hash(value: str) -> str:
    """与 `flag_ledger.value_hash` 同一口径（对账要能直接比）。"""
    try:
        from ..flag_ledger import value_hash

        return value_hash(value)
    except Exception:
        import hashlib

        return hashlib.sha1(str(value or "").strip().encode("utf-8", "replace")).hexdigest()[:10]


def reset() -> None:
    """清空记忆（测试用）。"""
    with _LOCK:
        _SEEN.clear()


def note(project_id, hits, *, where: str = "", now: float | None = None) -> int:
    """记下这一批候选值；返回本次新增了几条。空值/异常一律忽略。"""
    pid = str(project_id or "")
    if not pid:
        return 0
    ts = float(now if now is not None else time.time())
    added = 0
    try:
        items = [str(x).strip() for x in (hits or []) if str(x or "").strip()]
    except Exception:
        return 0
    if not items:
        return 0
    with _LOCK:
        rec = _SEEN.setdefault(pid, {})
        for value in items:
            h = _hash(value)
            if not h:
                continue
            slot = rec.get(h)
            if slot is None:
                if len(rec) >= MAX_PER_PROJECT:
                    continue
                rec[h] = {"where": str(where or "")[:60], "ts": ts}
                added += 1
            elif not slot.get("where") and where:
                slot["where"] = str(where or "")[:60]
    return added


def pending(project_id, known=(), *, limit: int = MAX_SHOWN) -> list[dict]:
    """还没交过的候选值（按最早出现时间排序），`known` 是账本里已有的哈希集合。"""
    pid = str(project_id or "")
    if not pid:
        return []
    done = {str(x) for x in (known or []) if str(x or "").strip()}
    with _LOCK:
        rec = dict(_SEEN.get(pid) or {})
    rows = [{"h": h, "where": v.get("where") or "", "ts": v.get("ts") or 0.0}
            for h, v in rec.items() if h not in done]
    rows.sort(key=lambda r: r["ts"])
    return rows[: max(1, int(limit or MAX_SHOWN))]


def stats() -> dict:
    """成绩单用：每个项目记了几个候选值。"""
    with _LOCK:
        return {pid: {"count": len(rec)} for pid, rec in _SEEN.items() if rec}
