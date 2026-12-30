"""谁先拿槽：按**累计等待**（饿度）排，不按"最近一次被标成 queued 的时刻"。

## 为什么（与具体题目无关）

调度原来是纯 FIFO：谁 `queued_at` 早谁先拿槽。问题是 `queued_at` 每次状态迁移都会重置 ——
一道题跑到一半被判定僵尸（`status=running` 但没有句柄），救援把它改回排队时，它带着
**全新的排队时刻**回到队尾，排在所有刚导入的题后面。

真平台那轮读到的就是这条：一道题 **14 分钟后再没回合**，而它比队里任何一道都早。
救活 ≠ 拿到槽。

## 做法：饿度 = 累计等待 + 本轮等待

- `waited_total`：离开排队状态时把这一段等待累加进去（只增不减）；
- `first_queued_at`：本轮排队从什么时候开始（进队时盖戳，离开时清零）；
- 排队的先后 = `waited_total + (now - first_queued_at)` 从大到小。

于是：**反复排队但始终没拿到槽的题，饿度一直涨**，迟早压过刚进队的题；
而真跑过一轮的题不会永久插队（它只累计自己真的在排队的时间）。
这就是"给槽/让槽"里最小的一块：不改并发上限，只改"下一个叫谁"。

## 没做的事

- 不做权重/优先级/插队（要就改配置，别写在代码里）；
- 不改 `starve_guard`（它负责报告饿了多久，排序在调度这边）；
- 不改并发上限本身（`ctf_sem` / `redteam_sem`）。
"""
from __future__ import annotations


def _num(v: object) -> float | None:
    if v is None or isinstance(v, bool):
        return None
    try:
        return float(v)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None


def hunger(row: dict | None, now: float) -> float:
    """饿度：越大越该先拿槽。没有时间戳的按 0 处理（不制造"等了很久"的假象）。"""
    r = row if isinstance(row, dict) else {}
    total = _num(r.get("waited_total")) or 0.0
    stamp = _num(r.get("first_queued_at"))
    if stamp is None:
        stamp = _num(r.get("queued_at"))          # 老库没有 first_queued_at 时退回原口径
    if stamp is None:
        return total
    try:
        waited_now = max(0.0, float(now) - stamp)
    except (TypeError, ValueError):
        waited_now = 0.0
    return total + waited_now


def wait_since(row: dict | None) -> float:
    """这一轮从什么时候开始等（给"等了多久"这类展示用）。"""
    r = row if isinstance(row, dict) else {}
    for key in ("first_queued_at", "queued_at", "updated_at"):
        val = _num(r.get(key))
        if val is not None:
            return val
    return float("inf")


def pick_next(rows: list[dict] | None, *, now: float = 0.0, prefer: str | None = None) -> str:
    """挑下一个拿到槽的项目 id；空队返回空串。

    `now` 用于把"本轮已等多久"算进饿度；不传时只按累计等待（对老数据等价于 FIFO）。
    `prefer` 是"就是我"的判定：只有它真排第一才返回它。
    """
    cands = []
    for r in rows or []:
        if not isinstance(r, dict):
            continue
        pid = str(r.get("id") or "").strip()
        if not pid:
            continue
        # 饿度大的在前；同饿度按本轮开始早的在前（稳定，便于复现）
        cands.append((-hunger(r, now), wait_since(r), pid))
    if not cands:
        return ""
    cands.sort()
    head = cands[0][2]
    if prefer:
        return str(prefer) if head == str(prefer) else head
    return head


__all__ = ["hunger", "wait_since", "pick_next"]
