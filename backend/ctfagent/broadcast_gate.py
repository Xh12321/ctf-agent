"""广播减税：同一份现场不重复投，只投"这一回合新增的"。

## 为什么（T-Vuls 2026-12-08，96 份 self-log）

F12 那一笔账：**18 份收口表 + 3 份监督简报 + 2 份图快照 = 0 次动作、121,390 输出 token（7%）**。
这些会话不是被打不动，而是**整场只读了一份（或几份）已经读过的现场**：黑板投影每回合重投一次，
内容一模一样；研究卡 7 次 `submit_methods` 一条没进卡（引文对不上工具返回，被整条退回）。

两件事的共同形状是「广播没有增量概念」：

1. 同一份投影反复投 → 每次几 KB 的输入与几秒的推理，0 动作；
2. 卡片因为一个可降级的字段（`verified`）被**整条**退回 → 研究白做。

## 口径

- `gate(key, text)`：**同一个 key**（同一个 agent/会话）见过同一份文本的同一个摘要，就只回一行指针；
  文本变了就照常整份投。跨 agent 从不共享"已读"状态 —— 新工人永远拿到完整现场。
- `MAX_PER_ROUND`：同一回合里最多投 1 份"大块"广播（投影/收口表/图快照），超出的排队到下一回合。
- 指针行本身很短，且明确写着"看上一回合"，避免模型以为现场空了。
- 「推翻/作废」类的行（`SUPERSEDED`/`已被证伪`/`DEADEND`）**永远直接放行**：
  减税不能减掉"某条结论已经不作数了"这种必须立刻知道的信息。
"""
from __future__ import annotations

import hashlib
import re
from typing import Any

MAX_PER_ROUND = 1
POINTER_MAX = 200

# 必须立刻看到的内容：作废/推翻/死路。这些行不看"已读"直接放行。
_URGENT = re.compile(
    r"SUPERSEDED|已被证伪|作废|推翻了|DEADEND|已退掉|supersede|不可行|已失效", re.I)


def digest(text: object) -> str:
    """投影摘要：只看内容，不看空白差异。"""
    body = re.sub(r"\s+", " ", str(text or "")).strip()
    return hashlib.sha1(body.encode("utf-8", "replace")).hexdigest()[:12]


def _key_of(key: Any) -> str:
    return str(key or "")


class Gate:
    """按 key 记住"投过哪一份"，只放行新内容。"""

    def __init__(self, max_per_round: int = MAX_PER_ROUND) -> None:
        self.max_per_round = max(1, int(max_per_round))
        self._seen: dict[str, str] = {}
        self._round: dict[str, int] = {}
        self.stats = {"full": 0, "pointer": 0, "queued": 0}

    def reset_round(self) -> None:
        self._round.clear()

    def gate(self, key: Any, text: object, *, round_no: int | None = None,
             label: str = "共享现场") -> str:
        """返回该投的文本：全新 → 原文；已投过 → 一行指针；本回合超额 → 空串 + 排队提示。"""
        body = str(text or "")
        if not body.strip():
            return ""
        k = _key_of(key)
        mark = digest(body)
        if self._seen.get(k) == mark:
            self.stats["pointer"] += 1
            return (f"（{label}与上一回合相同，未重复投递；需要时用 `cat BRIEF.md` 或 board 工具回看，"
                    f"摘要={mark}）")[:POINTER_MAX]
        if round_no is not None:
            rk = f"{k}#{round_no}"
            if self._round.get(rk, 0) >= self.max_per_round:
                self.stats["queued"] += 1
                # 超额时仍然放行"作废/推翻"这几行：减税不能减掉它
                urgent = [ln for ln in body.splitlines() if _URGENT.search(ln)]
                if urgent:
                    return "\n".join([f"（{label}：本回合大块广播已用尽，只投其中必须立刻知道的行）",
                                      *urgent[:6]])
                return ""
            self._round[rk] = self._round.get(rk, 0) + 1
        self._seen[k] = mark
        self.stats["full"] += 1
        return body

    def forget(self, key: Any) -> None:
        self._seen.pop(_key_of(key), None)


_DEFAULT = Gate()


def gate(key: Any, text: object, *, round_no: int | None = None,
         label: str = "共享现场") -> str:
    """进程级默认闸（运行时用的就是这个）。"""
    return _DEFAULT.gate(key, text, round_no=round_no, label=label)


def stats() -> dict:
    return dict(_DEFAULT.stats)


def _selftest() -> int:  # pragma: no cover - CLI 用
    g = Gate()
    a = "## 已确认事实\n- .144:80 是 PHP 8.1 站\n"
    assert g.gate("s1", a) == a
    assert "未重复投递" in g.gate("s1", a)
    assert g.gate("s1", a + "- 新增：/download 返回 zip\n") != a
    assert g.gate("s2", a) == a                       # 别的会话照样拿全文
    g2 = Gate(max_per_round=1)
    assert g2.gate("s", "一", round_no=1)
    assert g2.gate("s", "二", round_no=1) == ""       # 同回合第 2 份大块广播让路
    urgent = "SUPERSEDED: 旧的 foothold 作废\n"
    assert "作废" in g2.gate("s", urgent, round_no=1)
    return 0


__all__ = ["Gate", "digest", "gate", "stats", "MAX_PER_ROUND", "_selftest"]
