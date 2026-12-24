"""M4 观察者：旁路监督，读轨迹判「是不是在原地打转」（2026-12-11）。

## 出处与分工

BreachWeave（黑客松 613 队冠军）的 `Manager / Solver / **Observer**`：
Observer 不替 Solver 解题，只做一件事——**持续看最近几轮执行轨迹，
发现明显低效或偏移时轻量纠偏**。它自己列的问题清单几乎是逐字命中我们：
「执行路径逐渐偏移 / 状态累积后变混杂 / 阶段性停顿时过早结束 / 上下文越来越重」。

我们已有的两层都不到这一层：

| 层 | 回答的问题 | 我们原来有没有 |
|---|---|---|
| `antispin` / `stoploss` | 命令重复了吗、失败同类了吗（规则） | 有 |
| `supervisor` | 下一步打哪（会诊，360s 超时、要抢 pi 槽） | 有 |
| **观察者** | **刚才那几步是不是在打转/偏移（读轨迹）** | **没有** |

## 三条纪律（都来自踩坑）

1. **默认只警告，不打断**：CHYing 原话「正在接近成功的探索被强行打断」；
   连续命中 `observer_interrupt_after` 次才建议打断。
2. **不让它碰图/不让它写 finding**：只给「一句话建议」，`tools=False`，
   与 Critic 同样的只读约束。
3. **规则先筛一遍再请模型**：`should_observe()` 不成立就直接跳过，
   否则每回合都请一次模型，成本会盖过收益。
"""
from __future__ import annotations

import json
import re

OBSERVER_SYSTEM = """你是旁路观察者（observer），只看轨迹、不解题。

你唯一的任务是判断：**这名 agent 刚才这几步是不是在原地打转或跑偏了**。
你不给 payload、不给命令、不猜漏洞，也不要求它换题。

判据（只看轨迹，不要脑补）：
- loop：同一目标/同一路径反复试，只是换参数；
- drift：做的事和题目面（入口/技术栈）越来越无关，或在追已经排除的方向；
- stuck：连续失败却没有任何新信息（没有新路径、新响应、新凭据）；
- ok：有进展、或在合理探索。**证据不足一律判 ok**。

只输出 JSON，不要解释、不要 markdown：
{"verdict":"ok|loop|drift|stuck","advice":"≤60字，一句话，指向换维度"}
没有问题时 advice 留空字符串。
"""

_ALLOWED = ("ok", "loop", "drift", "stuck")
_JSON_RE = re.compile(r"\{[^{}]*\}", re.S)


def should_observe(
    trace: list | None, *, min_results: int = 6,
    min_kinds: int = 2, min_repeat: int = 3,
) -> bool:
    """规则前置闸：值得请一次模型吗？

    只看两件事（都是便宜的）：
    - 轨迹够长（少于 min_results 条结果没有判断价值）；
    - 有点"打转"的苗头：失败关键词 ≥2 次，或同一「工具+路径」签名 ≥3 次。
    没有苗头就不请模型 —— 观察者的成本必须小于它省下的时间。
    """
    rows = [x for x in (trace or []) if isinstance(x, dict) and str(x.get("text") or "").strip()]
    if len(rows) < max(3, int(min_results)):
        return False
    try:
        from .stoploss import collect_signals
        sig = collect_signals([
            {"type": "tool_result",
             "payload": {"tool": x.get("tool"), "stdout_preview": x.get("text"),
                         "url": x.get("url"), "command": x.get("command")}}
            for x in rows
        ])
    except Exception:
        return False
    if sum(int(v or 0) for v in (sig.get("kinds") or {}).values()) >= max(1, int(min_kinds)):
        return True
    # D-2 + D-7（2026-12-16）：repeat_count 现在只统计**失败**签名
    # （明确成功已在 collect_signals 里被排除），所以直接判即可 ——
    # 不能再要求 kinds 非空，否则「sqlmap: not injectable」这类未分类失败
    # 的重复信号会被挡住（观察者看不见这种打转）。
    return int(sig.get("repeat_count") or 0) >= max(1, int(min_repeat))


def build_prompt(trace: list | None, *, context_line: str = "", limit: int = 8) -> str:
    """把最近轨迹压成一段给观察者的输入（每条只留一行、120 字）。"""
    rows = [x for x in (trace or []) if isinstance(x, dict)][-max(1, int(limit)):]
    lines = []
    for i, x in enumerate(rows, 1):
        head = " ".join(str(x.get("text") or "").split())[:120]
        tool = str(x.get("tool") or "?")
        target = str(x.get("url") or x.get("command") or "")[:80]
        lines.append(f"{i}. [{tool}] {target} -> {head}")
    ctx = " ".join(str(context_line or "").split())[:200]
    return (
        (f"局面：{ctx}\n" if ctx else "")
        + "最近工具调用（时间正序）：\n" + "\n".join(lines)
        + "\n\n只判断是否打转/跑偏，输出 JSON。"
    )


def parse_reply(raw: str) -> dict | None:
    """解析观察者输出；解析不了返回 None（调用方按"无结论"处理，绝不阻塞）。"""
    text = str(raw or "").strip()
    if not text:
        return None
    m = _JSON_RE.search(text)
    if not m:
        return None
    try:
        data = json.loads(m.group(0))
    except Exception:
        return None
    if not isinstance(data, dict):
        return None
    verdict = str(data.get("verdict") or "").strip().lower()
    if verdict not in _ALLOWED:
        verdict = "ok"
    advice = " ".join(str(data.get("advice") or "").split())[:120]
    if verdict == "ok":
        advice = ""
    return {"verdict": verdict, "advice": advice}


def format_note(result: dict | None, *, hits: int = 1, interrupt_after: int = 2) -> str:
    """把观察结论渲染成注入文本；ok/空结论返回空串。"""
    if not isinstance(result, dict):
        return ""
    verdict = str(result.get("verdict") or "ok")
    advice = str(result.get("advice") or "").strip()
    if verdict == "ok" or not advice:
        return ""
    label = {"loop": "原地打转", "drift": "方向偏移", "stuck": "无新信息"}.get(verdict, verdict)
    tail = ""
    if interrupt_after > 0 and int(hits or 0) >= int(interrupt_after):
        tail = "（已连续命中，下一次会被打断重排，先把当前这条线收尾。）"
    return f"【观察者｜{label}】{advice}{tail}"


async def observe(
    trace: list | None, *, context_line: str = "", project_id: str = "", timeout: float | None = None,
) -> dict | None:
    """请一次观察者。**绝不抛**：超时/解析失败都返回 None。"""
    from ..config import settings
    from .pi_runtime import role_model, query_text

    if not bool(getattr(settings, "observer_enabled", True)):
        return None
    try:
        wait = float(timeout if timeout is not None else
                     getattr(settings, "observer_timeout_sec", 20) or 20)
    except (TypeError, ValueError):
        wait = 20.0
    prompt = build_prompt(trace, context_line=context_line)
    try:
        model = role_model(getattr(settings, "observer_model", "") or None)
    except Exception:
        model = ""
    try:
        raw = await query_text(
            system_prompt=OBSERVER_SYSTEM,
            user_prompt=prompt,
            cwd="",
            timeout=max(5.0, min(wait, 60.0)),
            tools=False,
            model=model,
            role="observer",
            project_id=project_id or "",
        )
    except Exception:
        return None
    return parse_reply(raw)
