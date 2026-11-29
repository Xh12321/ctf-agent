"""Critic —— 专门证伪当前假设的角色（2026-11-18 新增，P24-2）。

## 动机（对标 CTFExplorer 的 critic-based trajectory correction）

CTFExplorer 的多 Agent 设计里有三样东西本仓没有：

1. **Agentic Reflection**（50%/80% 预算时自省）
2. **Critic 介入**（连续 3 个 Agent 没找到旗后，一个 LLM Critic 介入
   引导 Agent 换方向）
3. **Dead-End 早停**（连续若干次无 medium 以上发现就把入口点判死）

本仓的御主（supervisor）职责是**规划下一轮打什么**（diagnosis / next_plan /
must_intents / prefer / defer / ban），它不负责**证伪**。于是有一种失败
本仓抓不住：**御主连续给出一个根本走不通的方案，从者照做，每轮都"有进展"
（节点在涨）但方向是错的**。

Critic 补的就是这个洞：它**只证伪，不规划**。

## 与御主的分工（关键，不能混）

| | 御主（supervisor） | Critic |
|---|---|---|
| 问题 | 「下一轮打什么」 | 「你现在这条路为什么是死的」 |
| 输出 | 方案 / 偏好 / 禁令 | 证伪结论 / 重复检测 / 未覆盖面 |
| 有工具吗 | 无（tools=False） | **无**（tools=False） |
| 写攻击图吗 | 不写 | **不写** |
| 触发 | 每轮按节奏 | **连续多轮无高质量进展时** |

**Critic 绝不写攻击图**：它是旁路的怀疑者，它的猜测不能变成节点 ——
否则「我们在重复已否证方向」这个判断本身就会污染局面。

## 输出契约

Critic 返回 JSON：

```json
{
  "verdict": "dead_end" | "salvageable" | "on_track",
  "repeated": ["已经在做第 N 次的同类动作"],
  "unexplored": ["还没打的正交面"],
  "reason": "为什么",
  "steer": "给下一轮的一句具体纠偏（可直接注入回合指令）"
}
```

`steer` 是唯一会被**注入下一轮**的字段 —— Critic 的价值不在于说，
而在于让下一轮换打法。

## 边界

- **不替代御主**：Critic 只给"不要重复 / 换个面"，具体方案仍由御主出。
- **不做判决**：Critic 说"这条路不work"不等于关闭 Intent —— 关 Intent
  仍走 `resolve_intent`（有失败指纹、有审计）。
- **不重启环境**：只是换思路，不动容器。
- **可关闭**：设置项 `critic_enabled`（默认开）。
"""
from __future__ import annotations

import asyncio
import json
import re

# Critic 的系统提示：强调「证伪」而非「规划」，且必须给具体可执行的 steer
CRITIC_SYSTEM = """你是一个渗透战役的**批评者（Critic）**。你的唯一职责是**证伪**：\
判断当前的打法是不是一条走不通的路。

你不是指挥官。指挥官（御主）负责决定「下一轮打什么」，你不要给方案；
你只回答一个问题：**现在这条假设为什么可能是错的，以及还剩哪些没碰过的面。**

你会看到：攻击图快照（节点/边/发现）、已确认事实、已否证方向、开放意图、
以及最近几轮的动作摘要。

请严格输出一个 JSON 对象（不要 markdown 代码块、不要多余解释）：
{
  "verdict": "dead_end" | "salvageable" | "on_track",
  "repeated": ["你正在重复的同类动作（每条一句话）"],
  "unexplored": ["还没碰过但可能有价值的正交攻击面（每条一句话）"],
  "reason": "两到三句：为什么判断是这样，依据图上的哪些具体事实",
  "steer": "给下一轮的一句**具体**纠偏，必须是可执行的（例如『不要再换 payload 变体，\
改去测 X』），不要写『换个方向试试』这种空话"
}

判定标准：
- dead_end：当前假设已被图上的证据否证，或连续多轮在同一形态上原地打转；
- salvageable：方向没全错，但具体打法有问题（例如卡在编码变体、卡在工具选型）；
- on_track：方向合理，只是需要继续。

纪律：
1. **只根据给定的事实判断**，不要编造图上没有的节点或响应；
2. 图上标了 REJECTED / 已否证 的方向，**绝不能**建议再试；
3. `steer` 必须落在「换攻击面 / 换观测通道 / 换判定入口」这类**正交**动作上，
   不能是「再试一次别的 payload」这种同假设变体；
4. 如果确实没有更好的面，就说 `on_track` 并给一句「继续当前方向」的 steer。\
不要为了显得有产出而硬造 unexplored。"""


def critic_enabled(cfg: dict | None) -> bool:
    """Critic 是否启用（默认开；显式 false 才关）。"""
    try:
        v = (cfg or {}).get("critic_enabled", True)
    except Exception:
        return True
    if isinstance(v, str):
        return str(v).strip().lower() not in ("0", "false", "off", "no", "disabled")
    return bool(v)


def _clip(text: str, n: int) -> str:
    return " ".join(str(text or "").split())[:n]


def build_critic_prompt(
    *,
    graph: dict | None,
    open_intents: list[dict] | None = None,
    ledger: str = "",
    last_turn_summary: str = "",
    stall_rounds: int = 0,
    no_progress: int = 0,
    stall_class: str = "",
) -> str:
    """组装给 Critic 的输入（纯事实，不喂流水噪音）。"""
    parts: list[str] = []

    parts.append("## 攻击图快照")
    nodes = (graph or {}).get("nodes") or []
    edges = (graph or {}).get("edges") or []
    findings = (graph or {}).get("findings") or []
    if nodes:
        for n in nodes[:60]:
            t = str(n.get("title") or n.get("key") or "")
            ty = str(n.get("type") or "")
            sev = str(n.get("severity") or "")
            tags = ",".join(str(x) for x in (n.get("tags") or [])[:6])
            parts.append(f"- [{ty}/{sev}] {t}" + (f" ({tags})" if tags else ""))
    else:
        parts.append("- （图上还没有节点）")
    if edges:
        parts.append("\n## 边")
        for e in edges[:40]:
            parts.append(
                f"- {e.get('from')} --{e.get('relation')}--> {e.get('to')}"
            )
    if findings:
        parts.append("\n## 已入库发现")
        for f in findings[:20]:
            parts.append(
                f"- [{f.get('severity')}] {f.get('title')} ({f.get('category')})"
                f" 状态={f.get('verification_status')}"
            )

    if open_intents:
        parts.append("\n## 当前开放的 Intent（正在打的假设）")
        for it in open_intents[:12]:
            parts.append(
                f"- {it.get('id')} | {it.get('strategy_key')} | {it.get('description')}"
                f" | 尝试次数={it.get('attempt_count')}"
                f" | 状态={it.get('status')}"
            )

    if ledger:
        parts.append("\n## 共享事实台账（CONFIRMED / REJECTED / ENV）")
        parts.append(_clip(ledger, 3000))

    parts.append("\n## 卡住状况")
    parts.append(
        f"- 连续无高质量进展轮数：{int(no_progress or 0)}"
        f"；判定类别：{stall_class or 'none'}"
        f"；空转方案数：{int(stall_rounds or 0)}"
    )
    if last_turn_summary:
        parts.append("\n## 最近一轮动作摘要")
        parts.append(_clip(last_turn_summary, 2000))

    parts.append(
        "\n请只输出 JSON（verdict / repeated / unexplored / reason / steer）。"
    )
    return "\n".join(parts)


_JSON_RE = re.compile(r"\{.*\}", re.S)


def parse_critic_reply(text: str) -> dict:
    """解析 Critic 的 JSON 回复；解析失败返回保守默认值（不编造）。"""
    out = {
        "verdict": "on_track",
        "repeated": [],
        "unexplored": [],
        "reason": "",
        "steer": "",
    }
    raw = str(text or "").strip()
    if not raw:
        return out
    blob = None
    try:
        blob = json.loads(raw)
    except Exception:
        m = _JSON_RE.search(raw)
        if m:
            try:
                blob = json.loads(m.group(0))
            except Exception:
                blob = None
    if not isinstance(blob, dict):
        return out
    v = str(blob.get("verdict") or "").strip().lower()
    if v in ("dead_end", "salvageable", "on_track"):
        out["verdict"] = v
    for key in ("repeated", "unexplored"):
        vals = blob.get(key)
        if isinstance(vals, list):
            out[key] = [_clip(str(x), 200) for x in vals if str(x).strip()][:6]
        elif isinstance(vals, str) and vals.strip():
            out[key] = [_clip(vals, 200)]
    out["reason"] = _clip(str(blob.get("reason") or ""), 600)
    out["steer"] = _clip(str(blob.get("steer") or ""), 400)
    return out


# 独立停滞信号的阈值（2026-11-19 P27）
# 这两个信号与"本地是否在忙"无关，专门用来抓「在错误方向上勤奋」。
DEFERRED_SIGNAL = 6        # 被御主搁置的意图数 ≥ 此值 → 方向可能已经打空
REPEAT_FAIL_SIGNAL = 3     # 同一 strategy 族的失败次数 ≥ 此值 → 同一假设反复死


def direction_stall_signals(
    intents: list[dict] | None,
    *,
    deferred_threshold: int = DEFERRED_SIGNAL,
    repeat_threshold: int = REPEAT_FAIL_SIGNAL,
) -> dict:
    """从意图表算「方向性停滞」信号（与本地忙不忙无关）。

    ## 为什么需要它（P27，本场 tsecbench 实测）

    Critic 原触发口径是 `no_progress` / `idle_plans`，但这两个计数会被
    **本地长计算**重置（`workspace_has_fresh_artifact` / `local_progress`）。
    结果是：agent 在**错误方向上勤奋地**构造一小时 payload，每次本地写文件
    都算"有进展"，Critic 永远不会被请 —— 本场 g-02 正是如此
    （deferred 14 条、同一 strategy 反复失败，Critic 却一次没触发）。

    **原则：本地忙 ≠ 方向对。** 这里给两个不依赖"忙不忙"的信号：

    1. `deferred`：御主把大量意图标成「先搁置」= 它在收缩战线，
       通常意味着可打的方向被消耗掉了；
    2. `repeat_fail`：同一 strategy 族反复失败 = 同一个假设反复死，
       而"再换一个 payload 变体"仍属同一假设（违反「两个假设规则」）。

    返回 `{"deferred": n, "repeat_fail": 次数最多的族, "max_repeat": n,
    "stalled": bool, "why": "..."}`。
    """
    out = {"deferred": 0, "repeat_fail": "", "max_repeat": 0,
           "stalled": False, "why": ""}
    rows = [i for i in (intents or []) if isinstance(i, dict)]
    if not rows:
        return out
    deferred = 0
    fam: dict[str, int] = {}
    for it in rows:
        status = str(it.get("status") or "").lower()
        if status == "deferred":
            deferred += 1
        # 只统计「失败过」的：disproved 或带失败指纹的
        failed = status in ("disproved", "failed", "abandoned", "closed") or bool(
            str(it.get("failure_fingerprint") or "").strip()
        )
        if not failed:
            continue
        sk = str(it.get("strategy_key") or "")
        # 按战术族聚合（`src::tactic` 取 tactic；没有则整串）
        tactic = sk.rsplit("::", 1)[-1] if "::" in sk else sk
        tactic = tactic.strip().lower()
        if tactic:
            fam[tactic] = fam.get(tactic, 0) + 1
    out["deferred"] = deferred
    if fam:
        top, cnt = max(fam.items(), key=lambda kv: kv[1])
        out["repeat_fail"] = top
        out["max_repeat"] = cnt
    reasons = []
    try:
        dth = int(deferred_threshold or 0)
    except (TypeError, ValueError):
        dth = 0
    try:
        rth = int(repeat_threshold or 0)
    except (TypeError, ValueError):
        rth = 0
    if dth > 0 and deferred >= dth:
        reasons.append(f"deferred {deferred} 条（≥{dth}）")
    if rth > 0 and out["max_repeat"] >= rth:
        reasons.append(f"战术族 `{out['repeat_fail']}` 已失败 {out['max_repeat']} 次（≥{rth}）")
    out["stalled"] = bool(reasons)
    out["why"] = "；".join(reasons)
    return out


def critic_due(
    *,
    no_progress: int = 0,
    idle_plans: int = 0,
    stall_limit: int = 0,
    critic_limit: int = 3,
    already_ran: int = 0,
    deferred: int = 0,
    max_repeat_fail: int = 0,
) -> bool:
    """是否该请 Critic 介入。

    触发口径（对齐 CTFExplorer 的「连续 3 个 Agent 没找到旗后 Critic 介入」）：
    - 连续 `no_progress` 轮无高质量进展 ≥ `critic_limit` → 该请；
    - 或图空转方案数 ≥ `critic_limit`（御主连续给空方案）→ 该请；
    - **或方向性停滞**（P27 新增，见 `direction_stall_signals`）：
      `deferred` / `max_repeat_fail` 达独立阈值 → 该请。
      这两个信号**不看"本地忙不忙"**，专门抓「在错误方向上勤奋」；
    - 已经在最后一档模型上不再重复请（避免每轮都烧一次无工具查询）；
    - `critic_limit<=0` → 关闭。

    注意：**这不等于暂停**。Critic 介入后如果给出 steer，下一轮会带着
    纠偏继续打；只有升级也用尽才暂停（P24-1）。
    """
    try:
        lim = int(critic_limit or 0)
    except (TypeError, ValueError):
        lim = 0
    if lim <= 0:
        return False
    try:
        ran = int(already_ran or 0)
    except (TypeError, ValueError):
        ran = 0
    if ran >= 2:
        # 一场里最多请 2 次 Critic：再多只是重复质疑，收益递减且烧预算
        return False
    try:
        np_ = int(no_progress or 0)
    except (TypeError, ValueError):
        np_ = 0
    try:
        ip = int(idle_plans or 0)
    except (TypeError, ValueError):
        ip = 0
    if np_ >= lim or ip >= lim:
        return True
    # P27：方向性停滞（与本地忙不忙无关）
    try:
        df = int(deferred or 0)
    except (TypeError, ValueError):
        df = 0
    try:
        rf = int(max_repeat_fail or 0)
    except (TypeError, ValueError):
        rf = 0
    if DEFERRED_SIGNAL > 0 and df >= DEFERRED_SIGNAL:
        return True
    if REPEAT_FAIL_SIGNAL > 0 and rf >= REPEAT_FAIL_SIGNAL:
        return True
    return False


async def consult_critic(
    prompt: str,
    *,
    timeout: float | None = None,
    project_id: str = "",
) -> dict:
    """一次性、无工具的 Critic 查询，返回解析后的结论。

    失败/超时/解析不了 → 返回空 verdict（不阻塞主流程）。
    **Critic 无工具**（tools=False），它的猜测绝不会写进攻击图。
    """
    from ..config import settings
    from ..agents.pi_runtime import query_text, role_model

    wait = float(timeout if timeout is not None else getattr(settings, "critic_timeout_sec", 90) or 90)
    inner = max(5.0, min(wait, 90.0))
    try:
        model = role_model(getattr(settings, "critic_model", None))
    except Exception:
        model = ""
    try:
        blob = await query_text(
            system_prompt=CRITIC_SYSTEM,
            user_prompt=prompt,
            cwd=str(settings.data_dir),
            timeout=inner,
            tools=False,
            model=model,
            role="critic",
            project_id=project_id or "",
        )
    except asyncio.CancelledError:
        raise
    except Exception:
        return {"verdict": "on_track", "repeated": [], "unexplored": [], "reason": "", "steer": ""}
    if not blob:
        return {"verdict": "on_track", "repeated": [], "unexplored": [], "reason": "", "steer": ""}
    return parse_critic_reply(blob)


def critic_steer_block(critic: dict | None) -> str:
    """把 Critic 结论渲染成可注入回合指令的文本（空 → 空串）。"""
    if not critic:
        return ""
    verdict = str(critic.get("verdict") or "")
    if verdict == "on_track" and not critic.get("steer"):
        return ""
    lines: list[str] = []
    if verdict == "dead_end":
        lines.append("**批评者判定：当前方向是死路（dead_end）。**")
    elif verdict == "salvageable":
        lines.append("**批评者判定：方向没全错，但具体打法有问题（salvageable）。**")
    rep = [x for x in (critic.get("repeated") or []) if x]
    if rep:
        lines.append("正在重复的同类动作：")
        for x in rep[:4]:
            lines.append(f"- {x}")
    un = [x for x in (critic.get("unexplored") or []) if x]
    if un:
        lines.append("尚未碰过的正交面：")
        for x in un[:4]:
            lines.append(f"- {x}")
    if critic.get("reason"):
        lines.append(f"依据：{critic['reason']}")
    if critic.get("steer"):
        lines.append(f"**本轮纠偏（必须执行）：{critic['steer']}**")
    if not lines:
        return ""
    return (
        "\n## 批评者（Critic）复核意见 —— 只证伪不规划\n"
        + "\n".join(lines)
        + "\n注意：批评者没有写图，以上结论仅供参考；"
          "若与图上已确认的事实冲突，以图为准。\n"
    )
