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
#
# 2026-12-09：阈值改为**可配置并收紧**（平台实测 pace-24：同族 access_control
# 连续失败 10 次、deferred 累积 28 条才触发停滞信号；该题 $1.75/553 次调用，
# 是同批另一题的 2 倍）。
#   settings.critic_deferred_signal   默认 4（原 6）
#   settings.critic_repeat_fail_signal 默认 2（原 3）
#
# **这两个常量名保留为兼容默认值**：旧代码/旧测试按名字取阈值时仍拿得到
# 「当前配置的默认值」，而不是被写死的历史值。
# 实际生效的阈值一律走 settings（可用显式参数覆盖）。
_LEGACY_DEFERRED_SIGNAL = 6      # 收紧前的历史值：仅作 settings 缺失时的兜底
_LEGACY_REPEAT_FAIL_SIGNAL = 3   # 收紧前的历史值：仅作 settings 缺失时的兜底


def _cfg_int(source: object, attr: str, fallback: int) -> int:
    """从 settings（或任意对象）读 int 配置项；缺失/非法 → fallback。"""
    raw = getattr(source, attr, None) if source is not None else None
    if raw is None:
        return fallback
    try:
        return int(raw)
    except (TypeError, ValueError):
        return fallback


try:                                    # pragma: no cover - 导入期容错
    from ..config import settings as _settings
except Exception:                       # pragma: no cover - 配置不可用时兜底
    _settings = None

DEFERRED_SIGNAL = _cfg_int(              # 兼容默认：被御主搁置的意图数 ≥ 此值 → 方向可能已打空
    _settings, "critic_deferred_signal", _LEGACY_DEFERRED_SIGNAL)
REPEAT_FAIL_SIGNAL = _cfg_int(           # 兼容默认：同一 strategy 族失败次数 ≥ 此值 → 同一假设反复死
    _settings, "critic_repeat_fail_signal", _LEGACY_REPEAT_FAIL_SIGNAL)


def _live_settings():
    """每次实时取 settings —— 测试/运行时替换 config.settings 也能立刻生效。"""
    try:
        from .. import config as _cfg
        return getattr(_cfg, "settings", None) or _settings
    except Exception:
        return _settings


def _signal_thresholds(
    *,
    deferred_threshold: int | None = None,
    repeat_threshold: int | None = None,
) -> tuple[int, int]:
    """取生效阈值：显式参数 > settings > 兼容常量。

    显式参数传 ``None`` 表示"没指定"，走 settings（每轮实时读，配置改了立刻生效）；
    settings 缺失/非法时回落到模块常量（保证旧调用方永远拿得到整数阈值）。
    """
    live = _live_settings()

    def _pick(explicit: int | None, attr: str, fallback: int) -> int:
        if explicit is not None:
            try:
                return int(explicit)
            except (TypeError, ValueError):
                return fallback
        return _cfg_int(live, attr, fallback)

    dth = _pick(deferred_threshold, "critic_deferred_signal", DEFERRED_SIGNAL)
    rth = _pick(repeat_threshold, "critic_repeat_fail_signal", REPEAT_FAIL_SIGNAL)
    return dth, rth


def direction_stall_signals(
    intents: list[dict] | None,
    *,
    deferred_threshold: int | None = None,
    repeat_threshold: int | None = None,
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
           "stalled": False, "why": "", "family_fails": {}}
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
    out["family_fails"] = dict(fam)
    if fam:
        top, cnt = max(fam.items(), key=lambda kv: kv[1])
        out["repeat_fail"] = top
        out["max_repeat"] = cnt
    reasons = []
    dth, rth = _signal_thresholds(
        deferred_threshold=deferred_threshold,
        repeat_threshold=repeat_threshold,
    )
    if dth > 0 and deferred >= dth:
        reasons.append(f"deferred {deferred} 条（≥{dth}）")
    if rth > 0 and out["max_repeat"] >= rth:
        reasons.append(f"战术族 `{out['repeat_fail']}` 已失败 {out['max_repeat']} 次（≥{rth}）")
    out["stalled"] = bool(reasons)
    out["why"] = "；".join(reasons)
    out["deferred_threshold"] = dth
    out["repeat_threshold"] = rth
    return out



# ---------------------------------------------------------------------------
# 战术族耗尽（2026-12-09）：把「同族反复失败」变成**持久约束**而不是一段 steer
# ---------------------------------------------------------------------------
#
# 平台实测 pace-24：同一 strategy 族（access_control）连续失败 10 次、
# deferred 累积 28 条才触发停滞信号；Critic 被请了，但结论只是一段 steer 文本
# （Critic 的 steer 是**一次性**注入，下一回合就清零），模型于是回到同族重试。
# 该题成本 $1.75/553 次调用 —— 是同批另一题的 2 倍，全是重复试错买来的。
#
# 修法：**族耗尽必须可持久化并真正约束后续**。
#   1. 判定：某族 repeat_fail 达阈值（settings.critic_repeat_fail_signal，默认 2）
#      → 记入项目级「已耗尽战术族」集合；
#   2. 落点：项目 config 的 `exhausted_families` = {族名: 失败次数}（随项目持久化）；
#   3. 注入：**每回合**的回合指令里无条件拼一条硬约束文本（不是一次性注入），
#      列出已耗尽族 + 失败次数 + 「禁止再作为主线，必须换族或换角度」；
#   4. 模型无视约束再次同族 → 措辞升级为「禁止」并列出全部已耗尽族；
#   5. 耗尽时 emit 一条含族名与失败次数的 log，便于观测。

# 项目 config 里存「已耗尽战术族」的键
EXHAUSTED_FAMILIES_KEY = "exhausted_families"
# 项目 config 里存「无视约束又被尝试」的计数键（用于措辞升级）
EXHAUSTED_VIOLATIONS_KEY = "exhausted_family_violations"


def normalize_family(name: object) -> str:
    """战术族名归一：小写 + 去空白（`src::Access_Control` → `access_control`）。"""
    raw = str(name or "").strip()
    if not raw:
        return ""
    if "::" in raw:
        raw = raw.rsplit("::", 1)[-1]
    return raw.strip().lower()


def families_to_exhaust(
    intents: list[dict] | None,
    *,
    repeat_threshold: int | None = None,
) -> dict[str, int]:
    """从意图表里挑出「已耗尽」的战术族 → {族名: 失败次数}。

    只有**同族失败次数达阈值**的族才进集合；普通族（未达阈值）绝不误伤。
    阈值默认走 settings（`critic_repeat_fail_signal`，默认 2）。
    """
    out: dict[str, int] = {}
    rows = [i for i in (intents or []) if isinstance(i, dict)]
    if not rows:
        return out
    fam: dict[str, int] = {}
    for it in rows:
        status = str(it.get("status") or "").lower()
        failed = status in ("disproved", "failed", "abandoned", "closed") or bool(
            str(it.get("failure_fingerprint") or "").strip()
        )
        if not failed:
            continue
        tactic = normalize_family(it.get("strategy_key") or "")
        if tactic:
            fam[tactic] = fam.get(tactic, 0) + 1
    if not fam:
        return out
    _, rth = _signal_thresholds(repeat_threshold=repeat_threshold)
    if rth <= 0:
        return out
    # 绝对次数下限：失败次数太少的族即使"相对阈值"到了也不判死。
    # 2026-12-09 实测：阈值 2 时 fingerprint/protocol_model/content_enum 这类
    # 正常探索阶段的族被全部判死，模型被禁止走正确路线 → 零得分。
    # "同一假设反复死"必须是**多次**同族失败（≥4 次）才成立。
    floor = max(4, int(rth))
    for name, cnt in fam.items():
        if cnt >= floor:
            out[name] = cnt
    return out


def family_fail_counts(intents: list[dict] | None) -> dict[str, int]:
    """统计各战术族的失败次数 {族: n}（无视约束度量的基准）。

    口径与 `direction_stall_signals` 一致：只算「失败过」的意图
    （disproved/failed/abandoned/closed 或带失败指纹的）。
    """
    out: dict[str, int] = {}
    for it in (intents or []):
        if not isinstance(it, dict):
            continue
        status = str(it.get("status") or "").lower()
        failed = status in ("disproved", "failed", "abandoned", "closed") or bool(
            str(it.get("failure_fingerprint") or "").strip()
        )
        if not failed:
            continue
        tactic = normalize_family(it.get("strategy_key") or "")
        if tactic:
            out[tactic] = out.get(tactic, 0) + 1
    return out


def merge_exhausted_families(
    current: dict | None,
    new: dict | None,
) -> dict[str, int]:
    """合并两个「已耗尽族」集合：取同名较大的失败次数（幂等）。"""
    out: dict[str, int] = {}
    for src in (current or {}, new or {}):
        if not isinstance(src, dict):
            continue
        for k, v in src.items():
            name = normalize_family(k)
            if not name:
                continue
            try:
                n = int(v)
            except (TypeError, ValueError):
                n = 0
            if n <= 0:
                n = 1
            if n > out.get(name, 0):
                out[name] = n
    return out


def merge_violation_counts(
    current: dict | None,
    new: dict | None,
) -> dict[str, int]:
    """合并「无视约束又被尝试」的计数：取同名较大值（幂等）。"""
    out: dict[str, int] = {}
    for src_ in (current or {}, new or {}):
        if not isinstance(src_, dict):
            continue
        for k, v in src_.items():
            name = normalize_family(k)
            if not name:
                continue
            try:
                n = int(v)
            except (TypeError, ValueError):
                n = 0
            if n > out.get(name, 0):
                out[name] = n
    return out


def exhausted_family_note(
    exhausted: dict | None,
    *,
    violations: dict | None = None,
) -> str:
    """渲染「已耗尽战术族」硬约束文本（空集合 → 空串）。

    这是**每回合常驻**的硬约束（与 Critic 的一次性 steer 不同）：
    族耗尽必须持续压制，直到项目重开。

    `violations` = {族名: 被无视约束后又尝试的次数}。
    某族被再次尝试 ≥2 次 → 措辞升级为「禁止」并列出**全部**已耗尽族；
    第一次无视 → 仍列清单，但点名"无视约束后已再次尝试 N 次"。
    """
    items: list[tuple[str, int]] = []
    for k, v in (exhausted or {}).items():
        name = normalize_family(k)
        if not name:
            continue
        try:
            n = int(v)
        except (TypeError, ValueError):
            n = 0
        items.append((name, max(n, 1)))
    if not items:
        return ""
    items.sort(key=lambda kv: (-kv[1], kv[0]))
    vio: dict[str, int] = {}
    for k, v in (violations or {}).items():
        name = normalize_family(k)
        if not name:
            continue
        try:
            vio[name] = int(v or 0)
        except (TypeError, ValueError):
            vio[name] = 0
    escalated = any(v >= 2 for v in vio.values())
    lines: list[str] = []
    if escalated:
        lines.append("## 【已耗尽战术族 · 硬约束（禁止）】")
        lines.append(
            "以下战术族已连续失败并被判定为**耗尽**，且已被无视约束后再犯；"
            "本轮及后续轮次**禁止**再作为主线："
        )
    else:
        lines.append("## 【已耗尽战术族 · 硬约束】")
        lines.append(
            "以下战术族已连续失败并被判定为**耗尽**，禁止再作为主线，必须换族或换角度："
        )
    for name, n in items:
        cnt = vio.get(name, 0)
        tail = f"（无视约束后已再次尝试 {cnt} 次）" if cnt >= 1 else ""
        lines.append(f"- {name}：已连续失败 {n} 次{tail}")
    if escalated:
        lines.append(
            "**执行要求：不得再把上述战术族当作本轮主线**"
            "（换族、换角度、换观测通道都可以）；"
            "继续在已耗尽族上重试视为无效动作。"
        )
    else:
        lines.append(
            "**执行要求：不得再把上述战术族当作本轮主线**，必须换族或换角度"
            "（换观测通道 / 换判定入口同样算换角度）。"
        )
    return "\n".join(lines) + "\n"

def family_from_strategy_key(strategy_key: object) -> str:
    """意图的 strategy_key → 战术族名（与 direction_stall_signals 同口径）。"""
    return normalize_family(strategy_key)

def critic_due(
    *,
    no_progress: int = 0,
    idle_plans: int = 0,
    stall_limit: int = 0,
    critic_limit: int = 3,
    already_ran: int = 0,
    deferred: int = 0,
    max_repeat_fail: int = 0,
    deferred_threshold: int | None = None,
    repeat_threshold: int | None = None,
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
    dth, rth = _signal_thresholds(
        deferred_threshold=deferred_threshold,
        repeat_threshold=repeat_threshold,
    )
    if dth > 0 and df >= dth:
        return True
    if rth > 0 and rf >= rth:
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


class CriticBackground:
    """Critic 的后台单在飞调用，语义对齐 loop 的 SupervisorBackground。

    回合末只 schedule，不在 worker 上等待 LLM；下一回合用 consume 非阻塞收割。
    同回合去重，旧调用在飞时绝不重复查询。等待期间若出现凭证、漏洞、立足点、
    flag 等关键新事实，则设置 review_pending；旧结果消费后可强制复核一次，
    仍受 loop 的每场最多两次限制。
    """

    def __init__(self, project_id: str, rid: str):
        self.project_id = project_id
        self.rid = rid
        self._task: asyncio.Task | None = None
        self._task_turn = 0
        self._task_facts: tuple | None = None
        self._last_facts: tuple | None = None
        self._scheduled_turns: set[int] = set()
        self._review_pending = False

    @staticmethod
    def _critical_facts(graph: dict | None, flags: int) -> tuple:
        keys: list[str] = []
        for node in (graph or {}).get("nodes") or []:
            if not isinstance(node, dict):
                continue
            if str(node.get("type") or "").lower() not in {
                "credential", "vuln", "foothold", "goal", "flag",
            }:
                continue
            key = str(node.get("key") or node.get("id") or node.get("title") or "")
            if key:
                keys.append(key)
        findings: list[str] = []
        for finding in (graph or {}).get("findings") or []:
            if not isinstance(finding, dict):
                continue
            if str(finding.get("verification_status") or "").lower() not in {"verified", "flaky"}:
                continue
            findings.append(str(finding.get("id") or finding.get("key") or finding.get("title") or ""))
        try:
            nflags = int(flags or 0)
        except (TypeError, ValueError):
            nflags = 0
        return nflags, tuple(sorted(set(keys))), tuple(sorted(set(findings)))

    @property
    def in_flight(self) -> bool:
        return self._task is not None and not self._task.done()

    @property
    def ready(self) -> bool:
        return self._task is not None and self._task.done()

    @property
    def has_pending(self) -> bool:
        """在飞或已完成但尚未消费；两种状态都不能再拉一个重复调用。"""
        return self._task is not None

    @property
    def review_pending(self) -> bool:
        return self._review_pending

    def schedule(
        self, *, turn: int, prompt: str, graph: dict | None = None,
        flags: int = 0, timeout: float | None = None,
    ) -> bool:
        """仅入队并立即返回；返回值表示是否真正启动了新 LLM 调用。"""
        turn = int(turn or 0)
        facts = self._critical_facts(graph, flags)
        changed = self._last_facts is not None and facts != self._last_facts
        self._last_facts = facts
        if changed and self._task is not None and (
            self.in_flight or self._task_facts != facts
        ):
            self._review_pending = True
        if turn in self._scheduled_turns:
            return False
        self._scheduled_turns.add(turn)
        if self._task is not None:
            return False
        # review_pending 的强制语义由 loop 在 critic_due 闸口处理；到这里即获准启动。
        self._review_pending = False
        self._task_turn = turn
        self._task_facts = facts
        self._task = asyncio.create_task(
            self._run(prompt=prompt, timeout=timeout),
            name=f"critic:{self.rid}:turn-{turn}",
        )
        return True

    async def _run(self, *, prompt: str, timeout: float | None = None) -> dict | None:
        from ..config import settings
        try:
            wait = float(
                timeout if timeout is not None
                else getattr(settings, "critic_timeout_sec", 90) or 90
            )
        except (TypeError, ValueError):
            wait = 90.0
        try:
            # 即使替身/transport 忽略自己的 timeout，后台任务也必须有总上限。
            result = await asyncio.wait_for(
                globals()["consult_critic"](prompt, project_id=self.project_id),
                timeout=max(0.01, wait),
            )
            return result if isinstance(result, dict) else None
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            try:
                from ..events import emit
                await asyncio.wait_for(emit(
                    self.project_id, "log",
                    {"level": "warn", "message": (
                        f"Critic 后台复核失败（不影响主循环）：{type(exc).__name__}: {exc}"
                    )[:500]},
                    run_id=self.rid,
                ), timeout=1.0)
            except (asyncio.CancelledError, Exception):
                pass
            return None

    def consume(self) -> dict | None:
        """下一回合非阻塞收割；每个结果只返回一次，on_track 空意见不注入。"""
        task = self._task
        if task is None or not task.done():
            return None
        self._task = None
        try:
            result = task.result()
        except (asyncio.CancelledError, Exception):
            return None
        if not isinstance(result, dict):
            return None
        if result.get("verdict") == "on_track" and not result.get("steer"):
            return None
        return result

    async def cancel(self) -> None:
        task = self._task
        self._task = None
        self._review_pending = False
        if task is None:
            return
        if not task.done():
            task.cancel()
        # 不等无视取消的协程；与 supervisor 一样，最多留 1 秒清理窗口。
        await asyncio.wait({task}, timeout=1.0)
        if task.done():
            try:
                task.exception()
            except (asyncio.CancelledError, Exception):
                pass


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
