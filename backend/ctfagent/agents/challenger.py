"""挑战者（2026-12-24，Muteki 拆解 L2）：卡住时换一颗脑子重看现场。

## 出处

muteki 的 Challenger 是三个角色之一（Decide / Execute / **Challenger**）：
**≥6 步没有进展 → `peek_step` 重读现场 → `supersede_fact` 退掉过时结论 + 换一个
异构的 step**。它的关键不是"再想一遍"，而是：

1. **换脑子**：用另一个模型看同一份状态，避免同一个上下文里越陷越深；
2. **带权限**：可以直接退掉过时事实（我们这里只退"未核"的，见下）；
3. **有触发条件**：不是每回合都跑，而是连续 N 步没有新事实时才跑。

## 与既有两层的关系（不重复）

| 层 | 触发 | 做什么 | 会不会换模型 |
|---|---|---|---|
| `stoploss` / `antispin` | 同一命令/同类失败 | 规则级止损 | 否 |
| `observer`（M4） | 轨迹有打转苗头 | 一句话提醒"你可能在打转" | 换成 observer 模型，但**只提醒** |
| **challenger** | 连续 N 步无新事实（看事实板） | 读现场 → 指明换哪个角色/覆盖键 → 退掉未核的过时结论 | **是**（默认挑与主手不同的模型） |

观察者看的是"动作轨迹"，挑战者看的是"结论台账"。前者回答"我是不是在打转"，
后者回答"我手上的结论里哪条错了、下一步该换谁"。

## 三条纪律

1. **只作废未核事实**：已核（证据存在 / 两路一致）的事实不允许被一次模型判断退掉，
   那等于让 LLM 覆盖证据。要退已核事实只能 lead 显式 `delegate(supersedes=…)`。
2. **同一段停滞只挑战一次**：挑战行之后必须再积累 `board_challenge_after` 步才重跑，
   否则长停滞会把模型调用打成每回合一次。
3. **绝不抛**：超时、无模型、解析失败都返回 None，回合照常进行。
"""
from __future__ import annotations

import json
import re

CHALLENGER_SYSTEM = """你是挑战者（challenger）。你不解题，只做一件事：
**判断共享事实板上这几步为什么没有产出新事实，并给出一条明确的换向指令。**

你可以看到：已经登记的每一步（角色、目标、覆盖键）、每步的结论（事实/死路/无结论）、
以及哪些事实已被引擎复核。你看不到主手的对话历史——这正是你的价值：你没有被
前面的思路带偏。

判据（只依据给你的台账，不要脑补题目内容）：
- 同一覆盖键/同一角色反复出现且结论都是死路 → 这条路线到顶了；
- 某条"事实"与后来的死路互相矛盾 → 那条事实该被退掉（只能退未核的）；
- 该换的攻击面/角色明显还没人碰过 → 给出具体角色与新的覆盖键。

只输出 JSON，不要解释、不要 markdown：
{"verdict":"pivot|unblock|deadend|continue",
 "reason":"≤120字：为什么卡住",
 "supersede":["stp_0003"],
 "next_role":"web-exploit|rce-hunt|recon|src-hunt|reverse|privesc|lateral|flag-hunt|protocol-model|",
 "next_coverage_key":"新覆盖键（形如 upload.php|phar）",
 "advice":"≤80字：下一位工人具体干什么"}

verdict 取值：pivot=换方向；unblock=先解环境/凭据这类阻塞；deadend=这题该整体放弃；
continue=其实有进展、不要换（证据不足时选这个）。"""

_ALLOWED_VERDICT = ("pivot", "unblock", "deadend", "continue")
_JSON_RE = re.compile(r"\{.*\}", re.S)


def _settings():
    from ..config import settings

    return settings


def enabled() -> bool:
    """档案 + 独立开关双闸。"""
    try:
        from ..mechanisms import enabled as _mech_on

        if not _mech_on("challenger"):
            return False
    except Exception:
        return False
    try:
        return bool(getattr(_settings(), "challenger_enabled", True))
    except Exception:
        return True


def _threshold() -> int:
    try:
        from . import board

        return board.challenge_threshold()
    except Exception:
        return 6


def _results_since_last_challenge(rows: list[dict]) -> int:
    n = 0
    seen_challenge = False
    for row in reversed(rows):
        if row.get("type") == "challenge":
            seen_challenge = True
            break
        if row.get("type") == "result":
            n += 1
    return (n + 1) if not seen_challenge else n


def should_challenge(workspace_dir: str | None) -> bool:
    """要不要请一次挑战者（便宜规则先筛，别每回合都烧模型）。"""
    if not enabled():
        return False
    try:
        from . import board

        state = board.challenge_state(workspace_dir)
    except Exception:
        return False
    if not state.get("needed"):
        return False
    threshold = int(state.get("threshold") or _threshold())
    try:
        rows = board.records(workspace_dir)
    except Exception:
        return False
    # 同一段停滞只挑战一次：挑战行之后必须再积累 threshold 步。
    return _results_since_last_challenge(rows) >= max(2, threshold)


def pick_model(lead_model: str = "") -> str:
    """挑一颗"和主手不一样"的脑子；挑不到就返回空串（沿用默认模型）。"""
    try:
        explicit = str(getattr(_settings(), "challenger_model", "") or "").strip()
    except Exception:
        explicit = ""
    if explicit:
        return explicit
    try:
        from .pi_runtime import role_route

        _provider, routed = role_route("challenger")
        if routed:
            return routed
    except Exception:
        pass
    try:
        from ..config import DEFAULT_MODEL_CHAIN
        from .pi_runtime import console_model

        lead = str(lead_model or "").strip() or console_model()
        for candidate in DEFAULT_MODEL_CHAIN:
            if candidate != lead:
                return candidate
    except Exception:
        pass
    return ""


def build_prompt(
    workspace_dir: str | None, *, context_line: str = "", limit: int = 6,
) -> str:
    """把事实板压成一份"现场"（步骤 + 结论 + 覆盖键），不含对话历史。"""
    from . import board

    rows = board.records(workspace_dir)
    steps = {str(r.get("id")): r for r in rows if r.get("type") == "step"}
    results = [r for r in rows if r.get("type") == "result"]
    vmap = {}
    try:
        vmap = board._verify_map(rows)  # noqa: SLF001 - 同包内部工具
    except Exception:
        vmap = {}
    dead = {}
    try:
        dead = board._superseded_map(rows)  # noqa: SLF001
    except Exception:
        dead = {}

    lines: list[str] = []
    ctx = " ".join(str(context_line or "").split())[:200]
    if ctx:
        lines.append(f"局面：{ctx}")

    recent = results[-max(1, int(limit)):]
    lines.append("最近几步（时间正序）：")
    for row in recent:
        sid = str(row.get("step") or "")
        step = steps.get(sid) or {}
        state = vmap.get(sid) or {}
        mark = "已核" if state.get("verified") else "未核"
        lines.append(
            f"- [{sid or '?'}] 角色={step.get('role') or row.get('role') or '?'}"
            f" 覆盖键={step.get('coverage_key') or '(空)'}"
            f" 目标={str(step.get('goal') or '')[:80]}"
            f" → {row.get('kind')}（{mark}）：{str(row.get('text') or '')[:140]}"
        )

    facts = [r for r in results if r.get("kind") == "fact" and str(r.get("step") or "") not in dead]
    if facts:
        lines.append("\n现有事实（未作废）：")
        for row in facts[-6:]:
            sid = str(row.get("step") or "")
            state = vmap.get(sid) or {}
            lines.append(
                f"- [{sid}] {'已核' if state.get('verified') else '未核'}："
                f"{str(row.get('text') or '')[:140]}"
            )
    deadends = [r for r in results if r.get("kind") == "deadend"]
    if deadends:
        lines.append("\n已排除（有界否定）：")
        for row in deadends[-6:]:
            lines.append(f"- {str(row.get('text') or '')[:120]}")

    keys = sorted({
        str(step.get("coverage_key") or "") for step in steps.values()
    } - {""})
    if keys:
        lines.append("\n已用覆盖键：" + "、".join(keys[:12]))

    lines.append("\n只输出那个 JSON。")
    return "\n".join(lines)


def parse_reply(raw: str) -> dict | None:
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
    if verdict not in _ALLOWED_VERDICT:
        verdict = "continue"
    supersede = [
        str(x).strip()[:24] for x in (data.get("supersede") or [])
        if str(x).strip()
    ][:4]
    return {
        "verdict": verdict,
        "reason": " ".join(str(data.get("reason") or "").split())[:200],
        "supersede": supersede,
        "next_role": " ".join(str(data.get("next_role") or "").split())[:32],
        "next_coverage_key": " ".join(str(data.get("next_coverage_key") or "").split())[:120],
        "advice": " ".join(str(data.get("advice") or "").split())[:160],
    }


def apply(workspace_dir: str | None, result: dict, *, model: str = "") -> list[str]:
    """把挑战结论落板：记一条 challenge 行 + 退掉**未核**的过时事实。"""
    from . import board

    applied: list[str] = []
    try:
        auto = bool(getattr(_settings(), "challenger_auto_supersede", True))
    except Exception:
        auto = True
    for ref in (result.get("supersede") or []) if auto else []:
        try:
            state = board.fact_state(workspace_dir, ref)
        except Exception:
            continue
        if state.get("kind") != "fact" or state.get("verified"):
            # 已核事实不允许被模型一句话退掉；非事实也没有可退的结论。
            continue
        if board.supersede(
            workspace_dir, ref,
            reason=f"挑战者：{str(result.get('reason') or '')[:80]}",
            role="challenger",
        ) is not None:
            applied.append(ref)
    board.append(workspace_dir, {
        "type": "challenge",
        "verdict": str(result.get("verdict") or ""),
        "reason": str(result.get("reason") or "")[:200],
        "advice": str(result.get("advice") or "")[:160],
        "next_role": str(result.get("next_role") or "")[:32],
        "next_coverage_key": str(result.get("next_coverage_key") or "")[:120],
        "proposed": list(result.get("supersede") or []),
        "superseded": list(applied),
        "model": str(model or "")[:64],
    })
    return applied


async def challenge(
    workspace_dir: str | None,
    *,
    project_id: str = "",
    context_line: str = "",
    lead_model: str = "",
    timeout: float | None = None,
) -> dict | None:
    """请一次挑战者。**绝不抛**：任何异常都按"没有结论"处理。"""
    if not should_challenge(workspace_dir):
        return None
    from .pi_runtime import query_text

    try:
        wait = float(
            timeout if timeout is not None
            else (getattr(_settings(), "challenger_timeout_sec", 30) or 30)
        )
    except (TypeError, ValueError):
        wait = 30.0
    model = pick_model(lead_model)
    prompt = build_prompt(workspace_dir, context_line=context_line)
    try:
        raw = await query_text(
            system_prompt=CHALLENGER_SYSTEM,
            user_prompt=prompt,
            cwd="",
            timeout=max(5.0, min(wait, 90.0)),
            tools=False,
            model=model or None,
            role="challenger",
            project_id=project_id or "",
        )
    except Exception:
        return None
    result = parse_reply(raw)
    if result is None:
        return None
    applied = apply(workspace_dir, result, model=model)
    return {**result, "model": model, "superseded": applied}


def format_note(result: dict | None) -> str:
    """渲染成注入文本；continue/空结论返回空串。"""
    if not isinstance(result, dict):
        return ""
    verdict = str(result.get("verdict") or "continue")
    if verdict == "continue":
        return ""
    label = {
        "pivot": "换方向", "unblock": "先解阻塞", "deadend": "建议放弃本题",
    }.get(verdict, verdict)
    bits = [f"【挑战者·异构复核｜{label}】{str(result.get('advice') or result.get('reason') or '')[:140]}"]
    if result.get("reason") and result.get("advice"):
        bits.append(f"为什么：{str(result.get('reason'))[:120]}")
    if result.get("superseded"):
        bits.append("已作废旧结论：" + "、".join(str(x) for x in result["superseded"][:3]) + "。")
    elif result.get("supersede"):
        bits.append(
            "建议作废（未自动执行，需 lead 用 delegate(supersedes=…) 决定）："
            + "、".join(str(x) for x in result["supersede"][:3]) + "。"
        )
    if result.get("next_role") or result.get("next_coverage_key"):
        bits.append(
            "下一手建议：角色=" + (str(result.get("next_role") or "任意"))
            + "；覆盖键=" + (str(result.get("next_coverage_key") or "新的未测维度"))
            + "。"
        )
    bits.append("这条是旁路意见：与现场证据冲突时以证据为准，但不要原样重跑同一条路线。")
    return "\n".join(bits)


def last_note(workspace_dir: str | None) -> dict | None:
    """最近一条挑战结论（给投影/控制台用）。"""
    try:
        from . import board

        rows = [r for r in board.records(workspace_dir) if r.get("type") == "challenge"]
    except Exception:
        return None
    return rows[-1] if rows else None
