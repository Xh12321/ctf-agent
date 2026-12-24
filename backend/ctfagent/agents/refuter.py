"""M10 反驳者（Refuter）：专挑"这条战果真的成立吗"（2026-12-12）。

## 出处与缺口

清单 M10：别家有一个专门**唱反调**的角色，只问「这个结论的证据够不够」。
我们的验收全靠 lead 自己判「这算不算拿下了」——而实测里有三类典型假阳性：

1. **把 403 当"打进去了"**（入口返回 403 就写 finding）；
2. **把 CVE 指纹当利用成功**（版本命中 ≠ 打通）；
3. **把回显当 shell**（能执行一条命令 ≠ 稳定立足点）。

M5 停损管"同一路撞几次"，M4 观察者管"整体跑偏"，都不管**单条结论的证据强度**。

## 设计约束（与观察者一致的纪律）

1. **只挑战、不裁决**：产出只进指令文本，不删 finding、不改图状态；
2. **一次只挑一条**，同一 finding 只反驳一次（记在项目 config），避免重复花钱；
3. **fail-open**：超时/解析失败/模型不可用都返回 None，绝不阻塞回合；
4. 有预算上限（默认每回合最多 1 次），`refuter_enabled` 可整体关掉。
"""
from __future__ import annotations

import json
import re

REFUTER_SYSTEM = """你是反驳者（refuter）。你的唯一职责：质疑一条"战果"是否真的成立。

只看给出的证据，不要脑补、不要提出新的攻击方案。逐项检查：
- 声称的结论（shell / RCE / 后台 / 数据库 / 旗）与证据是否**同一回事**；
- 证据里是否只是**版本号/指纹/403/报错**，而没有目标侧的实际回显或副作用；
- 是否有**可复现的最小验证**（一条命令的输出、一次页面差异、一个可读文件）。

判定：
- solid：证据直接支撑结论，且有可复现验证；
- weak：方向可能对，但证据不足（缺回显/缺副作用/只有指纹）；
- wrong：证据与结论不符（例如 403 被当作成功）。

只输出 JSON，不要 markdown：
{"verdict":"solid|weak|wrong","why":"≤60字","need":"补什么证据，≤40字"}
"""

_ALLOWED = ("solid", "weak", "wrong")
_JSON_RE = re.compile(r"\{[^{}]*\}", re.S)

# 值得反驳的高价值类别（低价值的 info/枚举结果不需要花这次钱）
HIGH_VALUE_CATEGORIES = frozenset({
    "rce", "shell", "file_write", "code_exec", "admin_access", "db_access",
    "file_read", "unauth", "authz", "sqli",
})
REFUTED_KEY = "refuted_findings"


def pick_claim(findings: list[dict] | None, *, refuted: dict | None = None) -> dict | None:
    """挑一条还没反驳过的高价值 finding（纯函数）。"""
    refuted = refuted if isinstance(refuted, dict) else {}
    for f in findings or []:
        if not isinstance(f, dict):
            continue
        fid = str(f.get("id") or "")
        if not fid or fid in refuted:
            continue
        cat = str(f.get("category") or "").lower()
        if cat not in HIGH_VALUE_CATEGORIES:
            continue
        return f
    return None


def build_prompt(claim: dict) -> str:
    """把一条 finding 压成反驳者输入。"""
    c = claim or {}
    lines = [
        f"声明类别：{c.get('category') or '?'}",
        f"标题：{str(c.get('title') or '')[:120]}",
        f"描述：{str(c.get('description') or '')[:300]}",
        f"证据：{str(c.get('evidence') or '')[:600]}",
    ]
    if c.get("poc_curl"):
        lines.append(f"POC：{str(c.get('poc_curl'))[:300]}")
    return "\n".join(lines) + "\n\n只判断证据是否支撑结论，输出 JSON。"


def parse_reply(raw: str) -> dict | None:
    text = str(raw or "").strip()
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
        verdict = "weak"
    return {
        "verdict": verdict,
        "why": " ".join(str(data.get("why") or "").split())[:120],
        "need": " ".join(str(data.get("need") or "").split())[:80],
    }


def render_note(result: dict | None, claim: dict | None = None, *, limit: int = 360) -> str:
    """渲染挑战文本；solid 或空结果返回空串（不给模型添噪声）。"""
    if not isinstance(result, dict):
        return ""
    verdict = str(result.get("verdict") or "")
    if verdict == "solid":
        return ""
    label = {"weak": "证据不足", "wrong": "结论存疑"}.get(verdict, verdict)
    title = str((claim or {}).get("title") or "")[:60]
    bits = [f"【反驳者｜{label}】{title}"]
    if result.get("why"):
        bits.append(f"- 为什么：{result['why']}")
    if result.get("need"):
        bits.append(f"- 先补：{result['need']}")
    bits.append("在补齐之前，别把它当已拿下，也不要基于它继续往上叠。")
    return "\n".join(bits)[:limit]


async def refute(claim: dict, *, project_id: str = "", timeout: float | None = None) -> dict | None:
    """请一次反驳者。绝不抛：失败返回 None。"""
    from ..config import settings
    from .pi_runtime import query_text, role_model

    if not bool(getattr(settings, "refuter_enabled", True)):
        return None
    try:
        wait = float(timeout if timeout is not None else
                     getattr(settings, "refuter_timeout_sec", 20) or 20)
    except (TypeError, ValueError):
        wait = 20.0
    try:
        model = role_model(getattr(settings, "refuter_model", "") or None)
    except Exception:
        model = ""
    try:
        raw = await query_text(
            system_prompt=REFUTER_SYSTEM,
            user_prompt=build_prompt(claim),
            cwd="",
            timeout=max(5.0, min(wait, 60.0)),
            tools=False,
            model=model,
            role="refuter",
            project_id=project_id or "",
        )
    except Exception:
        return None
    return parse_reply(raw)
