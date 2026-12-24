"""交接（handoff）：把「一片/一轮的现场」压成一段可恢复的文本。

## 为什么需要它（P75，抄 rui-ctf-agent 的 auto_handoff）

我们现在的让槽/轮换只做到「切题」，下一轮接手等于重新摸入口：图里只有结论，
没有「做到哪了、怎么回到那个位置、别再做哪条」。rui 的做法是每片结束**必留一份**
交接（现状 / 恢复步骤 / 下一步 / 死路），模型没写就由代码按执行轨迹生成
（`views.auto_handoff`）。依据：Folio (2611.16627) 的三层记录、Switch-SWE
(2611.02017) —— 在未完成任务之间切换平均掉 11.5 个百分点，上下文管理能挽回。

## 我们的实现

不新建表：账本来就在 `events` 里，**现算**比重存一份少一个一致性风险。取值来源：
- `type=tool` 事件 → 恢复步骤（可照抄的命令/请求）
- `type=node` 事件 → 已确认事实（立足点/凭据/漏洞）
- `type=intent` 事件 → 下一步（open）与死路（disproved）
- `type=handoff` 事件 → 模型亲笔写的交接（优先当"现状"正文）

只在**新一片的第 1~2 个回合**注入（`note_for_instruction(turn<=1)`），避免长跑时
每回合重复灌一段旧现场。
"""
from __future__ import annotations

import json
from typing import Any

from .db import db

MAX_TOOLS = 10
MAX_FACTS = 6
MAX_NEXT = 5
MAX_DEAD = 6
BASE_MAX_CHARS = 1800


def _loads(raw: Any) -> dict:
    try:
        v = json.loads(raw or "{}") if isinstance(raw, str) else (raw or {})
        return v if isinstance(v, dict) else {}
    except Exception:
        return {}


def _squash(s: Any, n: int) -> str:
    return " ".join(str(s or "").split())[:n]


async def previous_run(project_id: str, current_rid: str | None) -> dict | None:
    """上一片（已结束、且不是当前这片）的运行记录。"""
    if not project_id:
        return None
    try:
        rows = await db.fetchall(
            "SELECT id, status, goal_reached, turns, summary, started_at, ended_at "
            "FROM runs WHERE project_id=?", (project_id,),
        )
    except Exception:
        return None
    prev = [
        r for r in (rows or [])
        if r.get("ended_at") and str(r.get("id") or "") != str(current_rid or "")
    ]
    if not prev:
        return None
    prev.sort(key=lambda r: float(r.get("ended_at") or 0))
    return prev[-1]


def _resume_line(p: dict) -> str:
    """一条工具调用 → 一句能照抄的恢复命令。"""
    name = str(p.get("tool") or "")
    if name == "run_cmd":
        cmd = _squash(p.get("command"), 200)
        return cmd
    if name == "http_request":
        method = str(p.get("method") or "GET").upper()
        url = _squash(p.get("url"), 200)
        return f"curl -sk -i -X {method} '{url}'" if url else ""
    if name == "interactive_session":
        cmd = _squash(p.get("command"), 200)
        act = str(p.get("action") or "")
        return f"（交互会话 {act}）{cmd}".strip() if cmd else ""
    if name == "channel_request":
        url = _squash(p.get("url"), 200)
        return f"（经通道）{url}" if url else ""
    return ""


async def collect(project_id: str, rid: str) -> dict:
    """从 events 现算一片的现场。返回可直接喂给 `render` 的分段结构。"""
    try:
        rows = await db.fetchall(
            "SELECT type, payload FROM events WHERE project_id=? AND run_id=? ORDER BY id",
            (project_id, rid),
        )
    except Exception:
        rows = []
    resume: list[str] = []
    facts: list[str] = []
    nexts: list[str] = []
    dead: list[str] = []
    model_text = ""
    for r in rows or []:
        typ = str(r.get("type") or "")
        p = _loads(r.get("payload"))
        if typ == "tool":
            line = _resume_line(p)
            if line and line not in resume:
                resume.append(line)
        elif typ == "node":
            ntype = str(p.get("type") or "")
            if ntype in ("foothold", "credential", "vuln", "honeypot"):
                line = f"{ntype}: {_squash(p.get('title') or p.get('key'), 90)}"
                if line not in facts:
                    facts.append(line)
        elif typ == "intent":
            desc = _squash(p.get("description"), 120)
            status = str(p.get("status") or "")
            if not desc:
                continue
            if status in ("open", "active") and desc not in nexts:
                nexts.append(desc)
            elif status in ("disproved", "deferred") and desc not in dead:
                dead.append(desc)
        elif typ == "handoff":
            txt = str(p.get("text") or "").strip()
            if txt:
                model_text = txt
    return {
        "resume": resume[-MAX_TOOLS:],
        "facts": facts[:MAX_FACTS],
        "next": nexts[:MAX_NEXT],
        "dead": dead[:MAX_DEAD],
        "model_text": model_text,
    }


def render(parts: dict, *, status: str = "", summary: str = "",
           max_chars: int = BASE_MAX_CHARS) -> str:
    """把分段结构渲染成提示词里的一段（有内容才出行）。"""
    head = "【上一片交接（代码据事件自动整理）】"
    if parts.get("model_text"):
        head = "【上一片交接（含模型亲笔）】"
    lines: list[str] = [head]
    state = []
    if status:
        state.append(f"状态 {status}")
    if summary:
        state.append(f"小结：{_squash(summary, 260)}")
    if parts.get("model_text"):
        state.append(f"亲笔：{_squash(parts['model_text'], 700)}")
    if state:
        lines.append("· 现状：" + "；".join(state))
    if parts.get("facts"):
        lines.append("· 已确认：" + "；".join(parts["facts"]))
    if parts.get("resume"):
        lines.append("· 恢复步骤（照抄可回到同一位置）：")
        lines.extend(f"  - {x}" for x in parts["resume"])
    if parts.get("next"):
        lines.append("· 下一步（当时开着的方向）：")
        lines.extend(f"  - {x}" for x in parts["next"])
    if parts.get("dead"):
        lines.append("· 死路（别重做）：")
        lines.extend(f"  - {x}" for x in parts["dead"])
    if len(lines) == 1:
        return ""
    text = "\n".join(lines)
    if max_chars and len(text) > max_chars:
        text = text[: max(200, int(max_chars))] + "\n…（交接过长已截断，完整现场在攻击图与 workspace 里）"
    return text


async def note_for_instruction(
    project_id: str, current_rid: str | None, *, turn: int = 0,
    max_chars: int = BASE_MAX_CHARS,
) -> str:
    """给新一片的提示词注入交接。只在第 1~2 个回合注入，避免反复灌旧现场。"""
    try:
        if int(turn or 0) > 1:
            return ""
    except (TypeError, ValueError):
        return ""
    prev = await previous_run(project_id, current_rid)
    if not prev:
        return ""
    parts = await collect(project_id, str(prev.get("id") or ""))
    status = f"{prev.get('status') or '?'}"
    try:
        status += f"，{int(prev.get('turns') or 0)} 轮"
    except (TypeError, ValueError):
        pass
    if prev.get("goal_reached"):
        status += "，上一片已拿到旗"
    return render(parts, status=status, summary=str(prev.get("summary") or ""),
                  max_chars=max_chars)


# ---------------------------------------------------------------- M6 交接编译
# 清单 M6 的断言：`write_handoff` 是模型自己写散文。
# 现有实现已经会"按事件自动整理"一份，但**没有校验**：模型写两句也能过，
# 下一片接手时缺「恢复步骤」就只能重新摸入口。
# 这里补两件事：① 分段校验；② 缺哪段就用代码快照补哪段。
SECTION_KEYS: dict[str, tuple[str, ...]] = {
    "现状": ("现状", "情况", "目前", "state"),
    "恢复": ("恢复", "复现", "回到", "resume", "reproduce", "replay"),
    "下一步": ("下一步", "接下来", "next", "todo"),
    "死路": ("死路", "别再", "避开", "不要重试", "dead", "avoid"),
}


def missing_sections(text: str) -> list[str]:
    """模型交接缺哪几段（按关键词判定，空串=四段都有）。"""
    body = str(text or "")
    return [name for name, keys in SECTION_KEYS.items()
            if not any(k in body for k in keys)]


async def compiled_note(project_id: str, rid: str, *, want: list[str] | None = None) -> str:
    """只渲染指定段落的代码快照（用于补齐模型漏写的部分）。"""
    parts = await collect(project_id, rid)
    sections = want or ["恢复", "下一步", "死路"]
    lines: list[str] = []
    if "现状" in sections and parts.get("facts"):
        lines.append("· 现状（代码快照）：" + "；".join(parts["facts"]))
    if "恢复" in sections and parts.get("resume"):
        lines.append("· 恢复步骤（代码快照，照抄可回到同一位置）：")
        lines.extend(f"  - {x}" for x in parts["resume"][-6:])
    if "下一步" in sections and parts.get("next"):
        lines.append("· 下一步（代码快照，当时开着的方向）：")
        lines.extend(f"  - {x}" for x in parts["next"][:4])
    if "死路" in sections and parts.get("dead"):
        lines.append("· 死路（代码快照，别重做）：")
        lines.extend(f"  - {x}" for x in parts["dead"][:4])
    if not lines:
        return ""
    return "【交接补齐（模型漏写，代码据事件生成）】\n" + "\n".join(lines)
