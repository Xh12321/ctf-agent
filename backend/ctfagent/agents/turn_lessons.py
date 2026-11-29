"""回合内经验的当场回流（P37-6，2026-11-27）。

## 为什么

原先经验要等**整题收尾**才蒸馏成 lesson（`distill_successes`），同一题的
后续回合看不到本回合新学到的手法。实测慢题普遍 3~5 回合，最后一回合才
拿到的结论对本题无用，只能帮下一题。

这里在**每回合结束**把「本回合新确认的洞 + 本回合刚验证生效的手法」写成
一行行可迁移结论，落 `<workspace>/TURN_LESSONS.md`，下一回合的回合指令
直接注入最近 6 条。

## 纪律

- **只写可迁移结论**：走 `successdistill.transferable_fact` 脱敏
  （IP/flag/路径/密钥 → 占位），题面细节不进；
- 去重、上限 200 行，超了丢最老的；
- 任何异常都不影响主循环（纯旁路）。
"""
from __future__ import annotations

import os
import re
from pathlib import Path

FILE_NAME = "TURN_LESSONS.md"
_MAX_LINES = 200
_MIN_LEN = 8


def _path(workspace_dir: str | None) -> Path | None:
    if not workspace_dir:
        return None
    return Path(str(workspace_dir)) / FILE_NAME


def _sanitize(text: str, limit: int = 140) -> str:
    """脱敏成可迁移形态；拿不到干净文本就返回空串。"""
    raw = " ".join(str(text or "").split())
    if len(raw) < _MIN_LEN:
        return ""
    try:
        from ..memory.successdistill import transferable_fact

        got = transferable_fact(raw)
        if got:
            return got[:limit]
    except Exception:
        pass
    # 兜底：至少把明显的答案痕迹刮掉
    s = re.sub(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", "某主机", raw)
    s = re.sub(r"\b[a-zA-Z]{2,10}\{[^}]{4,}\}", "某flag", s)
    s = re.sub(r"https?://\S+", "某地址", s)
    return s[:limit]


def _read_lines(path: Path) -> list[str]:
    try:
        return [ln for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    except (OSError, UnicodeDecodeError):
        return []


def _write_lines(path: Path, lines: list[str]) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_text("\n".join(lines) + "\n", encoding="utf-8")
        os.replace(tmp, path)
    except OSError:
        pass


def append_lessons(workspace_dir: str | None, turn: int, entries: list[str]) -> int:
    """追加本回合的结论行（去重、限量）。返回实际新增条数。"""
    path = _path(workspace_dir)
    if path is None:
        return 0
    clean: list[str] = []
    for e in entries or []:
        s = _sanitize(e)
        if not s:
            continue
        line = f"- [T{int(turn or 0)}] {s}"
        if line not in clean:
            clean.append(line)
    if not clean:
        return 0
    lines = _read_lines(path)
    have = set(lines)
    added = 0
    for line in clean:
        # 同一条结论换个回合号重复出现也算重复：只比结论正文
        body = line.split("] ", 1)[-1]
        if any(body == old.split("] ", 1)[-1] for old in lines if "] " in old):
            continue
        if line in have:
            continue
        lines.append(line)
        have.add(line)
        added += 1
    if not added:
        return 0
    if len(lines) > _MAX_LINES:
        lines = lines[-_MAX_LINES:]
    _write_lines(path, lines)
    return added


async def capture_marks(project_id: str) -> dict:
    """回合开始前记下 findings/intents 的高水位，回合后只取新的。"""
    marks = {"finding": 0.0, "intent": 0.0}
    try:
        from ..db import db

        row = await db.fetchone(
            "SELECT MAX(created_at) AS m FROM findings WHERE project_id=?", (project_id,),
        )
        marks["finding"] = float((row or {}).get("m") or 0)
        row2 = await db.fetchone(
            "SELECT MAX(updated_at) AS m FROM intents WHERE project_id=?", (project_id,),
        )
        marks["intent"] = float((row2 or {}).get("m") or 0)
    except Exception:
        pass
    return marks


_TACTIC_OF = re.compile(r"^[^:]+::(.+)$")


def _tactic(strategy_key: str) -> str:
    raw = str(strategy_key or "").strip()
    m = _TACTIC_OF.match(raw)
    return (m.group(1) if m else raw).strip()


async def record_turn(
    project_id: str, workspace_dir: str | None, turn: int, *, marks: dict | None = None,
) -> int:
    """把本回合新增的洞与刚验证生效的手法写成可迁移结论。"""
    marks = marks or {}
    entries: list[str] = []
    try:
        from ..db import db

        f0 = float(marks.get("finding") or 0)
        rows = await db.fetchall(
            "SELECT title, evidence FROM findings WHERE project_id=? AND created_at>? "
            "ORDER BY created_at LIMIT 8", (project_id, f0),
        )
        for r in rows or []:
            title = str(r.get("title") or "").strip()
            if title:
                entries.append(title)
        i0 = float(marks.get("intent") or 0)
        rows2 = await db.fetchall(
            "SELECT strategy_key, result_summary FROM intents WHERE project_id=? "
            "AND status='verified' AND updated_at>? ORDER BY updated_at LIMIT 8",
            (project_id, i0),
        )
        for r in rows2 or []:
            tac = _tactic(r.get("strategy_key") or "")
            summary = str(r.get("result_summary") or "").strip()
            if tac and summary:
                entries.append(f"手法 {tac} 生效：{summary}")
            elif tac:
                entries.append(f"手法 {tac} 在本局被验证有效")
    except Exception:
        return 0
    return append_lessons(workspace_dir, turn, entries)


def format_lessons(workspace_dir: str | None, *, limit: int = 6) -> str:
    """给下一回合注入的短块；没有就返回空串。"""
    path = _path(workspace_dir)
    if path is None:
        return ""
    lines = _read_lines(path)
    if not lines:
        return ""
    shown = lines[-max(1, int(limit)):]
    return (
        "\n## 本回合新沉淀（本题前几回合已验证的可迁移手法，优先复用，别重推）\n"
        + "\n".join(shown)
        + "\n"
    )
