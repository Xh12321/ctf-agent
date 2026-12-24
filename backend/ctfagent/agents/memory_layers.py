"""角色会话轮换的有界分层交接；只引用证据，不复制原始大输出。"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Iterable

DEFAULT_MAX_CHARS = 12_000
_WS = re.compile(r"\s+")


def _one(value, limit: int = 240) -> str:
    return _WS.sub(" ", str(value or "")).strip()[:limit]


def _confirmed(path: Path, limit: int = 8) -> list[str]:
    try:
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return []
    good = [line.strip() for line in lines if "[CONFIRMED]" in line.upper()]
    return [_one(line, 400) for line in good[-limit:]]


def _l0(workspace: Path) -> list[str]:
    root = workspace / "evidence"
    try:
        files = [p for p in root.rglob("*.txt") if p.is_file()]
        files.sort(key=lambda p: (p.stat().st_mtime, str(p)), reverse=True)
    except OSError:
        return []
    out = []
    for path in files[:8]:
        try:
            rel = path.relative_to(workspace).as_posix()
        except ValueError:
            continue
        out.append(f"- sha256={path.stem} path={rel} bytes={path.stat().st_size}")
    return out


def _chain_l1(workspace: Path, graph: dict) -> list[str]:
    """Compact chain.json summary for L1; never copy checkpoint evidence/output."""
    path = workspace / "chain.json"
    if not path.is_file():
        return []
    try:
        if path.stat().st_size > 256 * 1024:
            return ["- chain_checkpoint path=chain.json (oversized; read hosts selectively)"]
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        return []
    if not isinstance(data, dict):
        return []
    lines = ["- chain_checkpoint path=chain.json"]
    hosts = data.get("hosts") if isinstance(data.get("hosts"), dict) else {}
    for host in sorted(hosts)[:12]:
        item = hosts[host]
        if not isinstance(item, dict):
            continue
        stage = _one(item.get("stage") or item.get("phase") or "recon", 24)
        evidence = item.get("evidence") if isinstance(item.get("evidence"), list) else []
        lines.append(f"  host={_one(host, 120)} stage={stage} evidence_refs={len(evidence)}")
        next_items = item.get("next") if isinstance(item.get("next"), list) else []
        for task in next_items[:5]:
            if isinstance(task, dict):
                label = _one(task.get("strategy_key") or task.get("key"), 100)
            else:
                label = _one(task, 100)
            if label:
                lines.append(f"    next={label}")
    if not hosts and graph.get("nodes"):
        # A valid but older/empty checkpoint still gates inclusion of a fresh,
        # bounded chain brief without trusting arbitrary checkpoint text.
        try:
            from ..chain import chain_brief
            brief = chain_brief(graph, max_chars=900)
            lines.extend("  " + _one(line, 220) for line in brief.splitlines()[:12])
        except Exception:
            pass
    return lines


def _l1(graph: dict, progress: str, conclusions: Iterable[str]) -> list[str]:
    graph = graph if isinstance(graph, dict) else {}
    lines = []
    if progress:
        lines.append("progress: " + _one(progress, 500))
    stats = graph.get("stats")
    if isinstance(stats, dict) and stats:
        lines.append("graph_stats: " + json.dumps(stats, ensure_ascii=False, default=str)[:800])
    for node in (graph.get("nodes") or [])[-24:]:
        if not isinstance(node, dict):
            continue
        lines.append("- node " + " | ".join(_one(node.get(k), 180) for k in ("key", "type", "title", "status") if node.get(k)))
    for edge in (graph.get("edges") or [])[-12:]:
        if isinstance(edge, dict):
            lines.append("- edge " + " | ".join(_one(edge.get(k), 120) for k in ("from", "relation", "to") if edge.get(k)))
    for intent in (graph.get("intents") or [])[:10]:
        if isinstance(intent, dict):
            lines.append("- current_intent " + " | ".join(_one(intent.get(k), 200) for k in ("id", "strategy_key", "description", "status") if intent.get(k)))
    for item in list(conclusions)[-8:]:
        lines.append("- recent_valid " + _one(item, 400))
    return lines


def _l2(workspace: Path) -> list[str]:
    try:
        from ..methods import load
        cards = [c for c in load(str(workspace)) if isinstance(c, dict) and c.get("verified")]
    except Exception:
        cards = []
    lines = []
    for card in cards[-4:]:
        lines.append(f"- {_one(card.get('title'), 100)} | applies={_one(card.get('applies'), 200)}")
        for step in (card.get("steps") or [])[:3]:
            lines.append("  step: " + _one(step, 300))
        if card.get("poc"):
            lines.append("  poc: " + _one(card.get("poc"), 300))
    return lines


def _section(title: str, lines: list[str], budget: int) -> str:
    body = "\n".join(lines) if lines else "- (none)"
    if len(body) > max(0, budget - len(title) - 1):
        body = body[:max(0, budget - len(title) - 8)].rstrip() + "\n…[truncated]"
    return title + "\n" + body


def build_successor_brief(
    workspace: str | Path,
    graph: dict | None = None,
    *,
    current_progress: str = "",
    recent_conclusions: Iterable[str] | None = None,
    max_chars: int = DEFAULT_MAX_CHARS,
) -> str:
    """构造 L0 证据把手、L1 局面/进度/结论、L2 已验证方法卡。

    输出只含路径、hash 与短摘要；无论输入多大都受 ``max_chars`` 限制。
    """
    ws = Path(workspace)
    conclusions = list(recent_conclusions) if recent_conclusions is not None else _confirmed(ws / "FINDINGS.md")
    sections = [
        ("L0 EVIDENCE (path/hash; use read_file to retrieve)", _l0(ws)),
        ("L1 STATE (attack graph/current progress/recent valid conclusions)",
         _chain_l1(ws, graph or {}) + _l1(graph or {}, current_progress, conclusions)),
        ("L2 VERIFIED METHOD CARDS", _l2(ws)),
    ]
    header = "【SUCCESSOR HANDOFF】只继承下列已验证状态；不要重复已完成的探索。"
    try:
        limit = max(1, int(max_chars))
    except (TypeError, ValueError):
        limit = DEFAULT_MAX_CHARS
    full = "\n\n".join([header] + [title + "\n" + ("\n".join(lines) or "- (none)") for title, lines in sections])
    if len(full) <= limit:
        return full
    if limit < 160:
        return full[:limit]
    available = max(1, limit - len(header) - 6)
    budgets = (max(32, available * 22 // 100), max(48, available * 48 // 100))
    budgets += (max(32, available - budgets[0] - budgets[1]),)
    text = "\n\n".join([header] + [_section(title, lines, cap) for (title, lines), cap in zip(sections, budgets)])
    return text[:limit]
