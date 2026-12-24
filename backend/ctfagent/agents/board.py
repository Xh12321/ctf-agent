"""共享事实板（2026-12-24，Muteki 拆解后的 L1 落地）：把结论从对话搬进结构化台账。

## 为什么要它

对 Muteki（TSecBench v2 满分）的拆解结论是：它把"共享状态"从对话历史里搬到了
Fact–Goal–Step 图上，每一步只给 worker 一个有界投影——所以并发 agent 不互相看不见，
上下文不会因为压缩而丢结论，同一假设也不会被不同 worker 反复重测。

我们的现状是：结论散在 `FINDINGS.md`（无 id、无证据关联）和不断变长的会话里。
历史复盘（2026-11-09）实测同题并发 3–12 个会话时**动作重复率 25%–70%**，
同一条已验事实被 4 个会话各否证一遍——根因就是"去重层不存在"。

这个模块给一个 append-only 的 JSONL 台账：

- `step`：一步 = 一个角色的一次指派，带 goal / 预期可观察 / 停止条件 / 覆盖键；
- `result`：这一步的结论，`fact`（可复用结论，尽量带证据路径）/ `deadend`
  （有界否定：tested + observed）/ `no-conclusion`（超时、空手、报错）。

读出来的是**有界投影**（默认 8KB），不是全量台账。

## 约束

1. **永不抛异常**：台账坏了不能让主流程失败（与 `findings_ledger` 同源约定）。
2. append-only + `O_APPEND` 原子写；文件超 512KB 时压到最近 400 条记录。
3. 不落疑似凭据原文（复用 `findings_ledger` 的判定）。
4. L1 阶段 `fact` 一律 `verified=False`：worker 的自我陈述是"主张"，不是"证据"。
   引擎侧已确认的结论（`report_finding` / 图上的 finding）后续可以把对应条目升级，
   在那之前不要把 claimed fact 当成已验事实渲染给模型。
"""
from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path

BOARD_NAME = "board.jsonl"
MAX_BYTES = 512 * 1024
KEEP_RECORDS = 400
DEFAULT_BUDGET = 8192

# FACT: / FACT： / DEADEND: / DEADEND：  —— worker 收尾的一行结论
_FACT_RE = re.compile(r"^\s*(?:[-*]\s*)?FACT\s*[:：]\s*(?P<body>.+)$", re.IGNORECASE)
_DEAD_RE = re.compile(r"^\s*(?:[-*]\s*)?DEADEND\s*[:：]\s*(?P<body>.+)$", re.IGNORECASE)
_EVIDENCE_RE = re.compile(
    r"(?<![\w/])((?:\.{0,2}/)?[\w][\w./-]*\.(?:txt|log|json|jsonl|png|jpg|jpeg|pcap|"
    r"py|sh|md|csv|bin|so|elf|zip|tar|gz|html|php|js|xml|yml|yaml|sql|db))\b"
)
# 键名允许后缀（password / passwd / secret_key / api_token / flag1 …），
# 否则 "password=..." 这类最常见的写法反而漏网。
_SECRET_RE = re.compile(
    r"(?i)(?:flag|ctf|key|token|pass\w*|pwd|secret\w*)\s*[=:]\s*\S{8,}|"
    r"[A-Za-z0-9+/]{32,}={0,2}"
)


# ---------------------------------------------------------------- 基础


def enabled() -> bool:
    try:
        from ..config import settings

        return bool(getattr(settings, "board_enabled", True))
    except Exception:
        return True


def board_path(workspace_dir: str | None) -> Path | None:
    ws = str(workspace_dir or "").strip()
    if not ws:
        return None
    return Path(ws) / BOARD_NAME


def _now() -> float:
    return round(time.time(), 3)


def _is_secret(text: str) -> bool:
    return bool(_SECRET_RE.search(str(text or "")))


def _clip(text: str, limit: int) -> str:
    text = " ".join(str(text or "").split())
    return text[:limit]


# ---------------------------------------------------------------- 读写


def records(workspace_dir: str | None, *, limit: int | None = None) -> list[dict]:
    """读台账；坏行跳过（台账是辅助设施，读坏了就当没有）。"""
    path = board_path(workspace_dir)
    if path is None or not path.is_file():
        return []
    out: list[dict] = []
    try:
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    row = json.loads(line)
                except Exception:
                    continue
                if isinstance(row, dict):
                    out.append(row)
    except Exception:
        return out
    if limit is not None and limit > 0:
        out = out[-limit:]
    return out


def _compact(path: Path) -> None:
    keep = records(str(path.parent), limit=KEEP_RECORDS)
    tmp = path.with_suffix(".compact")
    try:
        with tmp.open("w", encoding="utf-8") as fh:
            for row in keep:
                fh.write(json.dumps(row, ensure_ascii=False) + "\n")
        os.replace(tmp, path)
    except Exception:
        try:
            tmp.unlink()
        except Exception:
            pass


def append(workspace_dir: str | None, record: dict) -> dict | None:
    """追加一条记录。永不抛异常；返回落盘后的记录（失败返回 None）。"""
    path = board_path(workspace_dir)
    if path is None or not isinstance(record, dict):
        return None
    row = dict(record)
    row.setdefault("at", _now())
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        line = (json.dumps(row, ensure_ascii=False) + "\n").encode("utf-8")
        fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
        try:
            os.write(fd, line)
        finally:
            os.close(fd)
        try:
            if path.stat().st_size > MAX_BYTES:
                _compact(path)
        except Exception:
            pass
        return row
    except Exception:
        return None


# ---------------------------------------------------------------- 解析


def extract_evidence(text: str, *, limit: int = 5) -> list[str]:
    """从结论文本里挑出像证据的路径/文件名（去重、限量）。"""
    out: list[str] = []
    for match in _EVIDENCE_RE.finditer(str(text or "")):
        item = match.group(1)
        if item not in out:
            out.append(item)
        if len(out) >= limit:
            break
    return out


def parse_worker_report(text: str) -> dict:
    """解析 worker 收尾的一行结论。

    返回 {"kind": "fact"|"deadend"|"", "body": str, "evidence": [...]}。
    约定（写进 worker 指派里）：`FACT: ...` 或 `DEADEND: <tested> / <observed>`。
    """
    blob = str(text or "")
    for line in blob.splitlines():
        line = line.strip()
        if not line:
            continue
        match = _FACT_RE.match(line)
        if match:
            body = match.group("body").strip()
            return {"kind": "fact", "body": body, "evidence": extract_evidence(blob)}
        match = _DEAD_RE.match(line)
        if match:
            body = match.group("body").strip()
            return {"kind": "deadend", "body": body, "evidence": extract_evidence(blob)}
    return {"kind": "", "body": "", "evidence": extract_evidence(blob)}


# ---------------------------------------------------------------- 步骤


def _step_seq(rows: list[dict]) -> int:
    seq = 0
    for row in rows:
        if row.get("type") != "step":
            continue
        raw = str(row.get("id") or "")
        tail = raw.rsplit("_", 1)[-1]
        if tail.isdigit():
            seq = max(seq, int(tail))
    return seq


def new_step(
    workspace_dir: str | None,
    *,
    role: str,
    goal: str,
    expected_observable: str = "",
    stop_condition: str = "",
    coverage_key: str = "",
    turn: int = 0,
) -> dict | None:
    """登记一步（一个角色的一次指派）。返回 step 记录；台账不可用返回 None。"""
    if not enabled():
        return None
    rows = records(workspace_dir)
    step = {
        "type": "step",
        "id": f"stp_{_step_seq(rows) + 1:04d}",
        "at": _now(),
        "turn": int(turn or 0),
        "role": str(role or ""),
        "goal": _clip(goal, 400),
        "expected_observable": _clip(expected_observable, 200),
        "stop_condition": _clip(stop_condition, 200),
        "coverage_key": _clip(coverage_key, 120),
        "state": "open",
    }
    return append(workspace_dir, step)


def record_result(
    workspace_dir: str | None,
    step: dict | str | None,
    *,
    kind: str,
    text: str,
    evidence: list[str] | tuple[str, ...] = (),
    role: str = "",
    error: str = "",
) -> dict | None:
    """登记一步的结论。

    kind: fact / deadend / no-conclusion。fact 在本阶段一律 verified=False
    （worker 的自我陈述不是证据，引擎侧确认后再升级）。
    """
    if not enabled():
        return None
    if isinstance(step, dict):
        # 队列项用 step_id、台账行用 id —— 两种形状都收，否则结果会挂空步。
        step_id = str(step.get("id") or step.get("step_id") or "")
        step_role = str(step.get("role") or "") or role
    else:
        step_id = str(step or "")
        step_role = role
    kind = str(kind or "").strip().lower()
    if kind not in ("fact", "deadend", "no-conclusion"):
        kind = "no-conclusion"
    body = _clip(text, 600)
    if kind == "fact" and _is_secret(body):
        # 疑似凭据原文不落盘；保留"有一条确认结论"的形状，正文交给图/记忆层。
        body = "（内容含疑似凭据，已脱敏，见工作区产物）"
    ev = [str(x) for x in (evidence or [])][:5]
    row = {
        "type": "result",
        "step": step_id,
        "at": _now(),
        "role": str(step_role or ""),
        "kind": kind,
        "verified": False,
        "text": body,
        "evidence": ev,
        "error": _clip(error, 200),
    }
    return append(workspace_dir, row)


def open_step(workspace_dir: str | None, *, role: str = "", goal: str = "") -> dict | None:
    """取一条在途 step：优先同角色，其次任意角色（供收尾兜底使用）。"""
    rows = records(workspace_dir)
    done = {str(r.get("step") or "") for r in rows if r.get("type") == "result"}
    steps = [r for r in rows if r.get("type") == "step" and str(r.get("id")) not in done]
    for step in reversed(steps):
        if role and str(step.get("role")) == str(role):
            return step
    if not role and goal:
        for step in reversed(steps):
            if str(step.get("goal") or "") == str(goal):
                return step
    return steps[-1] if steps and not role else None


def coverage_status(workspace_dir: str | None, key: str) -> dict:
    """覆盖键是否已经测过（用于阻止重复派工）。

    返回 {"taken": bool, "kind": str, "summary": str}。
    """
    key = str(key or "").strip()
    if not key:
        return {"taken": False, "kind": "", "summary": ""}
    rows = records(workspace_dir)
    step_ids = {
        str(r.get("id")) for r in rows
        if r.get("type") == "step" and str(r.get("coverage_key") or "") == key
    }
    if not step_ids:
        return {"taken": False, "kind": "", "summary": ""}
    results = [r for r in rows if r.get("type") == "result" and str(r.get("step")) in step_ids]
    if not results:
        return {"taken": False, "kind": "", "summary": ""}
    last = results[-1]
    return {
        "taken": True,
        "kind": str(last.get("kind") or ""),
        "summary": _clip(str(last.get("text") or ""), 160),
    }


# ---------------------------------------------------------------- 投影


def _dedupe(items: list[str], *, limit: int) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        head = item[:60]
        if head in seen:
            continue
        seen.add(head)
        out.append(item)
        if len(out) >= limit:
            break
    return out


def project(
    workspace_dir: str | None,
    *,
    budget_bytes: int = DEFAULT_BUDGET,
    max_facts: int = 12,
    max_deadends: int = 6,
    max_steps: int = 6,
) -> str:
    """把台账渲染成有界投影（给 lead / worker 的共享现场）。

    只放"结论"，不放对话：已确认事实（claimed，未引擎确认）→ 死路 → 在途步骤。
    """
    if not enabled():
        return ""
    rows = records(workspace_dir)
    if not rows:
        return ""
    steps = {str(r.get("id")): r for r in rows if r.get("type") == "step"}
    results = [r for r in rows if r.get("type") == "result"]

    facts = _dedupe(
        [
            "- " + _clip(str(r.get("text") or ""), 220)
            + (f"（证据: {', '.join(r.get('evidence') or [])}）" if r.get("evidence") else "")
            for r in results
            if r.get("kind") == "fact"
        ],
        limit=max_facts,
    )
    deadends = _dedupe(
        ["- " + _clip(str(r.get("text") or ""), 200) for r in results if r.get("kind") == "deadend"],
        limit=max_deadends,
    )
    finished = {str(r.get("step") or "") for r in results}
    pending = [
        f"- [{sid}] {_clip(str(step.get('role') or ''), 24)}：{_clip(str(step.get('goal') or ''), 80)}"
        for sid, step in list(steps.items())[-max_steps:]
        if sid not in finished
    ]
    keys = {str(s.get("coverage_key") or "") for s in steps.values()} - {""}

    blocks: list[str] = [
        "## 共享事实板（本局结论，不是对话摘要）",
        "这是队友已经交出的结论；**不要重新验证已确认的事实，也不要重测已排除的方向**。"
        "要细节就用工具读证据文件或问图上对应的步骤。",
    ]
    if facts:
        blocks.append("### 已确认（claimed，未经引擎复核）\n" + "\n".join(facts))
    if deadends:
        blocks.append("### 已排除（有界否定：只覆盖括号里的测试范围）\n" + "\n".join(deadends))
    if pending:
        blocks.append("### 在途\n" + "\n".join(pending))
    if keys:
        blocks.append(f"### 覆盖键\n已测 {len(keys)} 条；新指派请换一个未测的维度。")

    text = "\n\n".join(blocks)
    if len(text.encode("utf-8")) <= budget_bytes:
        return text
    # 超预算：先砍事实条数，再整体截断（台账本体不受影响）。
    for cap in (8, 5, 3, 1):
        trimmed = _dedupe(facts, limit=cap)
        blocks2 = list(blocks)
        for idx, block in enumerate(blocks2):
            if block.startswith("### 已确认"):
                blocks2[idx] = "### 已确认（claimed，未经引擎复核）\n" + "\n".join(trimmed)
        text = "\n\n".join(blocks2)
        if len(text.encode("utf-8")) <= budget_bytes:
            return text
    raw = text.encode("utf-8")[: max(0, budget_bytes - 20)]
    return raw.decode("utf-8", "ignore") + "…（截断）"


def stats(workspace_dir: str | None) -> dict:
    rows = records(workspace_dir)
    steps = [r for r in rows if r.get("type") == "step"]
    results = [r for r in rows if r.get("type") == "result"]
    kinds: dict[str, int] = {}
    for row in results:
        key = str(row.get("kind") or "unknown")
        kinds[key] = kinds.get(key, 0) + 1
    return {
        "steps": len(steps),
        "results": len(results),
        "kinds": kinds,
        "with_evidence": sum(1 for r in results if r.get("evidence")),
    }
