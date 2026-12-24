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
4. `fact` 写进来时一律 `verified=False`：worker 的自我陈述是"主张"，不是"证据"。
   引擎侧做**确定性复核**（L2）：证据文件真实存在且非空 / 事实里的关键串在证据里
   命中 / 两个不同角色独立报告一致 → 追加一条 `verify` 行把这条升级成已核。
   复核结果单独成行，不覆写原记录（append-only 不变）。
5. 连续 `board_challenge_after` 步没有新事实时，投影里追加**挑战者**段落：让 lead
   要么作废一条过时结论（`supersede`），要么换异构角色 + 全新覆盖键——这是 muteki
   Challenger 的最小版本（它用 ≥6 步 + `peek_step` + `supersede_fact`）。
"""
from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path

BOARD_NAME = "board.jsonl"
# 复核时只读证据文件的前若干字节：足够判断"引文命中"，又不至于把大 pcap 读进内存。
EVIDENCE_HEAD_BYTES = 4096
# 一次投影最多复核多少条历史结论（新点进来的为 0，历史积压分批消化）。
VERIFY_BATCH = 8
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


# ---------------------------------------------------------------- 复核（L2）

# "引文命中"用词覆盖率判定：事实里 ≥4 字符的词有多少能在证据文件开头找到。
# 比"某个长 token 命中"稳：真实日志里事实往往是多词短语，而不是一个 32 位 hash。
_TOKEN_RE = re.compile(r"[A-Za-z0-9_./:-]{4,}")
QUOTE_HIT_RATIO = 0.6


def _verify_enabled() -> bool:
    try:
        from ..config import settings

        return bool(getattr(settings, "board_verify_enabled", True))
    except Exception:
        return True


def _workspace_file(workspace_dir: str | None, rel: str) -> Path | None:
    """把台账里的证据路径解析成工作区内的真实文件（越界的一律不认）。"""
    ws = str(workspace_dir or "").strip()
    if not ws:
        return None
    try:
        root = Path(ws).resolve()
        target = (root / str(rel)).resolve()
        target.relative_to(root)  # 拒绝 ../ 与绝对路径逃逸
    except Exception:
        return None
    try:
        return target if target.is_file() and target.stat().st_size > 0 else None
    except Exception:
        return None


def _quote_hit(paths: list[Path], text: str) -> str:
    """事实里的词是否真有出处。返回命中的文件名（未命中返回空串）。

    覆盖率 ≥ `QUOTE_HIT_RATIO` 才算命中：证据文件是 worker 自己产出的日志，
    它把结论里的关键短语写进去，说明这条结论确实来自那次观测，而不是凭空总结。
    """
    tokens: list[str] = []
    for word in _TOKEN_RE.findall(str(text or "")):
        low = word.lower()
        if low not in tokens:
            tokens.append(low)
    tokens = tokens[:12]
    if len(tokens) < 2:
        return ""
    for path in paths:
        try:
            head = path.read_bytes()[:EVIDENCE_HEAD_BYTES].decode("utf-8", "replace").lower()
        except Exception:
            continue
        matched = sum(1 for token in tokens if token in head)
        if matched / len(tokens) >= QUOTE_HIT_RATIO:
            return path.name
    return ""


def _norm_fact(text: str) -> str:
    return re.sub(r"[^0-9a-z\u4e00-\u9fff]+", "", str(text or "").lower())[:60]


def _verify_reason(
    workspace_dir: str | None, row: dict, results: list[dict],
) -> tuple[bool, str]:
    """对一条 fact 做确定性复核，返回 (verified, reason)。

    判据（任一条成立即算已核）：
    1. 证据在工作区里真实存在且非空 —— worker 必须真产出过文件；
    2. 同一结论被**另一个角色**独立报告过（两路一致）。
    "关键串命中证据开头"只用来加强(1)的说明，不单独成立。
    """
    paths = [p for p in (
        _workspace_file(workspace_dir, ev) for ev in (row.get("evidence") or [])
    ) if p is not None]
    if paths:
        hit = _quote_hit(paths, str(row.get("text") or ""))
        names = "、".join(p.name for p in paths[:2])
        return True, f"证据存在（{names}{'，引文命中' if hit else ''}）"
    norm = _norm_fact(row.get("text"))
    role = str(row.get("role") or "")
    if norm:
        for other in results:
            if other is row or str(other.get("kind")) != "fact":
                continue
            if str(other.get("role") or "") == role:
                continue
            if _norm_fact(other.get("text")) == norm:
                return True, f"两路独立报告一致（{role or '?'} / {other.get('role') or '?'}）"
    return False, "仅 worker 自述，未核对"


def verify_results(workspace_dir: str | None, *, limit: int = VERIFY_BATCH) -> int:
    """给还没复核过的 fact 追加 `verify` 行。返回本次复核条数。永不抛异常。"""
    if not enabled() or not _verify_enabled():
        return 0
    try:
        rows = records(workspace_dir)
        if not rows:
            return 0
        done = {str(r.get("step") or "") for r in rows if r.get("type") == "verify"}
        results = [r for r in rows if r.get("type") == "result"]
        todo = [
            r for r in results
            if str(r.get("kind")) == "fact" and str(r.get("step") or "") not in done
        ][: max(0, int(limit))]
        count = 0
        for row in todo:
            ok, reason = _verify_reason(workspace_dir, row, results)
            if append(workspace_dir, {
                "type": "verify",
                "step": str(row.get("step") or ""),
                "verified": bool(ok),
                "reason": _clip(reason, 160),
            }) is not None:
                count += 1
        return count
    except Exception:
        return 0


def _verify_map(rows: list[dict]) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for row in rows:
        if row.get("type") != "verify":
            continue
        out[str(row.get("step") or "")] = {
            "verified": bool(row.get("verified")),
            "reason": str(row.get("reason") or ""),
        }
    return out


# ---------------------------------------------------------------- 作废 / 挑战者


def fact_state(workspace_dir: str | None, ref: str) -> dict:
    """某一步的结论状态：{"kind", "verified", "text"}（找不到返回空 kind）。

    给"能不能自动作废"这类决策用：已核事实不允许被模型一句话退掉。
    """
    ref = str(ref or "").strip()
    if not ref:
        return {"kind": "", "verified": False, "text": ""}
    try:
        rows = records(workspace_dir)
    except Exception:
        return {"kind": "", "verified": False, "text": ""}
    hit = None
    for row in rows:
        if row.get("type") == "result" and str(row.get("step") or "") == ref:
            hit = row
    if hit is None:
        return {"kind": "", "verified": False, "text": ""}
    state = _verify_map(rows).get(ref) or {}
    return {
        "kind": str(hit.get("kind") or ""),
        "verified": bool(state.get("verified")),
        "text": str(hit.get("text") or ""),
    }


def supersede(workspace_dir: str | None, ref: str, *, reason: str = "", role: str = "") -> dict | None:
    """退役一条过时结论（muteki 的 `submit-fact --supersedes`）。

    不删原记录：追加一条 `supersede` 行，投影里把被作废的事实挪进「已作废」。
    """
    if not enabled():
        return None
    ref = str(ref or "").strip()
    if not ref:
        return None
    return append(workspace_dir, {
        "type": "supersede",
        "ref": ref,
        "role": str(role or ""),
        "reason": _clip(reason, 200),
    })


def _superseded_map(rows: list[dict]) -> dict[str, str]:
    out: dict[str, str] = {}
    for row in rows:
        if row.get("type") != "supersede":
            continue
        out[str(row.get("ref") or "")] = str(row.get("reason") or "")
    return out


def challenge_threshold() -> int:
    try:
        from ..config import settings

        return max(2, int(getattr(settings, "board_challenge_after", 6) or 6))
    except Exception:
        return 6


def challenge_state(
    workspace_dir: str | None, *, after: int | None = None, limit: int = 6,
) -> dict:
    """连续多少步没有新事实（muteki Challenger 的触发条件）。

    两个维度都算停滞：

    - `since_fact`：距上一条 fact 的步数（传统的"没新结论"）；
    - `unproven_streak`：连续多少条 fact **声称有证据、但证据在工作区对不上**。

    第二个维度是 2026-12-24 合成回放（`liar` 场景）里发现的缺口：worker 每回合都交一条
    `FACT: ... | 证据: loot/x.txt`、文件却根本没写，`since_fact` 永远是 0 —— 挑战者一辈子
    不触发，我们就这样攒了一串没人核过的结论。

    注意它**不**惩罚"没写证据的普通结论"（`evidence` 为空）：那种情况 worker 没有声称
    任何证据，属于信息不全而不是说谎；把它也算停滞会让挑战者在正常推进时每 N 步乱插话。
    """
    threshold = int(after or challenge_threshold())
    empty = {
        "needed": False, "since_fact": 0, "unproven_streak": 0,
        "threshold": threshold, "roles": [], "steps": [],
    }
    try:
        rows = records(workspace_dir)
    except Exception:
        return empty
    steps = {str(r.get("id")): r for r in rows if r.get("type") == "step"}
    results = [r for r in rows if r.get("type") == "result"]
    if not results:
        return empty
    vmap = _verify_map(rows)

    last_fact = -1
    streak = 0
    unproven_rows: list[dict] = []
    for idx, row in enumerate(results):
        if str(row.get("kind")) != "fact":
            continue
        last_fact = idx
        sid = str(row.get("step") or "")
        verified = bool((vmap.get(sid) or {}).get("verified"))
        claims = bool(row.get("evidence"))
        if verified or not claims:
            streak = 0
            unproven_rows = []
        else:
            streak += 1
            unproven_rows.append(row)
    since = len(results) - 1 - last_fact

    stale_rows = unproven_rows[-max(1, limit):] if streak >= threshold else results[last_fact + 1:]
    stale: list[dict] = []
    roles: list[str] = []
    for row in list(stale_rows)[-max(1, limit):]:
        sid = str(row.get("step") or "")
        step = steps.get(sid) or {}
        role = str(row.get("role") or step.get("role") or "")
        if role and role not in roles:
            roles.append(role)
        stale.append({
            "id": sid,
            "role": role,
            "goal": str(step.get("goal") or "")[:120],
            "kind": str(row.get("kind") or ""),
            "text": _clip(str(row.get("text") or ""), 120),
        })
    return {
        "needed": since >= threshold or streak >= threshold,
        "since_fact": since,
        "unproven_streak": streak,
        "threshold": threshold,
        "roles": roles,
        "steps": stale,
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


def _challenge_block(workspace_dir: str | None) -> str:
    """连续无新事实时追加的挑战者段落（muteki Challenger 的最小版本）。"""
    try:
        state = challenge_state(workspace_dir)
    except Exception:
        return ""
    if not state.get("needed"):
        return ""
    roles = "、".join(state.get("roles") or []) or "未知角色"
    if int(state.get("unproven_streak") or 0) >= int(state.get("threshold") or 6):
        why = (
            f"连续 {state['unproven_streak']} 条结论**声称有证据但证据对不上**"
            "（退掉它们，或让工人重做并真的落证据）"
        )
    else:
        why = f"连续 {state['since_fact']} 步没有新事实"
    lines = [
        f"### 挑战者：{why}",
        f"最近这 {len(state.get('steps') or [])} 步都落在 {roles} 上，且没有产出可核实的结论——"
        "继续在同一角色上加注大概率只是换 payload 重试。",
    ]
    for step in (state.get("steps") or [])[-4:]:
        lines.append(
            f"- [{step.get('id') or '?'}] {step.get('role') or '?'}"
            f"（{step.get('kind') or '?'}）：{_clip(str(step.get('text') or step.get('goal') or ''), 90)}"
        )
    # 异构挑战者的结论（如果有）：它比这段通用提示具体得多，必须带上。
    try:
        rows = records(workspace_dir)
        last_fact = -1
        for idx, row in enumerate([r for r in rows if r.get("type") == "result"]):
            if str(row.get("kind")) == "fact":
                last_fact = idx
        chals = [r for r in rows if r.get("type") == "challenge"]
        if chals:
            last = chals[-1]
            lines.append(
                f"异构挑战者（{last.get('model') or '另一模型'}）判定={last.get('verdict') or '?'}："
                f"{_clip(str(last.get('reason') or ''), 100)}"
                + (f"；建议下一手：角色={last.get('next_role')}，覆盖键={last.get('next_coverage_key')}"
                   if last.get("next_role") or last.get("next_coverage_key") else "")
                + (f"；已退掉未核结论 {'、'.join(str(x) for x in (last.get('superseded') or [])[:3])}"
                   if last.get("superseded") else "")
            )
        _ = last_fact
    except Exception:
        pass
    lines.append(
        "下一步至少做一件：① 如果上面某条事实已被证伪，用 `delegate(supersedes=\"<步骤id>\", "
        "supersede_reason=\"<为什么作废>\")` 退掉它；② 换一个**不在上面这些角色里**的角色，"
        "并给一个全新的 coverage_key；③ 若判定该方向整体不可行，落一条 `DEADEND: <范围> / <观测>` 收口。"
    )
    return "\n".join(lines)


def project(
    workspace_dir: str | None,
    *,
    budget_bytes: int = DEFAULT_BUDGET,
    max_facts: int = 12,
    max_deadends: int = 6,
    max_steps: int = 6,
    include_challenge: bool = True,
) -> str:
    """把台账渲染成有界投影（给 lead / worker 的共享现场）。

    只放"结论"，不放对话：已确认事实（claimed，未引擎确认）→ 死路 → 在途步骤。
    """
    if not enabled():
        return ""
    # 每次投影顺手复核一小批历史结论（新增的为 0 成本；历史积压分批消化）。
    try:
        verify_results(workspace_dir)
    except Exception:
        pass
    rows = records(workspace_dir)
    if not rows:
        return ""
    steps = {str(r.get("id")): r for r in rows if r.get("type") == "step"}
    results = [r for r in rows if r.get("type") == "result"]
    vmap = _verify_map(rows)
    dead = _superseded_map(rows)

    def _fact_line(row: dict) -> str:
        sid = str(row.get("step") or "")
        state = vmap.get(sid) or {}
        mark = "✅ 已核" if state.get("verified") else "⚠️ 未核"
        note = str(state.get("reason") or "")
        line = f"- {mark}：" + _clip(str(row.get("text") or ""), 220)
        if row.get("evidence"):
            line += f"（证据: {', '.join(row.get('evidence') or [])}）"
        if note:
            line += f"［{note}］"
        return line

    live_facts = [r for r in results if r.get("kind") == "fact" and str(r.get("step") or "") not in dead]
    facts = _dedupe([_fact_line(r) for r in live_facts], limit=max_facts)
    retired = _dedupe(
        [
            "- " + _clip(str(r.get("text") or ""), 160)
            + (f"（作废原因: {_clip(dead.get(str(r.get('step') or '')), 80)}）"
               if dead.get(str(r.get("step") or "")) else "")
            for r in results
            if r.get("kind") == "fact" and str(r.get("step") or "") in dead
        ],
        limit=3,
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
        "这是队友已经交出的结论；**不要重新验证已核的事实，也不要重测已排除的方向**。"
        "标「未核」的只是某个工人的自述：可以直接用，但动手前用一次真实命令/请求确认。",
    ]
    if facts:
        blocks.append("### 已确认\n" + "\n".join(facts))
    if retired:
        blocks.append("### 已作废（被后续证据推翻，不要再当依据）\n" + "\n".join(retired))
    if deadends:
        blocks.append("### 已排除（有界否定：只覆盖括号里的测试范围）\n" + "\n".join(deadends))
    if pending:
        blocks.append("### 在途\n" + "\n".join(pending))
    if keys:
        blocks.append(f"### 覆盖键\n已测 {len(keys)} 条；新指派请换一个未测的维度。")
    # 挑战者段落只给 lead：它是"换异构角色 / 作废旧结论"的行动指令，而这两个动作
    # （delegate、supersedes）都是 lead 专属——发给工人只会让工人试一次被拒的工具。
    if include_challenge:
        challenge = _challenge_block(workspace_dir)
        if challenge:
            blocks.append(challenge)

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


def note_block(
    workspace_dir: str | None,
    *,
    kind: str,
    key: str = "",
    role: str = "",
    task: str = "",
    reason: str = "",
) -> dict | None:
    """记一次"被拒/被去重"的派工尝试。

    这是度量"动作重复率"的原始数据（2026-11-09 复盘：多会话并发时同一动作被重复
    执行 25%–70%）。被拒本身是收益，但要能量化，否则没法判断这套机制值不值得留。
    """
    if not enabled():
        return None
    return append(workspace_dir, {
        "type": "blocked",
        "kind": str(kind or "")[:24],
        "key": _clip(key, 120),
        "role": str(role or "")[:32],
        "task": _clip(task, 200),
        "reason": _clip(reason, 160),
    })


def metrics(workspace_dir: str | None) -> dict:
    """事实板的可观测指标（给控制台/复盘用，不写提示词）。"""
    empty = {
        "steps": 0, "results": 0, "kinds": {}, "verified": 0, "verified_ratio": 0.0,
        "repeated_facts": 0, "superseded": 0, "coverage_keys": 0,
        "reused_coverage_keys": 0, "blocked": 0, "blocked_by": {},
        "repeat_rate": 0.0, "since_fact": 0, "challenge_needed": False,
        "challenges": 0, "challenge_pivots": 0,
    }
    # 指标要能反映"复核后"的真相：像投影一样顺手复核一批（幂等，已复核的跳过）。
    try:
        verify_results(workspace_dir)
    except Exception:
        pass
    try:
        rows = records(workspace_dir)
    except Exception:
        return empty
    if not rows:
        return empty
    steps = [r for r in rows if r.get("type") == "step"]
    results = [r for r in rows if r.get("type") == "result"]
    blocked = [r for r in rows if r.get("type") == "blocked"]
    kinds: dict[str, int] = {}
    for row in results:
        key = str(row.get("kind") or "unknown")
        kinds[key] = kinds.get(key, 0) + 1
    vmap = _verify_map(rows)
    facts = [r for r in results if str(r.get("kind")) == "fact"]
    verified = sum(
        1 for r in facts if (vmap.get(str(r.get("step") or "")) or {}).get("verified")
    )
    # 同一条事实被不同步骤重复报告了几次（除首次以外都算重复）
    seen: dict[str, int] = {}
    repeated = 0
    for row in facts:
        norm = _norm_fact(row.get("text"))
        if not norm:
            continue
        if norm in seen:
            repeated += 1
        seen[norm] = seen.get(norm, 0) + 1
    keys: dict[str, int] = {}
    for row in steps:
        key = str(row.get("coverage_key") or "")
        if key:
            keys[key] = keys.get(key, 0) + 1
    blocked_by: dict[str, int] = {}
    for row in blocked:
        kind = str(row.get("kind") or "unknown")
        blocked_by[kind] = blocked_by.get(kind, 0) + 1
    attempts = len(steps) + len(blocked)
    challenge = challenge_state(workspace_dir)
    return {
        "steps": len(steps),
        "results": len(results),
        "kinds": kinds,
        "verified": verified,
        "verified_ratio": round(verified / len(facts), 3) if facts else 0.0,
        "repeated_facts": repeated,
        "superseded": len(_superseded_map(rows)),
        "coverage_keys": len(keys),
        "reused_coverage_keys": sum(1 for n in keys.values() if n > 1),
        "blocked": len(blocked),
        "blocked_by": blocked_by,
        # 重复动作率：被拦下的重复派工 / 全部派工尝试（含被拦下的）
        "repeat_rate": round(len(blocked) / attempts, 3) if attempts else 0.0,
        "since_fact": int(challenge.get("since_fact") or 0),
        "unproven_streak": int(challenge.get("unproven_streak") or 0),
        "challenge_needed": bool(challenge.get("needed")),
        "challenges": len([r for r in rows if r.get("type") == "challenge"]),
        "challenge_pivots": len([
            r for r in rows if r.get("type") == "challenge"
            and str(r.get("verdict") or "") != "continue"
        ]),
    }


def stats(workspace_dir: str | None) -> dict:
    rows = records(workspace_dir)
    steps = [r for r in rows if r.get("type") == "step"]
    results = [r for r in rows if r.get("type") == "result"]
    kinds: dict[str, int] = {}
    for row in results:
        key = str(row.get("kind") or "unknown")
        kinds[key] = kinds.get(key, 0) + 1
    vmap = _verify_map(rows)
    dead = _superseded_map(rows)
    challenge = challenge_state(workspace_dir)
    return {
        "steps": len(steps),
        "results": len(results),
        "kinds": kinds,
        "with_evidence": sum(1 for r in results if r.get("evidence")),
        "verified": sum(1 for v in vmap.values() if v.get("verified")),
        "superseded": len(dead),
        "since_fact": challenge.get("since_fact", 0),
        "challenge_needed": bool(challenge.get("needed")),
    }
