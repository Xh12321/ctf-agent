"""事实板机制的离线消融（A/B）报告（2026-12-24）。

## 为什么需要

前面几层（共享事实板 / 引擎侧复核 / 挑战者 / campaign）都带开关，但**开关只在运行时
起作用**：跑完一轮之后，你没有办法回答"如果当时关掉挑战者，会少发生什么"。
没有这个数字，就只剩"感觉好一些"，而这正是 2026-12-12 审计点名的问题：
「现在能证明的是『11 条全开 > 自己 3 天前』，不能证明是哪一条带来的。」

## 做法：从台账里反算"每个机制本来能拦下多少"

事实板是 append-only 的，所以**即使某个机制当时关着，它该拦的东西仍然留在台账里**：

| 机制 | 反算口径 | 台账依据 |
| --- | --- | --- |
| L1 覆盖键去重 | 同一 `coverage_key` 被第 2 次及以后使用的次数 | `step.coverage_key` |
| L1 队列去重 | 同角色 + 同任务文本的重复派工 | `step.role` / `step.goal` |
| L2 引擎侧复核 | ① 从没被复核通过的事实数 ② 声称的证据文件不存在（或空）的事实数 | `result` + `verify` + 工作区文件 |
| L2 挑战者 | 按运行时同样的冷却规则（连续 N 步无新事实 → 触发一次）数出来的停滞窗口数 | `result.kind` 序列 |
| L2 campaign 续跑 | 已拿到的 flag 数与题目总旗数的差 | 台账之外，本报告只统计"能否判定" |

这些数字是**上界**：它说明"这些机制本来有活干"，不等于"干了就一定涨分"。真正的收益
仍然要靠同一批题的开/关两轮对比；本报告的价值是让你知道该盯哪几轮、以及某些机制在你的
打法下是不是根本没有触发机会（那就不值得再为它加复杂度）。

## 用法

```bash
# 单个工作区
python -m backend.ctfagent.board_ablation backend/data/workspaces/<pid>
# 整个评测父项目（自动下钻一层子项目）
python -m backend.ctfagent.board_ablation --root backend/data/workspaces --json
```

输出：每题一行 + 汇总一行；`--json` 给机器 diff 用（可以做"改代码前后"的两次对比）。
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

BOARD_NAME = "board.jsonl"


# ---------------------------------------------------------------- 单题分析


def _normalize(text: str) -> str:
    import re

    return re.sub(r"[^0-9a-z\u4e00-\u9fff]+", "", str(text or "").lower())[:60]


def _plateau_windows(results: list[dict], threshold: int) -> int:
    """按运行时同样的冷却规则数停滞窗口（每凑满 threshold 步无新事实算一次）。"""
    if threshold <= 0:
        return 0
    count = 0
    since = 0
    for row in results:
        if row.get("type") not in (None, "result"):
            # 直接喂 records() 全量也安全：step/verify/blocked 行不参与停滞计数。
            continue
        if str(row.get("kind")) == "fact":
            since = 0
            continue
        since += 1
        if since >= threshold:
            count += 1
            since = 0  # 挑战者跑过之后重新计数（与 should_challenge 的冷却一致）
    return count


def analyze(workspace_dir: str, *, threshold: int | None = None) -> dict:
    """分析一个工作区：实际发生了什么 + 各机制本来能拦下多少。"""
    from .agents import board

    ws = str(workspace_dir or "")
    if threshold is None:
        threshold = board.challenge_threshold()
    # 先跑一轮引擎侧复核：否则"未核事实"会把其实能核实的也算进去。
    try:
        board.verify_results(ws)
    except Exception:
        pass
    rows = board.records(ws)
    name = Path(ws).name if ws else ""
    if not rows:
        return {
            "workspace": ws, "name": name, "empty": True,
            "steps": 0, "results": 0, "kinds": {}, "blocked": {}, "challenges": 0,
            "would_block_coverage": 0, "would_block_duplicate": 0,
            "would_flag_unverified": 0, "would_flag_missing_evidence": 0,
            "would_challenge": 0, "verified": 0, "repeated_facts": 0,
        }

    steps = [r for r in rows if r.get("type") == "step"]
    results = [r for r in rows if r.get("type") == "result"]
    blocked = [r for r in rows if r.get("type") == "blocked"]
    challenges = [r for r in rows if r.get("type") == "challenge"]

    kinds: dict[str, int] = {}
    for row in results:
        key = str(row.get("kind") or "unknown")
        kinds[key] = kinds.get(key, 0) + 1

    blocked_by: dict[str, int] = {}
    for row in blocked:
        key = str(row.get("kind") or "unknown")
        blocked_by[key] = blocked_by.get(key, 0) + 1

    # L1 覆盖键去重：同一键第二次及以后的使用（运行时会被拒派）
    key_counts: dict[str, int] = {}
    for row in steps:
        key = str(row.get("coverage_key") or "").strip()
        if not key:
            continue
        key_counts[key] = key_counts.get(key, 0) + 1
    would_block_coverage = sum(n - 1 for n in key_counts.values() if n > 1)

    # L1 队列去重：同角色 + 同任务文本
    role_task: dict[tuple[str, str], int] = {}
    for row in steps:
        pair = (str(row.get("role") or ""), str(row.get("goal") or ""))
        if not pair[1]:
            continue
        role_task[pair] = role_task.get(pair, 0) + 1
    would_block_duplicate = sum(n - 1 for n in role_task.values() if n > 1)

    # L2 复核：未核事实 + 证据文件不存在/为空
    from .agents import board as _b

    verified_map = _b._verify_map(rows)  # noqa: SLF001 - 同包内部工具
    facts = [r for r in results if str(r.get("kind")) == "fact"]
    unverified = [
        r for r in facts
        if not (verified_map.get(str(r.get("step") or "")) or {}).get("verified")
    ]
    missing = [
        r for r in facts
        if r.get("evidence") and not any(
            _b._workspace_file(ws, ev) is not None  # noqa: SLF001
            for ev in (r.get("evidence") or [])
        )
    ]

    # 事实重复：同一结论被不同步骤重复报告
    seen: dict[str, int] = {}
    repeated = 0
    for row in facts:
        norm = _normalize(str(row.get("text") or ""))
        if not norm:
            continue
        if norm in seen:
            repeated += 1
        seen[norm] = seen.get(norm, 0) + 1

    metrics = _b.metrics(ws)
    return {
        "workspace": ws,
        "name": name,
        "empty": False,
        "steps": len(steps),
        "results": len(results),
        "kinds": kinds,
        "blocked": blocked_by,
        "challenges": len(challenges),
        "verified": int(metrics.get("verified") or 0),
        "verified_ratio": float(metrics.get("verified_ratio") or 0),
        "repeat_rate": float(metrics.get("repeat_rate") or 0),
        # —— 反算：这些机制本来有活干吗 ——
        "would_block_coverage": would_block_coverage,
        "would_block_duplicate": would_block_duplicate,
        "would_flag_unverified": len(unverified),
        "would_flag_missing_evidence": len(missing),
        "would_challenge": _plateau_windows(results, int(threshold)),
        "repeated_facts": repeated,
        "coverage_keys": len(key_counts),
        "threshold": int(threshold),
    }


# ---------------------------------------------------------------- 汇总与渲染


def _sum(items: list[dict], key: str) -> int:
    return sum(int(it.get(key) or 0) for it in items if not it.get("empty"))


def aggregate(items: list[dict]) -> dict:
    live = [it for it in items if not it.get("empty")]
    total_attempts = _sum(live, "steps") + sum(
        int(sum((it.get("blocked") or {}).values())) for it in live
    )
    blocked = sum(int(sum((it.get("blocked") or {}).values())) for it in live)
    return {
        "questions": len(live),
        "empty_boards": len(items) - len(live),
        "steps": _sum(live, "steps"),
        "results": _sum(live, "results"),
        "verified": _sum(live, "verified"),
        "blocked": blocked,
        "challenges": _sum(live, "challenges"),
        "repeat_rate": round(blocked / total_attempts, 3) if total_attempts else 0.0,
        "would_block_coverage": _sum(live, "would_block_coverage"),
        "would_block_duplicate": _sum(live, "would_block_duplicate"),
        "would_flag_unverified": _sum(live, "would_flag_unverified"),
        "would_flag_missing_evidence": _sum(live, "would_flag_missing_evidence"),
        "would_challenge": _sum(live, "would_challenge"),
        "repeated_facts": _sum(live, "repeated_facts"),
    }


def verdict(agg: dict) -> str:
    """一句人话：这些机制在这批题上到底有没有活干。"""
    hits = {
        "覆盖键去重": int(agg.get("would_block_coverage") or 0),
        "队列去重": int(agg.get("would_block_duplicate") or 0),
        "引擎复核（未核事实）": int(agg.get("would_flag_unverified") or 0),
        "引擎复核（证据缺失）": int(agg.get("would_flag_missing_evidence") or 0),
        "异构挑战者": int(agg.get("would_challenge") or 0),
    }
    fired = [k for k, v in hits.items() if v > 0]
    if not agg.get("questions"):
        return "没有可分析的台账（board.jsonl 不存在或为空）：这批题根本没开事实板。"
    if not fired:
        return (
            f"{agg['questions']} 题、{agg['steps']} 步：五个机制**一次都没有触发机会**——"
            "这说明这批题的重复/停滞不在这些维度上，继续加复杂度收益很低。"
        )
    parts = "、".join(f"{k} ×{hits[k]}" for k in fired)
    idle = [k for k in hits if k not in fired]
    tail = f"；没触发的：{'、'.join(idle)}" if idle else ""
    return f"{agg['questions']} 题、{agg['steps']} 步：本来有活干的是 {parts}{tail}。"


def render_table(items: list[dict]) -> str:
    agg = aggregate(items)
    head = (
        f"{'题目':<22}{'步':>4}{'事实':>5}{'已核':>5}{'拦':>4}{'复算拦':>7}"
        f"{'挑战者':>7}{'停滞窗':>7}"
    )
    lines = [head, "-" * len(head)]
    for it in items:
        if it.get("empty"):
            continue
        facts = int((it.get("kinds") or {}).get("fact") or 0)
        lines.append(
            f"{str(it.get('name') or '')[:20]:<22}"
            f"{int(it.get('steps') or 0):>4}"
            f"{facts:>5}"
            f"{int(it.get('verified') or 0):>5}"
            f"{sum((it.get('blocked') or {}).values()):>4}"
            f"{int(it.get('would_block_coverage') or 0) + int(it.get('would_block_duplicate') or 0):>7}"
            f"{int(it.get('challenges') or 0):>7}"
            f"{int(it.get('would_challenge') or 0):>7}"
        )
    lines.append("")
    lines.append(
        f"合计：{agg['questions']} 题 / {agg['steps']} 步 / 已核 {agg['verified']} / "
        f"重复动作率 {agg['repeat_rate']:.0%} / 挑战者 {agg['challenges']} 次"
    )
    lines.append(f"反算：覆盖键去重 ×{agg['would_block_coverage']}，"
                 f"队列去重 ×{agg['would_block_duplicate']}，"
                 f"未核事实 ×{agg['would_flag_unverified']}，"
                 f"证据缺失 ×{agg['would_flag_missing_evidence']}，"
                 f"停滞窗 ×{agg['would_challenge']}")
    lines.append(f"结论：{verdict(agg)}")
    return "\n".join(lines)


# ---------------------------------------------------------------- 入口


def find_boards(root: str) -> list[str]:
    """在 root 下找 board.jsonl（root 自己 + 一层子目录，够覆盖评测父项目结构）。"""
    base = Path(str(root or ""))
    if not base.exists():
        return []
    if (base / BOARD_NAME).is_file():
        return [str(base)]
    out: list[str] = []
    try:
        for child in sorted(base.iterdir()):
            if child.is_dir() and (child / BOARD_NAME).is_file():
                out.append(str(child))
    except Exception:
        return out
    return out


def report(paths: list[str], *, threshold: int | None = None) -> dict:
    items: list[dict] = []
    for path in paths:
        for ws in (find_boards(path) or [str(path)]):
            items.append(analyze(ws, threshold=threshold))
    agg = aggregate(items)
    return {"items": items, "aggregate": agg, "verdict": verdict(agg)}


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    as_json = "--json" in args
    args = [a for a in args if a != "--json"]
    threshold = None
    if "--threshold" in args:
        idx = args.index("--threshold")
        try:
            threshold = int(args[idx + 1])
        except (IndexError, ValueError):
            threshold = None
        del args[idx:idx + 2]
    paths = [a for a in args if not a.startswith("--")]
    if not paths:
        try:
            from .config import settings

            paths = [str(settings.workspaces_dir)]
        except Exception:
            paths = []
    if not paths:
        print("用法：python -m backend.ctfagent.board_ablation <工作区或目录> [...] [--json]")
        return 2
    data = report(paths, threshold=threshold)
    if as_json:
        print(json.dumps(data, ensure_ascii=False, indent=2))
    else:
        print(render_table(data["items"]))
        print()
        for item in data["items"]:
            if item.get("empty"):
                continue
            hits = (
                int(item.get("would_block_coverage") or 0)
                + int(item.get("would_block_duplicate") or 0)
                + int(item.get("would_challenge") or 0)
            )
            if hits:
                print(f"  · {item.get('name')}: 覆盖键复用 ×{item['would_block_coverage']}、"
                      f"重复派工 ×{item['would_block_duplicate']}、"
                      f"停滞窗 ×{item['would_challenge']}、"
                      f"未核事实 ×{item['would_flag_unverified']}")
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
