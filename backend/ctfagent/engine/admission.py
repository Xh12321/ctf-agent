"""选题准入打分（2026-12-24，Muteki 拆解 · 最后一个引擎侧差距）。

## 为什么需要它

`benchmark.schedule_fill_ids` 现在只做**排序**：先覆盖没跑过的，覆盖完按
"先易后难"、"多旗题优先"。它是字典序，不是分数 —— 于是所有信号都只能各占一级，
没办法权衡。8 小时 / 3 车道 / 50 题的实际决策是：

> 空槽出现时，这 40 分钟该给哪道题？

muteki（v2 榜首满分）的答案是**准入打分**（`runs/admission.rs`）：

| 信号 | muteki 权重 | 它的意思 |
|---|---|---|
| `near_solve` | +500 | 已经推进到接近拿下的题，优先回填 —— 它是**已投入的沉没成本**，比别人从零开始更可能出旗 |
| `difficulty_priority` | `90 − 45·d` | 难度 0 档 90 分，每档掉 45 分 |
| `recent_failure` | −50 | 刚干跑过（attempts 有、flag 没涨）的题往后压 |
| `dry_defer_waves` | 4 波 | 干跑的题先别回来，压 4 轮再试 |

## 我们的做法与不做的部分

- **只重排桶内顺序，不动桶的结构**。现有"覆盖期只开没跑过的题"是硬规则（
  2026-12-12 审计 §11 的结论：8h 任务的总旗数取决于先啃简单题，没跑过的题被
  已尝试的题挤掉是最贵的错误）。打分只在同一桶里排，所以不会把 fresh 题饿死。
- **`dry_defer_waves` 做不了严格的"波"**：我们的调度器没有波次计数器，只有
  `attempts` / `progress`。这里用"每次干跑扣一档、最多扣两档"来近似，
  并明确写在这里，不假装等价。
- **旗总数未知时怎么办**：`progress > 0` 但 `flag_count` 没采到时，比例按 0.5 计
  （既不是"完全没进展"也不是"马上拿下"），避免把"一面旗/未知总数"当成满分。

## 默认关

`admission_scored=False`。原因：开着会让 A 组的选题顺序变，而 A/B 还没跑过一次
干净基线；`eval_profile` 的自律是同一条 —— 先有可比的基线，再谈换旋钮。
打开方式：`CTF_AGENT_ADMISSION_SCORED=true`，它同时是 A/B 手册里的 E 组。
"""
from __future__ import annotations

import json
import sys
from typing import Any

# muteki `admission.rs` 的权重，按我们的量纲取整：分数只用于相对排序，
# 绝对值没有意义，所以宁可写死成常量并在测试里锁住，不要散落在调用点。
W_NEAR_SOLVE = 500
W_DIFFICULTY_BASE = 90
W_DIFFICULTY_STEP = 45
W_DRY = 50
W_MULTI_FLAG = 12
DRY_CAP = 2
UNKNOWN_RATIO = 0.5
UNKNOWN_DIFFICULTY = 3


def difficulty_rank(item: dict) -> int:
    """难度档位：easy=0 < medium=1 < hard=2 < 未知=3。"""
    raw = str(((item.get("config") or {}) if isinstance(item, dict) else {}).get("difficulty") or "")
    return {"easy": 0, "medium": 1, "hard": 2}.get(raw.strip().lower(), UNKNOWN_DIFFICULTY)


def flag_count(item: dict) -> int:
    """题目声明了几面旗（0 = 未采到）。"""
    try:
        return max(0, int(((item.get("config") or {}) if isinstance(item, dict) else {}).get("flag_count") or 0))
    except (TypeError, ValueError):
        return 0


def near_solve_ratio(progress: int, total_flags: int) -> float:
    """离拿下还有多远：0 = 没进展，1 = 齐了。

    旗总数已知时按比例；未知时"有进展"记 0.5 —— 见模块头"不做的部分"。
    """
    got = max(0, int(progress or 0))
    if got <= 0:
        return 0.0
    total = int(total_flags or 0)
    if total <= 0:
        return UNKNOWN_RATIO
    return min(1.0, got / float(total))


def score(
    item: dict,
    *,
    progress: int = 0,
    attempts: int = 0,
    difficulty_first: bool = True,
) -> tuple[float, list[str]]:
    """给一道候选题打分，返回 (分数, 人话理由)。

    纯函数：同样输入永远同样输出，不读 settings、不碰库 —— 这样测试可以锁住
    "为什么这道题排在前面"，而不是只能靠跑一遍看结果。
    """
    parts: list[str] = []
    total = 0.0

    if difficulty_first:
        d = difficulty_rank(item)
        base = W_DIFFICULTY_BASE - W_DIFFICULTY_STEP * min(d, UNKNOWN_DIFFICULTY)
        total += base
        label = {0: "easy", 1: "medium", 2: "hard"}.get(d, "未知难度")
        parts.append(f"{label} {base:+.0f}")

    ratio = near_solve_ratio(progress, flag_count(item))
    if ratio > 0:
        bonus = W_NEAR_SOLVE * ratio
        total += bonus
        parts.append(f"接近拿下 {ratio:.0%} {bonus:+.0f}")

    dry = max(0, int(attempts or 0)) if max(0, int(progress or 0)) <= 0 else 0
    if dry > 0:
        penalty = W_DRY * min(dry, DRY_CAP)
        total -= penalty
        parts.append(f"干跑 {dry} 次 {-penalty:+.0f}")

    extra_flags = max(0, flag_count(item) - 1)
    if extra_flags > 0:
        bonus = W_MULTI_FLAG * extra_flags
        total += bonus
        parts.append(f"多旗 {extra_flags} 面 {bonus:+.0f}")

    return total, parts


def rank(
    pool: list[dict],
    *,
    progress: dict[str, int] | None = None,
    attempts: dict[str, int] | None = None,
    difficulty_first: bool = True,
) -> list[tuple[str, float, list[str]]]:
    """按分数降序排一遍（稳定：同分保持原顺序）。返回 (id, 分数, 理由)。"""
    prog = progress or {}
    att = attempts or {}
    rows: list[tuple[str, float, list[str]]] = []
    for item in pool or []:
        sid = str(item.get("id") or "")
        if not sid:
            continue
        sc, why = score(
            item,
            progress=int(prog.get(sid, 0) or 0),
            attempts=int(att.get(sid, 0) or 0),
            difficulty_first=difficulty_first,
        )
        rows.append((sid, sc, why))
    rows.sort(key=lambda r: -r[1])
    return rows


def explain(
    pool: list[dict],
    *,
    progress: dict[str, int] | None = None,
    attempts: dict[str, int] | None = None,
    difficulty_first: bool = True,
) -> str:
    """渲染成表：谁排前面、为什么。用于跑之前判断打分是否符合直觉。"""
    rows = rank(pool, progress=progress, attempts=attempts, difficulty_first=difficulty_first)
    if not rows:
        return "准入打分：没有候选题。"
    width = max(len(r[0]) for r in rows)
    lines = ["准入打分（分高者先占槽）："]
    for sid, sc, why in rows:
        reason = "；".join(why) or "无信号"
        lines.append(f"  {sid:<{width}}  {sc:>7.0f}  {reason}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    """CLI：`python -m backend.ctfagent.admission 池子.json [--json]`。

    JSON 形如 `{"pool": [{"id": ..., "config": {"difficulty": "easy", "flag_count": 2}}],
    "progress": {"id": 1}, "attempts": {"id": 2}}`，缺哪个字段就按默认值算。
    """
    args = list(sys.argv[1:] if argv is None else argv)
    as_json = "--json" in args
    paths = [a for a in args if not a.startswith("--")]
    if not paths:
        print("用法：python -m backend.ctfagent.admission <池子.json> [--json]")
        return 2
    try:
        data: Any = json.loads(open(paths[0], encoding="utf-8").read())
    except Exception as exc:
        print(f"读不动 {paths[0]}：{exc}")
        return 2
    pool = data.get("pool") if isinstance(data, dict) else data
    prog = (data.get("progress") if isinstance(data, dict) else {}) or {}
    att = (data.get("attempts") if isinstance(data, dict) else {}) or {}
    if as_json:
        rows = rank(pool or [], progress=prog, attempts=att)
        print(json.dumps([{"id": r[0], "score": r[1], "why": r[2]} for r in rows], ensure_ascii=False, indent=2))
        return 0
    print(explain(pool or [], progress=prog, attempts=att))
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
