"""题目级时间盒：按「分数 × 难度」给每题一个投入上限，到点必须交增量对照。

## 为什么（hideonbush 2026-12-12 那一轮，58 分钟 0/7）

那一轮的注意力分布不是按"增量/分"分的，是按"哪个面看起来更近"分的：

- 004 镜中人（900 分）：**763 次调用 / 29% 输出 / 50 分钟窗口**，到收口仍是 0 旗；
- 002 死手（800 分）：**90 次调用 / 7 分钟**就停了 —— 而这一题在 12-03 那轮是
  "读白盒 + 一条命令同时 kill -9 双实例"就一把过的；
- 001 人潮（500 分，两轮都没解）：140 次调用、14 分钟弃。

缺的不是"更努力"，是**每题一个"到点就该交账"的机制**：现在只有"连续无高质量进展轮数"
（一个全局计数），没有"这一题我投入了多少、换回了什么"。这个模块补的就是这条线：

    budget = 15 + 25 × (score/1000)，再乘难度系数（hard 1.25）与多旗系数，夹在 15~75 分钟
    ≥80%   → 余量提醒（只做一条直线）
    ≥100%  → 检查点：交「增量 vs 已投入」对照，选定接下来 ≤15 分钟的那一件
    ≥150%  → 超支：只允许「一击收口」或「写清死路换题」

口径：这是**检查点不是死刑**。分数高的题本来就该多花时间（900 分的上限比 300 分高），
超支也不强制换题——只强制**说清楚换没换回东西**。
"""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

DIFF_FACTOR = {
    "easy": 0.7, "简单": 0.7,
    "medium": 1.0, "normal": 1.0, "普通": 1.0, "中": 1.0, "unknown": 1.0, "": 1.0,
    "hard": 1.25, "困难": 1.25, "困难级": 1.25,
    "insane": 1.5, "疯狂": 1.5,
}
SOFT_FLOOR = 15          # 再简单的题也给 15 分钟
HARD_CAP = 75            # 单题上限：超过这个数，多半是在同一条死路上打转
CLOSING_RATIO = 0.8      # 余量提醒
CHECKPOINT_RATIO = 1.0   # 交增量对照
OVER_RATIO = 1.5         # 只允许收口或换题


def budget_minutes(score: object = 0, difficulty: object = "", flags: object = 1) -> int:
    """按分数/难度/旗数算单题预算（分钟）。"""
    try:
        s = float(score or 0)
    except (TypeError, ValueError):
        s = 0.0
    s = max(0.0, min(s, 5000.0))
    factor = DIFF_FACTOR.get(str(difficulty or "").strip().lower(), 1.0)
    try:
        n = max(1, int(flags or 1))
    except (TypeError, ValueError):
        n = 1
    base = SOFT_FLOOR + 25.0 * (s / 1000.0)
    base *= factor
    base *= 1.0 + 0.25 * (n - 1)
    return int(round(max(SOFT_FLOOR, min(base, HARD_CAP))))


def parse_ts(value: object) -> float | None:
    """吃 `2026-12-12 12:33:44` / `...T...Z` / 秒级时间戳，返回 epoch 秒。"""
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)):
        v = float(value)
        return v / 1000.0 if v > 1e11 else v
    text = str(value).strip().replace("Z", "+00:00")
    for fmt in (None, "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"):
        try:
            if fmt is None:
                dt = datetime.fromisoformat(text)
            else:
                dt = datetime.strptime(text, fmt)
        except ValueError:
            continue
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    return None


def elapsed_minutes(project: dict | None, *, now: float | None = None) -> int:
    """这道题已经跑了多久（分钟）。优先 `created_at`，没有就 0（不猜）。"""
    proj = project if isinstance(project, dict) else {}
    start = None
    for key in ("started_at", "created_at", "dispatched_at"):
        start = parse_ts(proj.get(key))
        if start:
            break
    if not start:
        return 0
    cur = float(now if now is not None else time.time())
    return max(0, int((cur - start) / 60))


def score_of(project: dict | None) -> tuple[float, str, int]:
    """从项目 config 里读出 `(总分, 难度, 旗数)`；缺的一律给保守默认。"""
    proj = project if isinstance(project, dict) else {}
    cfg = proj.get("config") if isinstance(proj.get("config"), dict) else {}
    bm = cfg.get("benchmark") if isinstance(cfg.get("benchmark"), dict) else {}

    def _pick(key: str, default=0):
        for src in (bm, cfg, proj):
            if isinstance(src, dict) and src.get(key) not in (None, ""):
                return src.get(key)
        return default

    try:
        score = float(_pick("total_score", 0) or 0)
    except (TypeError, ValueError):
        score = 0.0
    difficulty = str(_pick("difficulty", "") or "")
    try:
        flags = int(_pick("flag_count", 1) or 1)
    except (TypeError, ValueError):
        flags = 1
    return score, difficulty, flags


def stage(spent_min: float, budget_min: float) -> str:
    """`within` / `closing` / `checkpoint` / `over`。"""
    b = max(1.0, float(budget_min or 1))
    ratio = max(0.0, float(spent_min or 0)) / b
    if ratio >= OVER_RATIO:
        return "over"
    if ratio >= CHECKPOINT_RATIO:
        return "checkpoint"
    if ratio >= CLOSING_RATIO:
        return "closing"
    return "within"


def render(spent_min: float, budget_min: float, *, score: float = 0, difficulty: str = "",
           no_progress: int = 0) -> str:
    """给简报的一行（`within` 阶段返回空串，不给简报添噪声）。"""
    st = stage(spent_min, budget_min)
    if st == "within":
        return ""
    b = max(1, int(budget_min or 1))
    used = max(0, int(spent_min or 0))
    pct = min(999, int(round(used * 100.0 / b)))
    tag = f"{int(score)} 分" + (f"/{difficulty}" if difficulty else "")
    head = f"- 时间盒：已用 {used}/{b} 分钟（{pct}%，{tag}）"
    if st == "closing":
        return (head + "。余量不足 20%：这轮只做「一条通往旗的直线动作」，"
                "不要再开新面、不要再扩字典。")
    if st == "checkpoint":
        extra = ""
        if int(no_progress or 0) >= 2:
            extra = ("且已连续 {} 轮无高质量进展：这一题的主线让给别的题，"
                     "只留低频守候（有新观测再回来）。".format(int(no_progress)))
        return (head + "。**到点交账**：写清这一题已经拿到的可复核事实（节点/证据/回执），"
                "再选定接下来 ≤15 分钟那一件具体动作；" + (extra or "本轮结束前必须给出「继续/换题」的明确选择。"))
    return (head + "。**超支**：本题只允许两种动作 —— ①已有着力点就一击收口（有 shell/凭据 → 直接取旗）；"
            "②写清死路与恢复步骤后换题。禁止再开新面、禁止再喷口令/扫目录。")


def line_for_project(project: dict | None, *, now: float | None = None,
                     no_progress: int = 0) -> str:
    """从项目 dict 直接算一行（给简报调用；任何异常都返回空串，不影响主流程）。"""
    try:
        score, difficulty, flags = score_of(project)
        if score <= 0 and not difficulty:
            return ""                      # 非评测题（没有分数/难度）不加时间盒
        budget = budget_minutes(score, difficulty, flags)
        spent = elapsed_minutes(project, now=now)
        return render(spent, budget, score=score, difficulty=difficulty, no_progress=no_progress)
    except Exception:
        return ""


def line_for_elapsed(elapsed_sec: float, project: dict | None, *, no_progress: int = 0) -> str:
    """已知实际耗时的入口（运行时审查那条路径用）。"""
    try:
        score, difficulty, flags = score_of(project)
        if score <= 0 and not difficulty:
            return ""
        budget = budget_minutes(score, difficulty, flags)
        return render(float(elapsed_sec or 0) / 60.0, budget, score=score,
                      difficulty=difficulty, no_progress=no_progress)
    except Exception:
        return ""


def deadline(project: dict | None, *, now: float | None = None) -> str:
    """预算到期时刻（`HH:MM` UTC），给"这一题几点该交账"用。"""
    try:
        start = parse_ts((project or {}).get("created_at"))
        if not start:
            return ""
        score, difficulty, flags = score_of(project)
        end = datetime.fromtimestamp(start, tz=timezone.utc) + timedelta(
            minutes=budget_minutes(score, difficulty, flags))
        return end.strftime("%H:%M")
    except Exception:
        return ""
