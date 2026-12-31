"""遍末重排的**量尺**：先只看、不排（2026-12-24）。

T-Vuls 那轮最贵的结构性浪费不是打不动，是「**遍间只回两道题**」：8 道 0 旗的题只跑了一遍，
第二遍（7.6 分钟）只回了 SSRF 预览与 IPTV，其余题的注意力就这么没了。修它要动选题顺序
（`benchmark.schedule_fill_ids` 的桶结构），但顺序一动就没有干净基线可比 —— 所以这一步只做
**只读打点**：每轮开局把候选池摊成一行

    🛈 本遍候选：N 道（0 旗 M 道、本遍预算用 <30% K 道、从没跑过 J 道）

攒够几轮读数，再决定要不要真改排序。判据全是纯函数、与题目无关：

- **0 旗**：`flags == 0`；
- **本遍预算用 <30%**：`elapsed_sec` 已知、`budget_sec > 0`，且 `elapsed_sec < 0.3 * budget_sec`。
  `elapsed_sec` 未知（没有 hunt 时钟的老题）**不计入** —— "不知道"不等于"用得少"；
- **从没跑过**：`attempts == 0`。

同一行连着出现就不重复打（`note()`），否则每轮都刷一条会把日志淹没。

## 2026-12-24 加的两块（都还是"小步"，不是重写调度）

- `early_exclusions()`：**没**进候选的题也要点名（候选 N 道 与 总数 8 道之间那个黑洞）；
- `reserve_ids()`：覆盖期给"0 旗 + 已尝试 + 预算用 <30%"的题留**一个**槽（默认 1），
  让它们不会被"还有没开过的题"这条规则永久挡住。并发上限与跨池配比**没动**。

不做事：
- 不改顺序、不改并发、不改让槽（那是下一件事，要有基线才敢动）；
- 不按题目知识打标（判据只看旗数/耗时/次数）；
- 不进 DB 新表（只打一行 log）。
"""
from __future__ import annotations

import threading

LOW_RATIO = 0.3

_LOCK = threading.Lock()
_SEEN: dict[str, list] = {}


def reset() -> None:
    """清空去重记忆（测试用）。"""
    with _LOCK:
        _SEEN.clear()


def _num(value) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def classify(rows, *, budget_sec=0) -> dict:
    """把候选池摊成三类计数 + 三份 id 清单（纯函数）。"""
    out = {"total": 0, "zero": [], "low_budget": [], "never_run": []}
    budget = _num(budget_sec) or 0.0
    for row in rows or []:
        if not isinstance(row, dict):
            continue
        out["total"] += 1
        pid = str(row.get("id") or "")
        try:
            flags = int(row.get("flags") or 0)
        except (TypeError, ValueError):
            flags = 0
        try:
            attempts = int(row.get("attempts") or 0)
        except (TypeError, ValueError):
            attempts = 0
        used = _num(row.get("elapsed_sec"))
        if flags <= 0:
            out["zero"].append(pid)
        if attempts <= 0:
            out["never_run"].append(pid)
        if used is not None and budget > 0 and used < LOW_RATIO * budget:
            out["low_budget"].append(pid)
    return out


def candidates_line(rows, *, budget_sec=0) -> str:
    """那一行日志（纯字符串）。候选池空时返回空串，不刷空行。"""
    info = classify(rows, budget_sec=budget_sec)
    n = int(info["total"])
    if n <= 0:
        return ""
    return (f"🛈 本遍候选：{n} 道（0 旗 {len(info['zero'])} 道、"
            f"本遍预算用 <30% {len(info['low_budget'])} 道、"
            f"从没跑过 {len(info['never_run'])} 道）")


def early_exclusions(rows, *, any_fresh: bool = False, second_pass: bool = True) -> dict:
    """把"**没**进候选的题"也摊开（纯函数）—— 量尺的另一半。

    T-Vuls 那轮的判决里 ② 是这样被否掉的：「题不是排队等槽，是第 2 遍起**根本没进候选**」。
    `include_in_autopilot` 的规则是：只要还有一道**从没开过**的题（`any_fresh`），
    已尝试过的题（含 0 旗的）就一律不进候选；覆盖完之后，0 旗题还取决于 `second_pass`。
    这三档只有把被挡下来的题摆出来才看得见 —— 不然"候选 3 道"和"总共 8 道"之间那 5 道是个黑洞。

    `rows` 每题一个 dict：`id` / `attempts` / `flags` / `allowed` / `blocked` / `in_focus` / `gated`。
    `skip=True` 的行（在跑、已完成）**不计入** —— 它们不是缺口。
    """
    out = {"total": 0, "waiting_cov": [], "second_off": [], "gated": []}
    for row in rows or []:
        if not isinstance(row, dict) or row.get("skip"):
            continue
        out["total"] += 1
        pid = str(row.get("id") or "")
        try:
            attempts = int(row.get("attempts") or 0)
        except (TypeError, ValueError):
            attempts = 0
        try:
            flags = int(row.get("flags") or 0)
        except (TypeError, ValueError):
            flags = 0
        # 先判"被闸挡"：这些题连 `include_in_autopilot` 都到不了（池子阶段就被滤掉）。
        if (str(row.get("blocked") or "")
                or not bool(row.get("allowed", True))
                or not bool(row.get("in_focus", True))
                or bool(row.get("gated"))):
            out["gated"].append(pid)
            continue
        if attempts > 0 and any_fresh:
            out["waiting_cov"].append(pid)
            continue
        if attempts > 0 and flags <= 0 and not second_pass:
            out["second_off"].append(pid)
            continue
        out["gated"].append(pid)     # 兜底：说不清原因也比假装"没有这道题"好
    return out


def exclusions_line(rows, *, any_fresh: bool = False, second_pass: bool = True) -> str:
    """接在候选那行后面的后缀（纯字符串）；没有未进候选的题就返回空串。"""
    info = early_exclusions(rows, any_fresh=any_fresh, second_pass=second_pass)
    n = int(info["total"])
    if n <= 0:
        return ""
    parts = []
    if info["waiting_cov"]:
        parts.append(f"等覆盖完 {len(info['waiting_cov'])} 道")
    if info["second_off"]:
        parts.append(f"第二遍没开 {len(info['second_off'])} 道")
    if info["gated"]:
        parts.append(f"其它闸 {len(info['gated'])} 道")
    return f"；未进候选 {n} 道（{'、'.join(parts)}）"


def reserve_ids(rows, *, limit: int = 1) -> list:
    """覆盖期该给谁留一个槽（纯函数）—— 这是"重排"的第一小步，不是重写调度。

    `include_in_autopilot` 的规则是：**只要还有一道从没开过的题，已尝试过的题一律不进候选**。
    对"覆盖面"这是对的，对"0 旗的题"就太狠了：T-Vuls 那轮 8 道 0 旗的题第 1 遍各跑了 3–8% 预算，
    之后再没被排过（第 2–7 遍只剩两道题）。所以这里给**极少量的名额**（默认 1 个）：
    只挑「0 旗 + 已尝试过 + 本遍预算用 <30%（或未知）」的题，按"预算用得少 → 次数少"排序。

    为什么只给 1 个：名额多了就是偷偷改并发与跨池配比，那两件事本轮不动。
    """
    out = []
    try:
        cap = max(0, int(limit))
    except (TypeError, ValueError):
        cap = 0
    if cap <= 0:
        return out
    picked = []
    for row in rows or []:
        if not isinstance(row, dict):
            continue
        try:
            flags = int(row.get("flags") or 0)
            attempts = int(row.get("attempts") or 0)
        except (TypeError, ValueError):
            continue
        if flags > 0 or attempts <= 0:
            continue                      # 有旗的不用救；没跑过的不叫"回捞"
        used = _num(row.get("elapsed_sec"))
        budget = _num(row.get("budget_sec")) or 0.0
        if used is not None and used <= 0:
            # 本遍一秒都没跑：这不是"被挡住的老题"，是刚起跑、还没轮到（槽本来就满）。
            # 本地首次 A/B 就是被它混进来的 —— 名额被一道"刚要跑"的题占了，等于白给。
            continue
        if used is not None and budget > 0 and used >= LOW_RATIO * budget:
            continue                      # 预算已经用掉三成以上：它跑够了，先让给没跑过的
        pid = str(row.get("id") or "")
        if not pid:
            continue
        picked.append((used if used is not None else 1e9, attempts, pid))
    picked.sort()
    return [pid for _, _, pid in picked[:cap]]


def pass_end_stats(rows) -> dict:
    """遍末读数（纯函数）：0 旗的题这一遍是**怎么结束**的。

    上一格确认了"第二遍只在上一遍预算被判耗尽（`runtime_cap`）后才存在"。那么真靶场上
    要盯的第一件事就是：**一遍到底是怎么结束的** —— 是跑满了预算，还是被更早的判据收掉：

    - `runtime_cap`：预算耗尽（这是唯一会把题推进第二遍的原因）；
    - `turn_cap` / `graph_idle` / `empty_rounds` / `zero_action_stop` 等：更早的收尾判据；
    - 空/缺失：还在跑（这遍还没收场）。

    另外带上本遍已用时间占预算的比例（最长的那道），因为"预算用了 3% 就被收掉"
    和"预算用了 98% 才收掉"是两种完全不同的病。
    """
    zero = 0
    running = 0
    by_reason: dict[str, int] = {}
    runtime_cap = 0
    max_pct = None
    for row in rows or []:
        if not isinstance(row, dict):
            continue
        try:
            flags = int(row.get("flags") or 0)
        except (TypeError, ValueError):
            continue
        if flags > 0:
            continue
        zero += 1
        reason = str(row.get("reason") or "").strip()
        if not reason:
            running += 1
        else:
            by_reason[reason] = by_reason.get(reason, 0) + 1
            if reason == "runtime_cap":
                runtime_cap += 1
        used = _num(row.get("elapsed_sec"))
        budget = _num(row.get("budget_sec")) or 0.0
        if used is not None and budget > 0:
            pct = 100.0 * used / budget
            max_pct = pct if max_pct is None else max(max_pct, pct)
    return {"zero": zero, "running": running, "ended": zero - running,
            "by_reason": by_reason, "runtime_cap": runtime_cap, "max_pct": max_pct}


def pass_end_line(rows) -> str:
    """一行读数；没有 0 旗题就不打。"""
    st = pass_end_stats(rows)
    if not st["zero"]:
        return ""
    if st["ended"]:
        parts = "、".join(f"{k} {v}" for k, v in sorted(st["by_reason"].items(),
                                                        key=lambda kv: (-kv[1], kv[0])))
        ended = f"已收场 {st['ended']}（{parts}）"
    else:
        ended = "已收场 0"
    tail = f"；runtime_cap {st['runtime_cap']} 道"
    if st["max_pct"] is not None:
        # 分档显示：精确到 1% 会让这行每拍都变、每拍都重打（本地实测 22 行、全是 1% 的差），
        # 而这里要看的是"预算用了几个百分点就被收掉"，25% 一档足够，也才去得掉重。
        bucket = int(min(100.0, max(0.0, st["max_pct"])) // 25) * 25
        tail += f"；本遍用时最长 ~{bucket}%"
    return f"🛈 遍末读数：0 旗 {st['zero']} 道（进行中 {st['running']}、{ended}）{tail}"


def pass_state_stats(rows) -> dict:
    """遍次读数（纯函数）：0 旗的题到底停在**第几遍**、有没有被挡住。

    上一格留了个悬案：候选有了、开单队列也排上了，`跑过 ≥2 遍` 还是 0。
    这里把"第二遍到底存不存在"摊开 —— 判据全在 `engine/hunt_clock.resolve_pass_state()`：

    - `pass_n`：这道题现在处于第几遍；**只有上一遍的预算被判定耗尽（`completion_reason ==
      "runtime_cap"` → `pass_budget_exhausted`）才会 +1**，其余结束原因都留在第一遍；
    - `allowed` / `block_reason`：`False` 时是被 `targeted_retry_required`（第三遍要人工授权）
      或 `pass_budget_exhausted`（第三遍之后不再自动延伸）挡住。
    """
    n = 0
    by_pass: dict[int, int] = {}
    blocked: list[str] = []
    for row in rows or []:
        if not isinstance(row, dict):
            continue
        try:
            flags = int(row.get("flags") or 0)
            pn = max(1, int(row.get("pass_n") or 1))
        except (TypeError, ValueError):
            continue
        if flags > 0:
            continue
        n += 1
        by_pass[pn] = by_pass.get(pn, 0) + 1
        if row.get("allowed") is False:
            blocked.append(str(row.get("block_reason") or "?"))
    return {"zero": n, "by_pass": by_pass, "blocked": len(blocked),
            "reasons": sorted(set(blocked))}


def pass_state_line(rows) -> str:
    """一行读数；没有 0 旗题就不打。

    形态：`🛈 遍次读数：0 旗 6 道（第 1 遍 6、第 2 遍 0）；被挡 0 道`。
    `第 2 遍 0` 一直不变 = 第二遍还没**存在**（上一遍预算没被判定耗尽），
    这时"回捞/开单队列"再灵也开不出第二遍 —— 这是那两个读数之间的因果链。
    """
    st = pass_state_stats(rows)
    if not st["zero"]:
        return ""
    dist = "、".join(f"第 {pn} 遍 {cnt}" for pn, cnt in sorted(st["by_pass"].items()))
    tail = f"；被挡 {st['blocked']} 道" if st["blocked"] else "；被挡 0 道"
    if st["reasons"]:
        tail += f"（{'-'.join(st['reasons'])}）"
    return f"🛈 遍次读数：0 旗 {st['zero']} 道（{dist}）{tail}"


def rework_stats(rows) -> dict:
    """0 旗题"回没回来"的读数（纯函数，只读不判）。

    上一轮的病根是：8 道 0 旗题第 1 遍各只用了 3–8% 预算，之后**再没被排过**。
    所以真正要盯的不是"候选几道"，而是这三个数：

    - `zero`：0 旗的题有几道；
    - `rerun`：0 旗且**已经进过第二遍**（`pass_n >= 2`）的有几道 —— 这就是"回没回来"。
      **2026-12-24 订正**：这里原来数的是 `benchmark.attempts >= 2`，那是错的 ——
      `bump_attempt()` 只在**重开容器/首次拉起/让槽**时 +1，跑第二遍**不会**动它
      （`loop.py:3398` 只在 `hard_restart` 时 bump）。本地实测：三道题已经 `第 2 遍 3`，
      `attempts` 仍然全是 1。所以"跑过几遍"只能看 `hunt.pass_n`；
    - `turned`：0 旗且**本遍拿到回合**（`hunt.turn > 0`）的有几道 —— 起跑了不代表真跑过；
    - `starved`：0 旗、跑过、预算用 <30% 的有几道（与 `reserve_ids` 同一判据）；
    - `relaunched`：0 旗且**起跑 ≥2 次**（`runs` 表里这个项目有 ≥2 条 run）的有几道。
      它比"遍"更细：`pass_n` 只在预算耗尽时才 +1，而"被中途打断（让槽/崩溃/零动作）后又拉起来"
      完全不动 `pass_n`、也不动 `attempts` —— 只有 run 条数能看见。
    """
    zero = rerun = turned = starved = relaunched = 0
    for row in rows or []:
        if not isinstance(row, dict):
            continue
        try:
            flags = int(row.get("flags") or 0)
        except (TypeError, ValueError):
            continue
        if flags > 0:
            continue
        zero += 1
        try:
            attempts = int(row.get("attempts") or 0)
            turn = int(row.get("turn") or 0)
            pass_n = max(1, int(row.get("pass_n") or 1))
        except (TypeError, ValueError):
            attempts, turn, pass_n = 0, 0, 1
        if ("pass_n" in row and pass_n >= 2) or ("pass_n" not in row and attempts >= 2):
            # `pass_n` 在场就是权威（真跑过第二遍）；只有旧项目没这个字段时，
            # 才退回 `attempts>=2` 兜底（那表示重开过容器，至少被重新拉起过）。
            rerun += 1
        if turn > 0:
            turned += 1
        used = _num(row.get("elapsed_sec"))
        budget = _num(row.get("budget_sec")) or 0.0
        if attempts > 0 and (used is None or budget <= 0 or used < LOW_RATIO * budget):
            starved += 1
        try:
            runs_n = int(row.get("runs") or 0)
        except (TypeError, ValueError):
            runs_n = 0
        if runs_n >= 2:
            relaunched += 1
    return {"zero": zero, "rerun": rerun, "turned": turned, "starved": starved,
            "relaunched": relaunched}


def rework_line(rows) -> str:
    """一行读数；没有 0 旗题就不打（别刷日志）。"""
    st = rework_stats(rows)
    if not st["zero"]:
        return ""
    line = (f"🛈 0 旗题读数：{st['zero']} 道（跑过 ≥2 遍 {st['rerun']} 道、"
            f"本遍拿到回合 {st['turned']} 道、预算用 <30% {st['starved']} 道")
    if st.get("relaunched"):
        # 起跑次数来自 `runs` 表（每次 run 一行）：它比"遍"更细，管的是
        # "被中途打断的题有没有再被拉起来" —— `pass_n` 只在预算耗尽时才动，看不到这种情况。
        line += f"、起跑 ≥2 次 {st['relaunched']} 道"
    return line + "）"


def pass_line(cand_rows, ex_rows, *, budget_sec=0, any_fresh: bool = False,
              second_pass: bool = True, reserve_n: int = 0) -> str:
    """整行：候选 + 未进候选（纯字符串）。

    候选为空而**有**被挡的题时也要说话 —— "0 道候选、8 道被挡"正是 T-Vuls 那轮的形状，
    这时候如果因为"候选池空"整行不打，读数就恰好在最该出现的地方消失了。
    """
    head = candidates_line(cand_rows, budget_sec=budget_sec)
    tail = exclusions_line(ex_rows, any_fresh=any_fresh, second_pass=second_pass)
    try:
        n_res = max(0, int(reserve_n))
    except (TypeError, ValueError):
        n_res = 0
    if n_res:
        tail += f"；回捞 {n_res} 道（0 旗、本遍预算用 <30%，覆盖期也给它们槽）"
    if not head and not tail:
        return ""
    return (head or "🛈 本遍候选：0 道") + tail


NOTE_MEMORY = 6   # 记住最近几条；只记 1 条时"两行来回跳"会每拍重打（本地实测 34 行）


def note(project_id, line: str) -> bool:
    """这行值不值得打：最近 `NOTE_MEMORY` 条里出现过就返回 False（去重按项目）。

    原本只跟"上一条"比。本地实测撞上了它的天花板：`遍末读数` 会在
    `进行中 1/已收场 3` 与 `进行中 0/已收场 4` 之间来回跳，等于每拍都"和上一条不同"，
    90 秒刷了 34 行、全是这两句。改成记住最近几条之后，这种来回跳只打各一次。
    """
    pid = str(project_id or "")
    text = str(line or "")
    if not pid or not text:
        return False
    with _LOCK:
        recent = _SEEN.get(pid)
        if not isinstance(recent, list):
            recent = []
        if text in recent:
            return False
        recent.append(text)
        del recent[:-NOTE_MEMORY]
        _SEEN[pid] = recent
    return True
