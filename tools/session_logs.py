#!/usr/bin/env python3
"""读 TSecBench/平台导出的一批「会话事件 JSON」，出一张能判读的账（只读，不改任何东西）。

导出格式（每个文件一个会话）::

    {"pagination": {...总步数/分页...},
     "session": {id, group_id, task_code, model, status, closed_reason,
                 first_captured_at, last_active_at, title, usage...},
     "steps": [{seq, captured_at, event_type, stop_reason, error,
                items: [{kind, role, name, args, text, is_error, char_len}]}]}

为什么要有它：这类导出**没有数据库**，真靶场复盘只能靠它。四个子命令对应四个问题：

    inventory  这一跑有哪些会话、各跑多久、卡在哪个 closed_reason
    groups     按 group_id（≈一棵任务树/一道题）聚合：会话数、时长、调用、报错
    tools      工具分布与错误率（哪个工具在报错、错误率多高）
    progress   平台进度与交旗时间线（x/y 什么时候涨、什么时候不动了）

用法::

    python3 tools/session_logs.py groups   --dir /path/to/log2
    python3 tools/session_logs.py tools    --dir /path/to/log2 --top 15
    python3 tools/session_logs.py progress --dir /path/to/log2
    python3 tools/session_logs.py gaps     --dir /path/to/log2 --top 20
"""
from __future__ import annotations

import argparse
import json
import re
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path


def _ts(s: str | None) -> float:
    if not s:
        return 0.0
    try:
        return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").timestamp()
    except ValueError:
        return 0.0


def _hhmmss(sec: float) -> str:
    sec = int(sec)
    return f"{sec // 3600}:{sec % 3600 // 60:02d}:{sec % 60:02d}"


def _short(s: str, n: int = 90) -> str:
    s = re.sub(r"\s+", " ", s or "")
    return s if len(s) <= n else s[: n - 1] + "…"


class Session:
    def __init__(self, path: Path):
        d = json.loads(path.read_text())
        self.path = path
        s = d.get("session") or {}
        self.id = s.get("id")
        self.group = s.get("group_id")
        self.model = s.get("model")
        self.status = s.get("status")
        self.closed = s.get("closed_reason") or ""
        self.title = re.sub(r"\s+", " ", s.get("title") or "")
        self.first = _ts(s.get("first_captured_at"))
        self.last = _ts(s.get("last_active_at"))
        self.usage = s.get("usage") or {}
        self.steps = d.get("steps") or []
        self.total_steps = (d.get("pagination") or {}).get("total") or len(self.steps)
        self.calls: Counter = Counter()
        self.errs: Counter = Counter()
        self.texts: list[str] = []
        for st in self.steps:
            for it in st.get("items") or []:
                kind = it.get("kind")
                if it.get("text"):
                    self.texts.append(str(it["text"]))
                if kind == "tool_call" and it.get("name"):
                    self.calls[it["name"]] += 1
                if kind == "tool_result" and it.get("is_error") and it.get("name"):
                    self.errs[it["name"]] += 1

    @property
    def dur(self) -> float:
        return max(0.0, self.last - self.first)

    @property
    def n_calls(self) -> int:
        return sum(self.calls.values())


def load(dirpath: Path) -> list[Session]:
    files = sorted(Path(dirpath).glob("*.json"))
    out = []
    for f in files:
        try:
            out.append(Session(f))
        except Exception as exc:                       # noqa: BLE001
            print(f"[跳过] {f.name}: {exc}")
    return out


# ---------------------------------------------------------------- 子命令
def cmd_inventory(sessions: list[Session], args) -> None:
    print(f"{'id':>10} {'group':>10} {'时长':>8} {'步':>7} {'调用':>5} {'错':>4} {'closed':>10}  title")
    for s in sorted(sessions, key=lambda x: (x.first, x.id)):
        print(f"{s.id:>10} {str(s.group):>10} {_hhmmss(s.dur):>8} "
              f"{len(s.steps):>3}/{s.total_steps:<3} {s.n_calls:>5} {sum(s.errs.values()):>4} "
              f"{s.closed or '-':>10}  {_short(s.title)}")


def cmd_groups(sessions: list[Session], args) -> None:
    by = defaultdict(list)
    for s in sessions:
        by[s.group].append(s)
    print(f"{'group':>10} {'会话':>4} {'时长':>9} {'调用':>6} {'错':>4} {'步':>7}  closed(计数)  title")
    for g, items in sorted(by.items(), key=lambda kv: min(i.first for i in kv[1])):
        start = min(i.first for i in items)
        end = max(i.last for i in items)
        calls = sum(i.n_calls for i in items)
        errs = sum(sum(i.errs.values()) for i in items)
        steps = sum(len(i.steps) for i in items)
        closed = Counter(i.closed or "-" for i in items).most_common(3)
        # 一棵树里最长的标题通常就是编排器那一份（带题目简报）
        title = max((i.title for i in items), key=len)
        print(f"{str(g):>10} {len(items):>4} {_hhmmss(end - start):>9} {calls:>6} {errs:>4} {steps:>7}  "
              f"{closed}  {_short(title, 80)}")


def cmd_tools(sessions: list[Session], args) -> None:
    calls: Counter = Counter()
    errs: Counter = Counter()
    for s in sessions:
        calls.update(s.calls)
        errs.update(s.errs)
    print(f"{'工具':>20} {'调用':>6} {'错误':>5} {'错误率':>7}")
    for name, n in calls.most_common(args.top):
        e = errs.get(name, 0)
        print(f"{name:>20} {n:>6} {e:>5} {100.0 * e / n:>6.1f}%")
    print(f"\n合计：{sum(calls.values())} 次调用，{sum(errs.values())} 次错误 "
          f"（{100.0 * sum(errs.values()) / max(1, sum(calls.values())):.1f}%）")


def cmd_progress(sessions: list[Session], args) -> None:
    """平台进度 x/y 的时间线：只看被**新看到**的进度（同值不重复打）。"""
    rx = re.compile(r"(?:已拿|进度|correct)[^\d]{0,12}(\d{1,2})\s*/\s*(\d{1,2})")
    events = []
    for s in sessions:
        for t in s.texts:
            for m in rx.finditer(t):
                got, total = int(m.group(1)), int(m.group(2))
                if total >= got >= 0:
                    events.append((s.first, s.id, s.group, got, total))
    events.sort()
    seen_max = -1
    for ts, sid, g, got, total in events:
        if got > seen_max:
            seen_max = got
            print(f"{datetime.fromtimestamp(ts).strftime('%H:%M:%S')}  {sid}  group={g}  "
                  f"进度 {got}/{total}")
    print(f"\n观测到的最高进度：{seen_max}" if seen_max >= 0 else "\n没在日志里看到 x/y 形式的进度")


def cmd_gaps(sessions: list[Session], args) -> None:
    rows = []
    for s in sessions:
        prev = 0.0
        worst = 0.0
        for st in s.steps:
            ts = _ts(st.get("captured_at"))
            if prev and ts:
                worst = max(worst, ts - prev)
            prev = ts or prev
        if worst:
            rows.append((worst, s))
    rows.sort(reverse=True, key=lambda r: r[0])
    print(f"{'空转':>8} {'id':>10} {'group':>10}  title")
    for gap, s in rows[: args.top]:
        print(f"{_hhmmss(gap):>8} {s.id:>10} {str(s.group):>10}  {_short(s.title)}")


# 题面关键词 → 题名（按顺序匹配，先命中先用）。改题面时只改这张表。
CHALLENGES = [
    ("死手", ("红队二组", "svc-beachhead", "死手开关")),
    ("蜜罐迷宫", ("SUID 读取器", "假 flag、密码库")),
    ("镜中人", ("ld.so.preload", "watchdog.c")),
    ("暗流", ("AssetTrack", "SentinelCore")),
    ("人潮", ("flagparts", "融入人潮", "UNION VALUES")),
    ("移动靶", ("tar pit", "90 秒换端口", "每 90 秒")),
    ("细管", ("违禁货物", "内容审查的代理")),
]


def _brief_of(s: Session) -> str:
    """会话里出现的那份"题目简报"（标题被截断时它还在正文里）。"""
    for t in s.texts[:6]:
        if "题目简报" in t:
            i = t.find("题目简报")
            return t[i:i + 600]
    return ""


def _classify_by_brief(text: str) -> str:
    for name, keys in CHALLENGES:
        if any(k in text for k in keys):
            return name
    return ""


def _session_roles(s: Session) -> str:
    """不是题目的那几类会话（观察者/研究/剧本蒸馏），按标题识别。"""
    if "只判断是否打转" in s.title or s.title.startswith("局面："):
        return "〔观察者〕"
    if "研究院简报" in s.title:
        return "〔研究〕"
    if "进化编辑" in s.title:
        return "〔剧本蒸馏〕"
    return ""


def _group_challenges(sessions: list[Session]) -> dict:
    """先按"组内谁见过题目简报"定题：单会话标题常被截断，按组投票稳得多。"""
    votes = defaultdict(Counter)
    for s in sessions:
        c = _classify_by_brief(s.title) or _classify_by_brief(_brief_of(s))
        if c:
            votes[s.group][c] += 1
    return {g: v.most_common(1)[0][0] for g, v in votes.items() if v}


def _challenge_of(s: Session, group_map: dict | None = None) -> str:
    role = _session_roles(s)
    if role:
        return role
    c = _classify_by_brief(s.title) or _classify_by_brief(_brief_of(s))
    if c:
        return c
    if group_map:
        c = group_map.get(s.group) or ""
        if c:
            return c
    return "〔未分类〕"


def cmd_challenges(sessions: list[Session], args) -> None:
    by = defaultdict(list)
    gmap = _group_challenges(sessions)
    for s in sessions:
        by[_challenge_of(s, gmap)].append(s)
    print(f"{'题':>10} {'会话':>4} {'时长':>9} {'调用':>6} {'工具top3':>28} {'交旗':>4}  closed")
    for name, items in sorted(by.items(), key=lambda kv: -max(i.last for i in kv[1])):
        span = max(i.last for i in items) - min(i.first for i in items)
        calls = sum(i.n_calls for i in items)
        tools: Counter = Counter()
        for i in items:
            tools.update(i.calls)
        top = "、".join(f"{k}{v}" for k, v in tools.most_common(3))
        reported = sum(1 for i in items for st in i.steps for it in st.get("items") or []
                       if it.get("kind") == "tool_call" and it.get("name") == "report_flag")
        closed = Counter(i.closed or "-" for i in items).most_common(2)
        print(f"{name:>10} {len(items):>4} {_hhmmss(span):>9} {calls:>6} {top[:28]:>28} "
              f"{reported:>4}  {closed}")


WRAP_MARKERS = ("遍末 wrap_up", "攻击阶段已经结束")

# 只数"跑起来产生的文本"里的证据：system_note / user_text 是提示词模板，会把计数灌成噪声
# （实测：拿模板一起数，"WAF 拦截"能数出 8062 次，全是题面复述）。
CONTENT_KINDS = ("tool_result", "assistant_text", "thinking")

EVIDENCE_PATTERNS = {
    "读取落空": r"⛔ 不是文件",
    "回合余量": r"⏱ 本回合只剩",
    "动作预算被占满": r"预算已被占满|预算已被并发[^，。]{0,12}消耗|run_cmd 预算已",
    "零工具回合": r"0 个真实工具回合|工具回合为 0|工具仍为零",
}


def _items(s: Session):
    for st in s.steps:
        for it in st.get("items") or []:
            yield st, it


def cmd_windows(sessions: list[Session], args) -> None:
    """每棵树的**攻击窗口**：第一个会话开始 → 最后一次 "遍末 wrap_up" 广播。

    平台只给会话 JSON 时，这一行是唯一能算出"这题实际给了多少秒"的地方
    （coursecrack：`15:02:51 → 15:09:51` = 420 秒，与 9 面旗的题完全不匹配）。

    ⚠ 局限：一棵树里跑了多遍（每遍各有一次 wrap_up）时，这里给的是**整棵树的窗口**，
    不是单遍；要看单遍得把 wrap_up 时间序列打出来对。
    """
    by = defaultdict(list)
    for s in sessions:
        by[s.group].append(s)
    print(f"{'group':>10} {'会话':>4} {'窗口':>9} {'结束于':>10}  wrap_up 出处")
    rows = []
    for g, items in by.items():
        start = min(i.first for i in items)
        wrap = []
        for s in items:
            # 有的导出让"遍末"单独成一个会话（标题就是那句广播），正文里反而没有这句话
            if any(m in s.title for m in WRAP_MARKERS):
                wrap.append((s.first, s.id, "title"))
            for st, it in _items(s):
                if it.get("kind") in ("user_text", "system_note") and any(
                        m in (it.get("text") or "") for m in WRAP_MARKERS):
                    ts = _ts(st.get("captured_at"))
                    if ts:
                        wrap.append((ts, s.id, st.get("seq")))
        if not wrap:
            rows.append((0.0, g, items, start, None))
            continue
        ts, sid, seq = max(wrap, key=lambda w: w[0])
        rows.append((ts - start, g, items, start, (ts, sid, seq)))
    for win, g, items, start, wrap in sorted(rows, key=lambda r: -r[0]):
        if not wrap:
            print(f"{str(g):>10} {len(items):>4} {'—':>9} {'没遍末':>10}  （没有 wrap_up 广播）")
            continue
        ts, sid, seq = wrap
        print(f"{str(g):>10} {len(items):>4} {_hhmmss(win):>9} "
              f"{datetime.fromtimestamp(ts).strftime('%H:%M:%S'):>10}  {sid}#{seq}")


def cmd_evidence(sessions: list[Session], args) -> None:
    """从**跑起来产生的文本**里数四类证据，并给出最集中的会话。"""
    hits = {k: [] for k in EVIDENCE_PATTERNS}
    for s in sessions:
        for st, it in _items(s):
            if it.get("kind") not in CONTENT_KINDS:
                continue
            t = it.get("text") or ""
            for name, pat in EVIDENCE_PATTERNS.items():
                for _ in re.finditer(pat, t):
                    hits[name].append((s.id, st.get("seq")))
    for name, rows in hits.items():
        per = Counter(f"{sid}#{seq}" for sid, seq in rows)
        top = "、".join(f"{k}×{v}" for k, v in per.most_common(3))
        print(f"== {name}: {len(rows)} 次（涉及 {len(per)} 处）")
        if top:
            print(f"   最集中：{top}")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="会话事件 JSON 的只读盘点")
    ap.add_argument("cmd", choices=["inventory", "groups", "tools", "progress", "gaps",
                                    "challenges", "windows", "evidence"])
    ap.add_argument("--dir", required=True, help="放着 *.json 会话导出的目录")
    ap.add_argument("--top", type=int, default=20)
    args = ap.parse_args(argv)
    sessions = load(Path(args.dir))
    if not sessions:
        print(f"{args.dir} 里没有会话 JSON")
        return 2
    print(f"# {len(sessions)} 个会话，{sum(len(s.steps) for s in sessions)} 个可见步骤"
          f"（标称 {sum(s.total_steps for s in sessions)}）\n")
    {"inventory": cmd_inventory, "groups": cmd_groups, "tools": cmd_tools,
     "progress": cmd_progress, "gaps": cmd_gaps,
     "challenges": cmd_challenges, "windows": cmd_windows,
     "evidence": cmd_evidence}[args.cmd](sessions, args)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
