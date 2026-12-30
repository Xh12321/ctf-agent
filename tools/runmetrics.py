#!/usr/bin/env python3
"""runmetrics.py —— 一场（或几场）真跑的成绩单：同一把尺子量每一道题。

【为什么要有这个工具】
复盘文档里那些数字（1,711,327 out tok、重复签名 14.9%、静默尾巴 111.5 分钟、
0 动作会话 121,390 tok）是**手写脚本一次性算出来的**。手写脚本的问题不是慢，
而是**不可比**：每换一道题就换一套口径，于是"这轮是不是比上轮好"永远说不清，
机制改动的效果也只能靠印象。这个工具把口径固定下来，同样的命令可以对着
任何一场跑的 self-log 目录再跑一遍。

【口径（每条都能从日志本身算出来，不猜）】
  sessions            会话数（本系统里 = 回合数快照数）
  calls               工具调用数
  out_tok             输出 token 合计（usage.output）
  reas_tok            推理 token 合计（usage.reasoning）
  in_tok / cache_read 输入 / 命中缓存
  err_steps           带 error 的步骤数（工具报错、回合异常）
  dup_calls           签名重复的调用数（同工具 + 同参数归一化后，第二次起算）
  dup_ratio           dup_calls / calls
  zero_action         一条工具都没调的会话数 + 它们烧掉的 out_tok
  wall_min            墙上时间：最早 first_captured_at → 最晚 last_active_at
  active_min          各会话 first→last 之和（真正在跑的时间）
  dead_min            >5 分钟的空隙之和（会话内部）
  tail_min            每个会话"最后一次活动 → last_active_at"之和（静默尾巴）
  flag_seen           正文里出现 `flag{` 的次数（**日志已脱敏**，只能计数，无法去重）

【一次跑的打分方式】
  python3 tools/runmetrics.py --dir <self-log 目录> --json /tmp/run.json
  下一场：python3 tools/runmetrics.py --dir <新目录> --baseline /tmp/run.json
对比时按 DIRECTION 判"变好还是变坏"：token / 空隙 / 重复 / 空转 越低越好，
flag_seen 越高越好。没有方向的数据不判好坏，只并排列出。

【已知量不出来的（写在这里，免得下次误用）】
  · 真旗数：日志里 `flag{***REDACTED***}`，值被抹掉 → 只数得到"看见旗"的次数；
    要知道 tokens/旗，请在命令行给 `--flags N`（从记分牌抄）。
  · 模型侧的墙钟延迟：日志只有 captured_at，没有请求发出/首 token 时刻。
  · 跨会话的因果：会话被 compact/timeout 切成很多段，工具只按 task_code 聚合。
用法:
  runmetrics.py --dir DIR [--json OUT] [--baseline IN] [--flags N] [--top 10]
  runmetrics.py --selftest
退出码: 0 正常；2 目录为空/日志读不了
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tempfile
import time
from collections import Counter
from datetime import datetime, timezone
from urllib.parse import urlsplit

# 闸门提示的 marker → 可读名。只统计"提示真的出现在模型眼前的次数"。
MARKERS = {
    "⚠ 入口换装": "hostswap",
    "⚠ 端口形态": "portform",
    "⚠ 中继截断": "relayclip",
    "⚠ 部分旗收口": "partialclose",
    "⚠ relay 通道": "relayreg",
    "⚠ 空转": "spin",
    "⚠ 交接里写": "handoff",
    "⚠ 自造观测": "selfobs",
    "⚠ 证据锚": "anchor",
}

# 变好/变坏的方向：-1 越小越好，+1 越大越好，0 不判
DIRECTION = {
    "out_tok": -1, "reas_tok": -1, "in_tok": -1, "calls": -1, "dup_calls": -1,
    "dup_ratio": -1, "dup_loose": -1, "dup_target": -1, "timeout_sessions": -1, "zero_action": -1, "zero_action_tok": -1, "wall_min": -1,
    "active_min": -1, "dead_min": -1, "tail_min": -1, "err_steps": -1,
    "flag_seen": +1, "sessions": 0, "cache_read": 0, "tools_distinct": 0,
    "paginated_sessions": 0, "tail_blind_sessions": 0,
    "span_min": 0, "timeout_sessions": 0, "timeout_min": 0,
    "steps_total": 0, "steps_captured": 0,
    "blocked": -1, "read_calls": -1, "read_paths": 0, "read_repeat": -1, "read_repeat_ratio": -1,
}

_FLAG_RE = re.compile(r"flag\{", re.I)
_GAP_SEC = 300.0


def _ts(text) -> float | None:
    s = str(text or "").strip()
    if not s:
        return None
    try:
        return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()
    except ValueError:
        pass
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def _block_family(text: str) -> str:
    """把一次"已拦截"归到家族 —— 用来区分"守卫在保护"和"守卫在误伤"。"""
    t = str(text or "")
    if "疑似读取本机敏感数据" in t:
        return "selfdata"
    if "还没有 SSH 横幅" in t or "转发端口还没有" in t:
        return "sshbanner"
    if "破坏性操作" in t:
        return "destructive"
    if "越界" in t:
        return "outofscope"
    if "口令喷洒" in t or "mega" in t.lower():
        return "spray"
    return "other"


def _sig(name: str, args) -> str:
    """调用签名：同工具 + 同参数归一化（只用来判"重复"，不做语义判断）。"""
    try:
        body = json.dumps(args, sort_keys=True, ensure_ascii=False)
    except (TypeError, ValueError):
        body = str(args)
    body = re.sub(r"\s+", " ", body).strip()
    return f"{name}|{body}"


def _sig_target(name: str, args) -> str:
    """目标签名：**打的是不是同一个东西**（HTTP 去掉 query/头，命令压空白）。

    这一档最贴近"重打浪费"的直觉：`GET http://10.0.181.144/` 打了 22 次，
    参数（header/cookie）每次可能不同，但目标一模一样 —— 严格签名抓不到它，
    目标签名能。缓存（cmdcache / http 缓存）用的正是这一档的粒度。
    """
    a = args if isinstance(args, dict) else {}
    if name == "http_request":
        try:
            u = urlsplit(str(a.get("url") or ""))
            base = f"{u.scheme}://{u.netloc}{u.path}"
        except ValueError:
            base = str(a.get("url") or "")
        return f"http|{str(a.get('method') or 'GET').upper()}|{base}|{a.get('session') or 'default'}"
    if name == "run_cmd":
        return "cmd|" + re.sub(r"\s+", " ", str(a.get("command") or "")).strip()
    return _sig(name, args)


def _sig_loose(name: str, args) -> str:
    """宽松签名：数字归一成 `#`。用来区分"真重复"与"同一类动作换了目标"。

    严格签名（`_sig`）只认"一字不差的重打"，那是真正浪费钱的那一批；
    宽松签名会把 `/p/1` 与 `/p/2` 算作同形 —— 它**不是**浪费（换 ID 是必要的），
    所以两个数都给，但结论只能拿严格那个去算"省下多少"。
    """
    return re.sub(r"\d+", "#", _sig(name, args))


def load_logs(path: str) -> list[dict]:
    """读 self-log：单文件或目录下所有 *.json。"""
    files: list[str] = []
    if os.path.isdir(path):
        files = sorted(
            os.path.join(path, n) for n in os.listdir(path) if n.endswith(".json"))
    else:
        files = [path]
    out = []
    for f in files:
        try:
            with open(f, encoding="utf-8") as fh:
                d = json.load(fh)
        except (OSError, json.JSONDecodeError):
            continue
        if isinstance(d, dict) and "session" in d and "steps" in d:
            d["__file"] = os.path.basename(f)
            out.append(d)
    return out


def summarize(logs: list[dict]) -> dict:
    """把一批 self-log 压成一张成绩单。"""
    totals = Counter({k: 0 for k in DIRECTION})     # 一项都没发生也要出现在成绩单上
    gate = Counter()
    tools = Counter()
    flags_per_task: Counter = Counter()
    tasks: dict[str, dict] = {}
    zero_tok = 0
    blocks: Counter = Counter()      # policy 拦截家族
    reads: Counter = Counter()       # read_file 目标（决定"切片税"有多大）
    sigs: Counter = Counter()
    loose_sigs: Counter = Counter()
    target_sigs: Counter = Counter()
    g_first = g_last = None
    _flag_sessions = 0

    for d in logs:
        sess = d.get("session") or {}
        task = str(sess.get("task_code") or sess.get("group_id") or sess.get("id") or "?")
        t = tasks.setdefault(task, {"sessions": 0, "calls": 0, "out_tok": 0, "flag_seen": 0,
                                    "_first": None, "_last": None})
        t["sessions"] += 1
        totals["sessions"] += 1

        first = _ts(sess.get("first_captured_at"))
        last = _ts(sess.get("last_active_at"))
        if first and (t["_first"] is None or first < t["_first"]):
            t["_first"] = first
        if last and (t["_last"] is None or last > t["_last"]):
            t["_last"] = last
        if first and (g_first is None or first < g_first):
            g_first = first
        if last and (g_last is None or last > g_last):
            g_last = last

        _span = (last - first) / 60.0 if (first and last) else 0.0
        totals["span_min"] += _span
        if str(sess.get("closed_reason") or "").lower() in ("timeout", "cut", "forced"):
            totals["timeout_sessions"] += 1
            totals["timeout_min"] += _span

        steps = d.get("steps") or []
        step_times = [_ts(s.get("captured_at")) for s in steps if _ts(s.get("captured_at"))]
        step_times.sort()
        if len(step_times) >= 2:
            totals["active_min"] += (step_times[-1] - step_times[0]) / 60.0
            for a, b in zip(step_times, step_times[1:]):
                if b - a > _GAP_SEC:
                    totals["dead_min"] += (b - a) / 60.0
        # 尾巴只统计**完整抓取**的会话：分页只抓到第 1 页时，"末次活动"落在页边界上，
        # 算出来的尾巴是假象（实测 T-Vuls 的 111.5 分钟全部来自这 20 个会话，
        # 完整抓取的那些会话尾巴合计 0.0 分钟）。
        _pg = d.get("pagination") if isinstance(d.get("pagination"), dict) else {}
        try:
            _total = int(_pg.get("total") or 0)
        except (TypeError, ValueError):
            _total = 0
        _blind = _total > len(steps)
        if _blind:
            totals["tail_blind_sessions"] += 1
        elif step_times and last:
            totals["tail_min"] += max(0.0, (last - step_times[-1]) / 60.0)

        calls_here = 0
        out_here = 0
        sess_flags = 0
        step_usage = Counter()
        for st in steps:
            if st.get("error"):
                totals["err_steps"] += 1
            usage = st.get("usage") or {}
            for k_src in ("output", "reasoning", "input", "cache_read"):
                v = usage.get(k_src)
                if isinstance(v, (int, float)):
                    step_usage[k_src] += int(v)
            for it in st.get("items") or []:
                kind = it.get("kind")
                if kind == "tool_call":
                    calls_here += 1
                    totals["calls"] += 1
                    name = str(it.get("name") or "?")
                    tools[name] += 1
                    sigs[_sig(name, it.get("args"))] += 1
                    loose_sigs[_sig_loose(name, it.get("args"))] += 1
                    target_sigs[_sig_target(name, it.get("args"))] += 1
                if str(it.get("kind") or "") == "tool_call" and str(it.get("name") or "") == "read_file":
                    _rp = str(((it.get("args") or {}) if isinstance(it.get("args"), dict) else {}).get("path") or "")
                    if _rp:
                        # 按「任务 + 路径」计数：不同题都有 FINDINGS.md/BRIEF.md，
                        # 只用路径会把跨题同名文件算成"重复读"。
                        reads[(task, _rp)] += 1
                text = it.get("text") or ""
                if text:
                    if str(it.get("kind") or "") == "tool_result" and "已拦截" in text:
                        blocks[_block_family(text)] += 1
                    hits = len(_FLAG_RE.findall(text))
                    if hits:
                        sess_flags += hits
                        totals["flag_seen"] += hits
                        t["flag_seen"] += hits
                        flags_per_task[task] += hits
                    for mk, label in MARKERS.items():
                        if mk in text:
                            gate[label] += text.count(mk)
        # usage：**session 级是权威**。归档日志按 50 步分页，只抓了第 1 页的会话
        # step 级合计会少一半（实测 96 份里 20 份被截断：step 级 885,992 vs 会话级 1,711,327）。
        su = sess.get("usage") if isinstance(sess.get("usage"), dict) else {}
        use = {}
        for k_src, k_dst in (("output", "out_tok"), ("reasoning", "reas_tok"),
                             ("input", "in_tok"), ("cache_read", "cache_read")):
            v = su.get(k_src)
            use[k_dst] = int(v) if isinstance(v, (int, float)) else int(step_usage.get(k_src, 0))
            totals[k_dst] += use[k_dst]
        out_here = use["out_tok"]
        if _blind:
            totals["paginated_sessions"] += 1
        totals["steps_total"] += max(len(steps), _total)
        totals["steps_captured"] += len(steps)
        if sess_flags:
            _flag_sessions += 1
        t["calls"] += calls_here
        t["out_tok"] += out_here
        if calls_here == 0:
            totals["zero_action"] += 1
            zero_tok += out_here

    totals["dup_calls"] = sum(c - 1 for c in sigs.values() if c > 1)
    totals["dup_loose"] = sum(c - 1 for c in loose_sigs.values() if c > 1)
    totals["dup_target"] = sum(c - 1 for c in target_sigs.values() if c > 1)
    totals["dup_ratio"] = round(totals["dup_calls"] / totals["calls"], 4) if totals["calls"] else 0.0
    totals["zero_action_tok"] = zero_tok
    totals["tools_distinct"] = len(tools)
    totals["wall_min"] = round((g_last - g_first) / 60.0, 1) if (g_first and g_last) else 0.0
    totals["sessions_flag_seen"] = _flag_sessions
    totals["blocked"] = sum(blocks.values())
    totals["read_calls"] = sum(reads.values())
    totals["read_paths"] = len(reads)
    totals["read_repeat"] = sum(c - 1 for c in reads.values() if c > 1)
    totals["read_repeat_ratio"] = (
        round(totals["read_repeat"] / totals["read_calls"], 4) if totals["read_calls"] else 0.0
    )

    task_rows = []
    for name, t in tasks.items():
        wall = ((t["_last"] - t["_first"]) / 60.0) if (t["_last"] and t["_first"]) else 0.0
        task_rows.append({
            "task": name, "sessions": t["sessions"], "calls": t["calls"],
            "out_tok": t["out_tok"], "flag_seen": t["flag_seen"],
            "wall_min": round(wall, 1),
            "tok_per_call": int(t["out_tok"] / t["calls"]) if t["calls"] else 0,
        })
    task_rows.sort(key=lambda r: -r["out_tok"])

    out = {k: (round(v, 1) if isinstance(v, float) else v) for k, v in totals.items()}
    out["tasks"] = task_rows
    out["gates"] = dict(gate)
    out["top_tools"] = tools.most_common(12)
    out["block_families"] = dict(blocks)
    out["read_top"] = [[k[1], v] for k, v in reads.most_common(5)]
    out["sessions_with_flags"] = _flag_sessions
    return out


_BRIEF_RE = re.compile(r"## 题目简报\s*\n\s*(.+)")
_TARGET_RE = re.compile(r"(?:\d{1,3}\.){3}\d{1,3}|https?://|[a-z0-9-]+\.(?:local|lab|com|net|cn)\b")


def brief_of(log: dict) -> str:
    """从会话标题里抠「题目简报」首行 —— 用它在同一 task_code 下分组。

    为什么需要它：自建题库那一批 self-log 是**一个 task_code 下挂十几道题**，
    按 task 聚合只能得到一行总数，看不出"哪道题吃掉了时间"。简报首行是题面的
    第一句，天然稳定、且不含题号（不会把题名写进报告）。
    """
    title = str(((log or {}).get("session") or {}).get("title") or "")
    m = _BRIEF_RE.search(title)
    if not m:
        return ""
    # 标题里的题面会被截断（同一道题在不同会话里可能截在"Flag"/"…"前后不同的地方），
    # 所以分组只看首行前 12 个字；展示时另取最长的那份（见 split_by_brief）。
    return m.group(1).strip().rstrip("…").strip()[:12]


def _calls_of(log: dict) -> list[dict]:
    return [it for st in (log.get("steps") or []) for it in (st.get("items") or [])
            if str(it.get("kind") or "") == "tool_call"]


def attention_split(logs: list[dict]) -> dict:
    """调用落点：**打目标**（参数里出现 IP/URL/域名） vs **本地**（读盘/记账/知识库）。

    这一刀回答的是"这轮到底有多少动作真的碰到了题"。读自己的笔记、写节点、
    查 kb 都是必要的，但它们不产生新事实 —— 混在一起看，会出现"调用很多但寸步未进"。
    """
    hit = {"target": 0, "local": 0}
    for log in logs:
        for it in _calls_of(log):
            args = it.get("args")
            blob = json.dumps(args, ensure_ascii=False, default=str) if args else ""
            hit["target" if _TARGET_RE.search(blob) else "local"] += 1
    total = hit["target"] + hit["local"]
    hit["target_ratio"] = round(hit["target"] / total, 4) if total else 0.0
    return hit


def split_by_brief(logs: list[dict]) -> list[dict]:
    """按题目简报分组：每题多少会话 / 调用 / 输出 tok / 报旗 / 出现在第几遍。"""
    rows: dict[str, dict] = {}
    for log in logs:
        brief = brief_of(log)
        if not brief:
            continue
        sess = log.get("session") or {}
        r = rows.setdefault(brief, {"brief": brief, "sessions": 0, "calls": 0, "out_tok": 0,
                                    "report_flag": 0, "rounds": set(), "lead": 0,
                                    "_first": None, "_last": None})
        # 同一道题的题面在不同会话里截断位置不同：展示用最长那份，别用被截得最短的。
        _full = str(sess.get("title") or "")
        _m = _BRIEF_RE.search(_full)
        if _m and len(_m.group(1).strip()) > len(r["brief"]):
            r["brief"] = _m.group(1).strip().rstrip("…").strip()[:60]
        r["sessions"] += 1
        calls = _calls_of(log)
        r["calls"] += len(calls)
        r["report_flag"] += sum(1 for c in calls if str(c.get("name") or "") == "report_flag")
        usage = sess.get("usage") if isinstance(sess.get("usage"), dict) else {}
        _out = usage.get("output")
        if not isinstance(_out, (int, float)):
            # 会话级 usage 缺了才退回步级合计（归档日志里会话级是权威，见 summarize 的注释）
            _out = sum(int((st.get("usage") or {}).get("output") or 0)
                       for st in (log.get("steps") or []))
        r["out_tok"] += int(_out or 0)
        title = str(sess.get("title") or "")
        if title.startswith("[ctf-agent 编排器"):
            r["lead"] += 1
        m = re.search(r"第 (\d+) 轮", title)
        if m:
            r["rounds"].add(int(m.group(1)))
        first, last = _ts(sess.get("first_captured_at")), _ts(sess.get("last_active_at"))
        if first and (r["_first"] is None or first < r["_first"]):
            r["_first"] = first
        if last and (r["_last"] is None or last > r["_last"]):
            r["_last"] = last
    out = []
    for r in rows.values():
        r["rounds"] = sorted(r["rounds"])
        r["wall_min"] = round(((r["_last"] or 0) - (r["_first"] or 0)) / 60.0, 1)
        r["passes"] = len(r["rounds"])
        del r["_first"], r["_last"]
        out.append(r)
    out.sort(key=lambda x: (-x["out_tok"], x["brief"]))
    return out


def render_split(rows: list[dict], attention: dict | None = None, limit: int = 20) -> str:
    L = []
    if attention:
        total = attention["target"] + attention["local"]
        L.append(f"动作落点：打目标 {attention['target']} 次 / 本地 {attention['local']} 次"
                 f"（碰到题的比例 {attention['target_ratio'] * 100:.0f}%）")
        L.append("")
    if not rows:
        return "\n".join(L) if L else ""
    L.append(f"{'题目（简报首行）':44} {'会话':>4} {'遍':>3} {'调用':>5} {'输出tok':>10} "
             f"{'报旗':>4} {'tok/旗':>9} {'跨度m':>6} {'出现的遍':>12}")
    for r in rows[:limit]:
        per_flag = f"{r['out_tok'] / r['report_flag']:,.0f}" if r["report_flag"] else "-"
        passes = ",".join(str(x) for x in r["rounds"]) or "-"
        L.append(f"{r['brief'][:44]:44} {r['sessions']:4} {r['passes']:3} {r['calls']:5} "
                 f"{r['out_tok']:10,} {r['report_flag']:4} {per_flag:>9} {r['wall_min']:6} {passes:>12}")
    return "\n".join(L)


def compare(now: dict, base: dict) -> list[tuple[str, float, float, str]]:
    rows = []
    for key, dirn in DIRECTION.items():
        if key not in base or key not in now:
            continue
        a, b = base[key], now[key]
        if not isinstance(a, (int, float)) or not isinstance(b, (int, float)):
            continue
        if a == b:
            verdict = "="
        elif dirn == 0:
            verdict = "·"
        elif (b - a) * dirn > 0:
            verdict = "好"
        else:
            verdict = "坏"
        rows.append((key, a, b, verdict))
    return rows


def render(res: dict, flags: int | None = None, top: int = 10) -> str:
    L = []
    L.append(f"会话 {res['sessions']} · 调用 {res['calls']} · 输出 {res['out_tok']:,} tok "
             f"· 推理 {res.get('reas_tok', 0):,} tok · 缓存命中 {res.get('cache_read', 0):,}")
    L.append(f"重复调用 {res['dup_calls']} ({res['dup_ratio'] * 100:.1f}%)"
             f" / 同目标 {res.get('dup_target', 0)} / 同形 {res.get('dup_loose', 0)} · "
             f"报错步骤 {res.get('err_steps', 0)} · 用到 {res.get('tools_distinct', 0)} 个工具")
    L.append(f"0 动作会话 {res['zero_action']} 个（烧掉 {res['zero_action_tok']:,} tok）· "
             f"见过 flag 的会话 {res.get('sessions_with_flags', 0)} 个")
    if res.get("paginated_sessions"):
        cov = (res["steps_captured"] / res["steps_total"] * 100) if res.get("steps_total") else 0
        L.append(f"⚠ {res['paginated_sessions']} 个会话被分页截断（只抓到第 1 页）：步骤覆盖 "
                 f"{res['steps_captured']}/{res['steps_total']}（{cov:.0f}%）→ "
                 "**调用数/重复/闸门计数只是下界**；这些会话的尾巴不进 tail_min（页边界不是静默）")
    L.append(f"墙上 {res.get('wall_min', 0)} 分钟 · 活跃 {res.get('active_min', 0)} 分钟 · "
             f"空隙 {res.get('dead_min', 0)} 分钟 · 静默尾巴 {res.get('tail_min', 0)} 分钟")
    if flags:
        L.append(f"记分牌给的真旗 {flags} 面 → {res['out_tok'] / flags:,.0f} tok/旗")
    if res.get("span_min"):
        share = res["timeout_min"] / res["span_min"] * 100
        L.append(f"回合被砍 {res['timeout_sessions']} 个会话（{res['timeout_min']:.0f} 分钟 / "
                 f"全程 {res['span_min']:.0f} 分钟 = {share:.0f}%）：这部分是"
                 "「干到一半被墙钟关掉」，下一回合要重新拿到现场")
    if res.get("blocked"):
        fam = res.get("block_families") or {}
        detail = " · ".join(f"{k} {v}" for k, v in sorted(fam.items(), key=lambda kv: -kv[1]))
        L.append(f"守卫拦截 {res['blocked']} 次：{detail}")
    if res.get("read_calls"):
        rt = res.get("read_top") or []
        top_reads = ("（最常重读：" + " · ".join(f"{n.split('/')[-1]}×{c}" for n, c in rt[:3]) + "）") if rt else ""
        L.append(f"read_file {res['read_calls']} 次 / {res.get('read_paths', 0)} 个文件 · "
                 f"重复读 {res.get('read_repeat', 0)} 次"
                 f"（{res.get('read_repeat_ratio', 0) * 100:.0f}%）{top_reads}")
    if res.get("gates"):
        g = " · ".join(f"{k} {v}" for k, v in sorted(res["gates"].items(), key=lambda kv: -kv[1]))
        L.append(f"闸门触发：{g}")
    if res.get("tasks"):
        L.append("")
        L.append(f"{'任务':32} {'会话':>4} {'调用':>5} {'输出tok':>10} {'tok/调用':>8} {'旗':>4} {'墙上m':>6}")
        for r in res["tasks"][:top]:
            L.append(f"{r['task'][:32]:32} {r['sessions']:4} {r['calls']:5} "
                     f"{r['out_tok']:10,} {r['tok_per_call']:8,} {r['flag_seen']:4} {r['wall_min']:6}")
    if res.get("top_tools"):
        L.append("")
        L.append("常用工具：" + " · ".join(f"{n}×{c}" for n, c in res["top_tools"]))
    return "\n".join(L)


def _demo_log(calls: int, out: int, flag_text: str = "") -> dict:
    steps = [{"captured_at": "2026-12-08T10:00:00Z", "usage": {"output": out // 2, "input": 100},
              "items": [{"kind": "tool_call", "name": "run_cmd", "args": {"command": "id"}}]}]
    steps.append({"captured_at": "2026-12-08T10:01:00Z", "usage": {"output": out - out // 2},
                  "items": ([{"kind": "tool_call", "name": "run_cmd", "args": {"command": "id"}}] * calls
                            + ([{"kind": "tool_result", "text": flag_text}] if flag_text else []))})
    return {"session": {"task_code": "t1", "id": 1, "first_captured_at": "2026-12-08T10:00:00Z",
                        "last_active_at": "2026-12-08T10:20:00Z"}, "steps": steps}


def selftest() -> int:
    logs = [_demo_log(3, 1000, "flag{abc}"), _demo_log(1, 500)]
    d = tempfile.mkdtemp()
    for i, lg in enumerate(logs):
        with open(os.path.join(d, f"{i}.json"), "w", encoding="utf-8") as fh:
            json.dump(lg, fh)
    r = summarize(load_logs(d))
    assert r["sessions"] == 2, r
    assert r["calls"] == 2 + 3 + 1, r
    assert r["out_tok"] == 1500, r
    assert r["flag_seen"] == 1, r
    assert r["dup_calls"] == 5, r            # 6 条同签名 "run_cmd id" → 5 条重复
    assert r["tools_distinct"] == 1, r
    assert r["active_min"] == 2.0, r          # 两个会话各 1 分钟
    assert r["zero_action"] == 0, r
    assert abs(r["tail_min"] - 38.0) < 0.01, r      # 每个会话 19 分钟尾巴 ×2
    assert abs(r["dead_min"] - 0.0) < 0.01, r
    r2 = summarize(load_logs(d))
    assert compare(r2, r) and all(v == "=" for *_x, v in compare(r2, r)), compare(r2, r)
    empty = summarize([])
    assert empty["sessions"] == 0 and empty["dup_ratio"] == 0.0
    print("selftest OK")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="self-log 成绩单：跨场次可比的解题效率口径")
    ap.add_argument("--dir", help="self-log 目录（或单个 json 文件）")
    ap.add_argument("--json", help="把成绩单写到这个路径（供下次 --baseline 用）")
    ap.add_argument("--baseline", help="上次的成绩单，给出逐项好/坏判定")
    ap.add_argument("--flags", type=int, default=0, help="记分牌上的真旗数（算 tok/旗）")
    ap.add_argument("--top", type=int, default=10)
    ap.add_argument("--split", choices=["", "brief"], default="",
                    help="brief：按「题目简报」首行分组（一个 task_code 下有多道题时用）")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args(argv)

    if a.selftest:
        return selftest()
    if not a.dir:
        ap.error("需要 --dir（或用 --selftest）")
    logs = load_logs(a.dir)
    if not logs:
        print(f"没读到 self-log：{a.dir}", file=sys.stderr)
        return 2
    res = summarize(logs)
    res["generated_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    res["source"] = os.path.abspath(a.dir)
    print(render(res, flags=a.flags, top=a.top))
    if a.split == "brief":
        rows = split_by_brief(logs)
        if rows:
            print("")
            print(render_split(rows, attention_split(logs), limit=a.top))
        else:
            print("\n（没有会话标题带「## 题目简报」，--split brief 跳过）")

    if a.baseline:
        try:
            with open(a.baseline, encoding="utf-8") as fh:
                base = json.load(fh)
        except (OSError, json.JSONDecodeError) as e:
            print(f"\n基线读不了：{e}", file=sys.stderr)
        else:
            print("\n对照基线：")
            print(f"  {'指标':16} {'基线':>12} {'本次':>12}  判定")
            for key, old, new, verdict in compare(res, base):
                print(f"  {key:16} {old:>12,} {new:>12,}  {verdict}")

    if a.json:
        with open(a.json, "w", encoding="utf-8") as fh:
            json.dump(res, fh, ensure_ascii=False, indent=1)
        print(f"\n成绩单已写入：{a.json}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
