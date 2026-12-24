#!/usr/bin/env python3
"""route.py —— 开题路由闸门：把"SOP 路由表"从文档变成一条必须跑过的命令。

动机（复盘）：一轮 15 题里至少 6 题所需能力**早就在仓库里**（IDOR 枚举、反射净化器画像、
include 四通道、sink 可达性判死），而且卡片、README、路由表全都有 —— 但我仍然手搓 curl。
根因不是缺工具，是 **"文档化"不等于"可发现"**：没有任何机制强迫我在手写第一个请求前
先过一遍路由表。

本工具把那一步变成硬闸门：
  record  用"我观察到的形状"去匹配 SOP 路由表 + 全部卡片，落一条可校验的记录
  check   校验记录存在（开题闸门 G0）；没有记录 = 不允许手搓
  match   只打印匹配结果（不落盘）

匹配算法对中文友好：中文按**二元组**切、英文/标识符按**整词**切，避免整句包含匹配失效。

用法:
  route.py record --task g-01 --observe 'URL 里有个像 ID 的数字, 换个 ID 返回 403'
  route.py check  --task g-01
  # 在 Agent 项目工作区中可省略 --task：自动使用 CTF_AGENT_PROJECT_ID 与 cwd。
  route.py match  --observe '过滤是 str_replace 删掉 ../ 和 ./'
  route.py --selftest
退出码: 0=有命中(或闸门已过) / 3=无命中(允许手搓,但要写理由) 或 闸门未过 / 1=输入错误
"""
from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import shlex
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SOP = os.path.join(REPO, "SOP.md")
CARDS = os.path.join(REPO, "playbooks", "cards")
WORK = os.path.join(REPO, "work")

# 泛化词：出现它们不算有效信号
STOP = {
    "的", "了", "是", "在", "和", "与", "或", "我", "他", "有", "无", "不", "就", "也",
    "都", "这", "那", "个", "上", "下", "里", "后", "前", "时", "会", "能", "要", "把",
    "被", "让", "给", "对", "从", "到", "为", "以", "而", "且", "但", "如", "果", "可",
    "the", "a", "an", "is", "are", "to", "of", "in", "on", "and", "or", "it", "this",
    "that", "with", "for", "be", "not", "no",
}


def tokens(text: str) -> set[str]:
    """中文二元组 + 英文整词 + 代码标识符（含下划线/点）。"""
    text = text.lower()
    out: set[str] = set()
    # 代码标识符与英文词
    for m in re.finditer(r"[a-z_][a-z0-9_.]{1,}", text):
        w = m.group(0)
        if w in STOP or len(w) < 3:
            continue
        out.add(w)
        # 拆分 `a.b` / `a_b`
        for part in re.split(r"[._]", w):
            if len(part) >= 3 and part not in STOP:
                out.add(part)
    # 中文二元组
    han = re.findall(r"[\u4e00-\u9fff]+", text)
    for run in han:
        if len(run) == 1:
            continue
        for i in range(len(run) - 1):
            bg = run[i:i + 2]
            if bg not in STOP:
                out.add(bg)
    return out


def parse_sop_rows(path: str) -> list[dict]:
    """从 SOP.md 的 markdown 表里抽出 (触发条件, 命令) 行。"""
    rows = []
    if not os.path.exists(path):
        return rows
    for line in open(path, encoding="utf-8", errors="ignore"):
        s = line.strip()
        if not s.startswith("|") or s.count("|") < 3:
            continue
        cells = [c.strip() for c in re.split(r"(?<!\\)\|", s)[1:-1]]
        if len(cells) < 2:
            continue
        trig, act = cells[0], cells[1]
        if set(trig) <= set("-: "):      # 分隔行
            continue
        if "tools/" not in act and "webprobe" not in act:
            continue
        rows.append({"src": "SOP 路由表", "trigger": trig, "action": act})
    return rows


def parse_cards(dirpath: str) -> list[dict]:
    rows = []
    if not os.path.isdir(dirpath):
        return rows
    for fn in sorted(os.listdir(dirpath)):
        if not fn.endswith(".md") or fn.startswith("README"):
            continue
        p = os.path.join(dirpath, fn)
        txt = open(p, encoding="utf-8", errors="ignore").read()
        # 取标题 + 触发条件/触发指纹 段落
        title = ""
        m = re.search(r"^#\s+(.+)$", txt, re.M)
        if m:
            title = m.group(1).strip()
        trig = ""
        m = re.search(r"触发(?:条件|指纹)[^\n]*\n(.*?)(?=\n-\s\*\*|\n##|\Z)", txt, re.S)
        if m:
            trig = re.sub(r"\s+", " ", m.group(1))[:600]
        # 命令：从正文里抓第一个 tools/ 调用
        cmds = re.findall(r"tools/[\w/]+\.(?:py|sh)[^\n`]*", txt)
        act = cmds[0].strip() if cmds else ""
        rows.append({"src": f"卡片 {fn[:-3]}", "title": title,
                     "trigger": (title + " " + trig).strip(), "action": act})
    return rows


def build_index() -> list[dict]:
    idx = parse_sop_rows(SOP) + parse_cards(CARDS)
    for r in idx:
        r["_tok"] = tokens(r["trigger"])
    return [r for r in idx if r["_tok"]]


def match(obs: str, idx: list[dict], topn: int = 6) -> list[dict]:
    ot = tokens(obs)
    scored = []
    for r in idx:
        hit = ot & r["_tok"]
        if not hit:
            continue
        # 覆盖率主导 + 命中数微调：长触发句不该靠堆词胜出
        score = len(hit) / max(1, len(r["_tok"])) * 0.7 + len(hit) / max(1, len(ot)) * 0.3
        scored.append({"score": round(score, 3), "hits": sorted(hit)[:8], **r})
    scored.sort(key=lambda x: -x["score"])
    return scored[:topn]


def fuzzy_match(obs: str, idx: list[dict], topn: int = 5, threshold: float = 0.45) -> list[dict]:
    """token 交集为零时的模糊兜底（借鉴 sapper-v2 recall）。

    观察词与触发词完全不相交时（错字、英文变体、部分词），difflib 的
    序列相似度仍能捞回相近路由。

    与 sapper 的差异：我们的触发句以中文为主、普遍较短，长英文观察句
    与之整串比较时相似度被长度稀释（实测 ~0.22），固定 0.45 会全空。
    所以这里对**触发句相对较短**的行做长度归一：用观察句与触发句的
    局部对齐比例（取触发句长度窗口内的最大 ratio），阈值只对这个
    归一值生效。
    """
    import difflib

    obs_l = (obs or "").lower().strip()
    if len(obs_l) < 8:          # 太短的查询模糊匹配噪声太大
        return []
    sm = difflib.SequenceMatcher(None, obs_l, "")
    scored = []
    for r in idx:
        hay = f"{r.get('trigger', '')} {r.get('title', '')}".lower().strip()
        if not hay:
            continue
        sm.set_seq2(hay)
        # 找 obs 中与 hay 最匹配的窗口（触发句短时不被稀释）
        best = 0.0
        obs_len = len(obs_l)
        hay_len = len(hay)
        win = max(hay_len, min(obs_len, hay_len * 3))
        for start in range(0, max(1, obs_len - win + 1), max(1, win // 2)):
            piece = obs_l[start:start + win]
            r_ = difflib.SequenceMatcher(None, piece, hay).ratio()
            if r_ > best:
                best = r_
        if best >= threshold:
            scored.append({"score": round(best, 3), "hits": ["fuzzy"], **r})
    scored.sort(key=lambda x: -x["score"])
    return scored[:topn]


_TASK_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$")


def _safe_task(task: str) -> str:
    """task 只能是一个目录名，绝不允许模型用路径穿越伪造记录位置。"""
    value = str(task or "").strip()
    if not value or not _TASK_RE.fullmatch(value):
        raise ValueError("task 必须是非空的字母数字目录标识（可含 ._-）")
    return value


def _calling_workspace(project_id: str, explicit: str = "") -> str:
    """从 run_cmd 的 cwd/env 还原项目工作区，而不是假设仓库根目录就是工作区。

    runner 会为每条命令注入 CTF_AGENT_PROJECT_ID，并把 cwd 设为项目 workspace。
    显式 --workspace/CTF_AGENT_WORKSPACE 只供人工与测试使用；正常模型调用无需提供。
    """
    chosen = str(explicit or os.environ.get("CTF_AGENT_WORKSPACE", "") or "").strip()
    if chosen:
        return os.path.abspath(os.path.expanduser(chosen))
    cwd = os.path.abspath(os.getcwd())
    if not project_id:
        return ""
    # 命令也可在 workspace/loot 等子目录运行，向上找到项目根。
    cur = cwd
    while True:
        if os.path.basename(cur) == project_id:
            return cur
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        cur = parent
    # 从仓库根手工调试时，使用实际默认 workspace 根，而不是 REPO/work。
    if cwd == REPO or cwd.startswith(REPO + os.sep):
        root = os.environ.get("CTF_AGENT_WORKSPACES_DIR", "").strip()
        if not root:
            root = os.path.join(REPO, "backend", "data", "workspaces")
        return os.path.join(os.path.abspath(root), project_id)
    # 正常 run_cmd 落在这里：cwd 就是调用上下文给出的当前项目工作区。
    return cwd


def _route_location(
    task: str = "", workspace: str = "", project_id_override: str = "",
) -> dict[str, str]:
    """计算唯一的记录位置；项目上下文中 task 永远取当前 project_id。

    旧实现让模型同时猜 task 与路径，并把记录写到 REPO/work/t1；G0 却在
    workspace/work/<code>/route.json 检查，导致真实 record 也过不了闸。
    """
    requested = str(task or "").strip()
    project_id = str(
        project_id_override or os.environ.get("CTF_AGENT_PROJECT_ID", "") or ""
    ).strip()
    if project_id and not _TASK_RE.fullmatch(project_id):
        raise ValueError("CTF_AGENT_PROJECT_ID 不是安全的项目标识")
    ws = _calling_workspace(project_id, workspace)
    if not project_id and ws:
        # 兼容直接从 p_<id> 工作区手工运行、但未注入 env 的场景。
        base = os.path.basename(ws)
        if base.startswith("p_") and _TASK_RE.fullmatch(base):
            project_id = base
    if project_id and ws:
        code = project_id
        root = os.path.join(ws, "work")
    else:
        code = _safe_task(requested) if requested else ""
        root = WORK
    path = os.path.join(root, code, "route.json") if code else os.path.join(root, "route.json")
    return {
        "project_id": project_id,
        "task": code,
        "requested_task": requested,
        "workspace": ws,
        "path": os.path.abspath(path),
    }


def _rec_path(task: str, workspace: str = "") -> str:
    return _route_location(task, workspace)["path"]


def _available_tasks(loc: dict[str, str]) -> list[str]:
    """返回当前上下文真正可用的标识；项目中优先且默认就是 project_id。"""
    current = loc.get("task", "")
    if loc.get("project_id") and loc.get("workspace"):
        return [current] if current else []
    work = os.path.dirname(os.path.dirname(loc["path"]))
    out = [current] if current else []
    try:
        for name in sorted(os.listdir(work)):
            if name not in out and _TASK_RE.fullmatch(name) and os.path.isdir(os.path.join(work, name)):
                out.append(name)
    except OSError:
        pass
    return out[:8]


def _repair_command(loc: dict[str, str]) -> str:
    task = loc.get("task") or "<task>"
    cmd = shlex.join([
        "python3", os.path.abspath(__file__), "record", "--task", task,
        "--observe", "<实际观察到的形状>",
    ])
    if loc.get("project_id") and loc.get("workspace"):
        return (
            f"cd {shlex.quote(loc['workspace'])} && "
            f"CTF_AGENT_PROJECT_ID={shlex.quote(loc['project_id'])} {cmd}"
        )
    return cmd


def _print_gate_error(loc: dict[str, str], detail: str) -> None:
    tasks = "、".join(_available_tasks(loc)) or "(无；请先提供 --task)"
    print(f"[3] 开题闸门未过：{detail}")
    print(f"    当前项目 id: {loc.get('project_id') or '(未知；请在项目工作区运行)'}")
    print(f"    可用 task 标识: {tasks}")
    print(f"    期望记录路径: {loc['path']}")
    print(f"    可执行修复: {_repair_command(loc)}")
    print("    若无命中，给同一 record 命令补 --reason '<现有工具不适用的真实原因>'；不要创建空 route.json。")


def _valid_record(rec: object, loc: dict[str, str]) -> tuple[bool, str]:
    """与 G0 的真实记录语义一致：观察非空，命中可审计或无命中理由非空。"""
    if not isinstance(rec, dict):
        return False, "route.json 不是 JSON 对象"
    if not str(rec.get("observe") or "").strip():
        return False, "route.json 缺少非空 observe"
    if not str(rec.get("ts") or "").strip():
        return False, "route.json 缺少记录时间 ts"
    if loc.get("project_id") and rec.get("task") != loc.get("task"):
        return False, f"route.json task 应为 {loc.get('task')}"
    matched = rec.get("matched")
    if not isinstance(matched, list):
        return False, "route.json 的 matched 必须是数组"
    if matched:
        if not all(isinstance(r, dict) and str(r.get("src") or "").strip() for r in matched):
            return False, "matched 中存在没有来源 src 的伪命中"
        return True, ""
    if not str(rec.get("reason_if_none") or "").strip():
        return False, "无命中且未写真实 --reason"
    return True, ""


def cmd_match(a) -> int:
    idx = build_index()
    res = match(a.observe, idx, a.topn)
    if not res:
        # token 交集为零：difflib 模糊兜底（借鉴 sapper-v2 recall）
        res = fuzzy_match(a.observe, idx, a.topn)
        if res:
            print("[i] 精确 token 匹配无命中，以下是模糊相似路由（可能不准，自行判断）：")
    if not res:
        print("[3] 没有匹配到任何路由 —— 先跑 `python3 tools/semroute.py match --observe '<观察>'` 宽召回（截断词也能捞回），仍无命中才允许手搓，并写下为什么现有能力都不适用")
        return 3
    for r in res:
        print(f"[{r['score']:.3f}] {r['src']}")
        if r.get("title"):
            print(f"        标题: {r['title']}")
        print(f"        触发: {r['trigger'][:150]}")
        if r["action"]:
            print(f"        动作: {r['action'][:170]}")
        print(f"        命中: {', '.join(r['hits'])}")
        print()
    return 0


def auto_record(
    *, task: str, workspace: str, observe: str, project_id: str = "",
    command: str = "",
) -> dict:
    """供后端 G0 调用：真实跑同一索引并原子落盘，不经过模型额外回合。

    无命中也记录真实空 matched；理由只陈述“本次命令形状未命中索引”，不冒充
    人工审计或命令执行成功。任何异常都由调用方捕获，绝不先造空 route.json。
    """
    loc = _route_location(task, workspace, project_id_override=project_id)
    obs = str(observe or "").strip()
    if not loc.get("task"):
        raise ValueError("无法确定当前项目 task")
    if not obs:
        raise ValueError("自动 G0 拒绝空 observe")
    idx = build_index()
    res = match(obs, idx, 6)
    reason = "" if res else "自动 G0：本次原始命令形状在 SOP/卡片索引中无命中"
    rec = {
        "task": loc["task"],
        "project_id": loc.get("project_id") or "",
        "ts": datetime.datetime.now().isoformat(timespec="seconds"),
        "observe": obs,
        "matched": [{"score": r["score"], "src": r["src"], "title": r.get("title", ""),
                     "trigger": r["trigger"][:200], "action": r["action"][:200]}
                    for r in res],
        "reason_if_none": reason,
        "automatic": True,
        "source": "run_cmd.G0",
        "command": str(command or obs)[:1000],
        "recorded_before_execution": True,
    }
    path = loc["path"]
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = f"{path}.tmp.auto.{os.getpid()}"
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(rec, f, ensure_ascii=False, indent=2)
            f.write("\n")
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    return {"record": rec, "path": path, "matched_count": len(res)}


def cmd_record(a) -> int:
    try:
        loc = _route_location(getattr(a, "task", ""), getattr(a, "workspace", ""))
    except ValueError as exc:
        print(f"[1] {exc}")
        return 1
    observe = str(getattr(a, "observe", "") or "").strip()
    reason = str(getattr(a, "reason", "") or "").strip()
    if not loc.get("task"):
        _print_gate_error(loc, "无法确定 task；项目内调用会自动使用当前 project_id")
        return 1
    if not observe:
        _print_gate_error(loc, "拒绝空 observe；必须记录实际观察，不能用空 route 伪造 G0")
        return 1

    idx = build_index()
    res = match(observe, idx, a.topn)
    if not res and not reason:
        _print_gate_error(loc, "路由无命中且未提供 --reason；未写入任何记录")
        return 3
    rec = {
        "task": loc["task"],
        "project_id": loc.get("project_id") or "",
        "ts": datetime.datetime.now().isoformat(timespec="seconds"),
        "observe": observe,
        "matched": [{"score": r["score"], "src": r["src"], "title": r.get("title", ""),
                     "trigger": r["trigger"][:200], "action": r["action"][:200]}
                    for r in res],
        "reason_if_none": reason,
    }
    p = loc["path"]
    os.makedirs(os.path.dirname(p), exist_ok=True)
    # 先写同目录临时文件再原子替换，避免中断留下可误判为有效的空 JSON。
    tmp = f"{p}.tmp.{os.getpid()}"
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(rec, f, ensure_ascii=False, indent=2)
            f.write("\n")
        os.replace(tmp, p)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)

    requested = loc.get("requested_task") or ""
    if loc.get("project_id") and requested and requested != loc["task"]:
        print(f"[i] 已忽略猜测的 --task {requested!r}；当前项目使用 {loc['task']!r}")
    if not res:
        print("[3] 无命中，已记为'手搓例外'。理由：", reason)
        print(f"    记录: {p}")
        return 3
    print(f"[+] 命中 {len(res)} 条路由，已记录 {p}")
    print(f"    项目: {loc.get('project_id') or '(standalone)'}；task: {loc['task']}")
    for r in res[:3]:
        print(f"    [{r['score']:.3f}] {r['src']} -> {r['action'][:100] or '(见卡片)'}")
    print("\n按上表**先跑现成工具**；确实不适用再手搓，并在 work/<task>/ 里记一行理由。")
    return 0


def cmd_check(a) -> int:
    try:
        loc = _route_location(getattr(a, "task", ""), getattr(a, "workspace", ""))
    except ValueError as exc:
        print(f"[1] {exc}")
        return 1
    p = loc["path"]
    if not os.path.isfile(p) or os.path.getsize(p) <= 0:
        _print_gate_error(loc, f"{p} 不存在或为空")
        return 3
    try:
        with open(p, encoding="utf-8") as f:
            rec = json.load(f)
    except (OSError, ValueError) as exc:
        _print_gate_error(loc, f"记录不可读/不是有效 JSON：{exc}")
        return 3
    valid, why = _valid_record(rec, loc)
    if not valid:
        _print_gate_error(loc, why)
        return 3
    n = len(rec.get("matched") or [])
    print(f"[+] 闸门已过：{rec['ts']} 命中 {n} 条；记录 {p}")
    return 0


def selftest() -> int:
    fails = []

    def ck(name, cond):
        print(f"  {'ok  ' if cond else 'FAIL'} {name}")
        if not cond:
            fails.append(name)

    print("[route] selftest")
    idx = build_index()
    ck("索引非空", len(idx) >= 20)
    ck("索引含 SOP 路由行", any(r["src"] == "SOP 路由表" for r in idx))
    ck("索引含卡片", any(r["src"].startswith("卡片") for r in idx))

    # 记忆口诀：「中文要二元组，英文要整词」
    t = tokens("URL里有像ID的数字")
    ck("中文切出二元组", "数字" in t or "像i" in "".join(t) or len(t) >= 2)
    ck("英文整词保留", "url" in tokens("URL 里有个 id"))

    # 五条真实形状必须路由到对的工具
    cases = [
        ("URL 和表单里出现像 ID 的数字, 换个 ID 返回 403, 有个 archive 动作接口", "objid_fuzz"),
        ("用户输入进了 include/require, 想读 /flag", "include_probe"),
        ("回显被剥掉了, 不知道服务端把 payload 改成了什么", "reflect_sink"),
        ("载荷要放进 User-Agent 走访问日志, 响应变成 0 字节", "escapechain"),
        ("过滤是 str_replace 把 ../ 和 ./ 删掉, 想要 ../", "bytepass"),
        ("模板注入成立但上下文是空的, 想要 SECRET_KEY", "objgraph"),
        ("同一个参数有的返回空有的返回整页, 0 字节不知道算哪种", "respforensics"),
    ]
    for obs, want in cases:
        res = match(obs, idx, 8)
        top = [r["action"] for r in res] + [r["src"] for r in res]
        blob = " ".join(top)
        ck(f"路由命中 {want}", want in blob)

    # 无关输入不该高分命中
    noise = match("今天天气不错适合写代码", idx, 3)
    ck("无关输入低命中", not noise or noise[0]["score"] < 0.6)

    # 闸门逻辑
    os.makedirs(WORK, exist_ok=True)
    task = "_selftest_route"
    p = _rec_path(task)
    if os.path.exists(p):
        os.unlink(p)
    ck("无记录时 check 失败", cmd_check(argparse.Namespace(task=task)) == 3)
    cmd_record(argparse.Namespace(task=task, observe="URL 里有个像 ID 的数字",
                                  topn=3, reason=""))
    ck("有记录时 check 通过", cmd_check(argparse.Namespace(task=task)) == 0)
    # 清理
    try:
        os.unlink(p)
        os.rmdir(os.path.dirname(p))
    except OSError:
        pass

    print()
    if fails:
        print(f"selftest FAILED ({len(fails)}): {', '.join(fails)}")
        return 1
    print(f"selftest OK ({15 - len(fails)}/15)")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="开题路由闸门")
    sub = ap.add_subparsers(dest="cmd")

    m = sub.add_parser("match")
    m.add_argument("--observe", required=True)
    m.add_argument("--topn", type=int, default=6)

    r = sub.add_parser("record")
    r.add_argument("--task", default="", help="standalone 任务标识；项目内自动使用当前 project_id")
    r.add_argument("--workspace", default="", help=argparse.SUPPRESS)
    r.add_argument("--observe", required=True)
    r.add_argument("--topn", type=int, default=6)
    r.add_argument("--reason", default="", help="无命中时手搓的理由")

    c = sub.add_parser("check")
    c.add_argument("--task", default="", help="standalone 任务标识；项目内自动使用当前 project_id")
    c.add_argument("--workspace", default="", help=argparse.SUPPRESS)

    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        return selftest()
    if a.cmd == "match":
        return cmd_match(a)
    if a.cmd == "record":
        return cmd_record(a)
    if a.cmd == "check":
        return cmd_check(a)
    ap.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
