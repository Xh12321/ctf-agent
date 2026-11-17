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


def _rec_path(task: str) -> str:
    return os.path.join(WORK, task, "route.json")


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


def cmd_record(a) -> int:
    idx = build_index()
    res = match(a.observe, idx, a.topn)
    rec = {
        "task": a.task,
        "ts": datetime.datetime.now().isoformat(timespec="seconds"),
        "observe": a.observe,
        "matched": [{"score": r["score"], "src": r["src"], "title": r.get("title", ""),
                     "trigger": r["trigger"][:200], "action": r["action"][:200]}
                    for r in res],
        "reason_if_none": a.reason or "",
    }
    p = _rec_path(a.task)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8") as f:
        json.dump(rec, f, ensure_ascii=False, indent=2)

    if not res:
        print("[3] 无命中，已记为'手搓例外'。理由：", a.reason or "(未填 --reason)")
        print(f"    记录: {p}")
        return 3
    print(f"[+] 命中 {len(res)} 条路由，已记录 {p}")
    for r in res[:3]:
        print(f"    [{r['score']:.3f}] {r['src']} -> {r['action'][:100] or '(见卡片)'}")
    print("\n按上表**先跑现成工具**；确实不适用再手搓，并在 work/<task>/ 里记一行理由。")
    return 0


def cmd_check(a) -> int:
    p = _rec_path(a.task)
    if not os.path.exists(p):
        print(f"[3] 开题闸门未过：{p} 不存在")
        print("    先跑: tools/route.py record --task "
              f"{a.task} --observe '<你观察到的形状>'")
        return 3
    rec = json.load(open(p, encoding="utf-8"))
    n = len(rec.get("matched") or [])
    print(f"[+] 闸门已过：{rec['ts']} 命中 {n} 条")
    if n == 0 and not rec.get("reason_if_none"):
        print("[3] 无命中且未写理由 —— 补 --reason 再 record")
        return 3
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
    r.add_argument("--task", required=True)
    r.add_argument("--observe", required=True)
    r.add_argument("--topn", type=int, default=6)
    r.add_argument("--reason", default="", help="无命中时手搓的理由")

    c = sub.add_parser("check")
    c.add_argument("--task", required=True)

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
