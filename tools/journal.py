#!/usr/bin/env python3
"""journal —— 战役复盘飞轮:结构化做题日志 + 缺失知识沉淀。

动机(实战复盘):每次"搜了才会"的题,若不把缺失的推理步骤显式写成
checklist 条目,下一道同类题还是要搜。本工具把做题时间线/搜索依赖/缺失知识
结构化落盘,`report` 汇总输出飞轮输入(该补什么知识、哪类题最耗时)。

用法:
  journal.py log <题号> "A(b)=mask⊗w_b 结构已验证"
  journal.py show <题号>
  journal.py start <题号> --cat crypto --pts 500    # 开题(计时起点)
  journal.py retro --ch <题号> --cat crypto --searched yes --solved yes \
      --missing "win predicate 代数化未先行" --technique "浮点吸收三步"
  journal.py report
  journal.py --selftest
落盘 ~/ctf-data/journal.jsonl(CTF_DATA_DIR 可覆盖;含 flag 类内容勿写入)。
"""
import argparse
import json
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "protocol"))
from protolib import data_dir  # noqa: E402

JFILE = os.path.join(data_dir(), "journal.jsonl")


def _load():
    if not os.path.exists(JFILE):
        return []
    return [json.loads(l) for l in open(JFILE) if l.strip()]


def _append(rec):
    with open(JFILE, "a") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")


def cmd_log(ch, text):
    _append({"ts": round(time.time(), 2), "kind": "log", "ch": ch, "text": text})
    return 0


def cmd_start(ch, cat, pts):
    _append({"ts": round(time.time(), 2), "kind": "start", "ch": ch,
             "cat": cat, "pts": pts})
    print(f"[ok] 开题 {ch}({cat},{pts}分)→ {JFILE}")
    return 0


def cmd_retro(ch, cat, searched, solved, missing, technique, note,
             lineage=None):
    """lineage=解题方向来源(复盘三轮发现的隐性外部依赖要显式记账):
      self-derived        自己从结构推出(默认,健康)
      name-hint           题名/描述的文字暗示(g-24 'diffecient')
      prototype-recognition 训练数据里的同型题认出(g-08/09/15 快速识别)
      carried             旧战役同题旧账(重吃)
      searched            搜了 writeup(最后手段)
    规则:searched=yes 且未显式给 lineage → 记 searched(防止漏记)。"""
    if lineage is None:
        lineage = "searched" if searched == "yes" else "self-derived"
    _append({"ts": round(time.time(), 2), "kind": "retro", "ch": ch,
             "cat": cat, "searched": searched, "solved": solved,
             "missing": missing or "", "technique": technique or "",
             "note": note or "", "lineage": lineage})
    print(f"[ok] retro {ch} 已记录 → {JFILE}(lineage={lineage})")
    return 0


def cmd_show(ch):
    recs = [r for r in _load() if r.get("ch") == ch]
    if not recs:
        print(f"(无 {ch} 记录)")
        return 0
    t0 = next((r["ts"] for r in recs if r["kind"] == "start"), None)
    for r in recs:
        dt = f"+{(r['ts'] - t0) / 60:.0f}m" if t0 and r["kind"] != "start" else ""
        if r["kind"] == "retro":
            print(f"  [retro] searched={r['searched']} solved={r['solved']} "
                  f"lineage={r.get('lineage', '?')} "
                  f"missing={r['missing']!r} technique={r['technique']!r}")
        else:
            print(f"  [{r['ts']}] {dt:6} {r.get('text', r['kind'])}")
    return 0


def cmd_report():
    recs = _load()
    chs = {}
    for r in recs:
        chs.setdefault(r["ch"], []).append(r)
    print(f"=== 战役日志({len(recs)} 条,{len(chs)} 题)→ {JFILE} ===")
    solved = searched = 0
    miss, tech = [], []
    for ch, rs in chs.items():
        retro = next((r for r in rs if r["kind"] == "retro"), None)
        t0 = next((r["ts"] for r in rs if r["kind"] == "start"), None)
        dur = f"{(rs[-1]['ts'] - t0) / 60:.0f}m" if t0 else "?"
        tag = ""
        if retro:
            solved += retro["solved"] == "yes"
            searched += retro["searched"] == "yes"
            if retro["missing"]:
                miss.append(f"{ch}:{retro['missing']}")
            if retro["technique"]:
                tech.append(f"{ch}:{retro['technique']}")
            tag = (f" solved={retro['solved']} searched={retro['searched']}"
                   f" 耗时{dur}")
        print(f"  {ch:8} {len(rs):3} 事件{tag}")
    print(f"\n解出 {solved} 题(其中 {searched} 题依赖搜索)")
    if miss:
        print("\n[飞轮-缺失知识](应补进 playbook 的条目):")
        for m in miss:
            print(f"  - {m}")
    if tech:
        print("\n[飞轮-已验证技巧](已可复用):")
        for t in tech:
            print(f"  - {t}")
    return 0


def selftest():
    global JFILE
    orig = JFILE
    JFILE = os.path.join(data_dir(), "selftest_journal.jsonl")
    if os.path.exists(JFILE):
        os.unlink(JFILE)
    rc = (cmd_start("t-1", "crypto", 500) + cmd_log("t-1", "发现结构X")
          + cmd_retro("t-1", "crypto", "yes", "yes",
                      "浮点吸收没想起来", "absorption 三步", "")
          + cmd_start("t-2", "web", 300) + cmd_log("t-2", "SSTI 指纹")
          + cmd_retro("t-2", "web", "no", "yes", "", "模板注入", "",
                      lineage="name-hint"))
    recs = _load()
    assert rc == 0 and len(recs) == 6, recs
    r1 = next(r for r in recs if r["kind"] == "retro" and r["ch"] == "t-1")
    r2 = next(r for r in recs if r["kind"] == "retro" and r["ch"] == "t-2")
    assert r1["lineage"] == "searched", r1       # searched=yes 未指定 → searched
    assert r2["lineage"] == "name-hint", r2
    JFILE = orig
    os.unlink(os.path.join(data_dir(), "selftest_journal.jsonl"))
    print("journal selftest: PASS(start/log/retro+lineage 落盘回读)")
    return 0


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd")
    for name in ("log", "show"):
        s = sub.add_parser(name)
        s.add_argument("ch")
        if name == "log":
            s.add_argument("text")
    s = sub.add_parser("start")
    s.add_argument("ch")
    s.add_argument("--cat", default="?")
    s.add_argument("--pts", type=int, default=0)
    s = sub.add_parser("retro")
    s.add_argument("--ch", required=True)
    s.add_argument("--cat", default="?")
    s.add_argument("--searched", choices=["yes", "no"], default="no")
    s.add_argument("--solved", choices=["yes", "no"], default="no")
    s.add_argument("--lineage", choices=[
        "self-derived", "name-hint", "prototype-recognition",
        "carried", "searched"], default=None,
        help="解题方向来源;searched=yes 未指定时自动记 searched")
    s.add_argument("--missing", default="")
    s.add_argument("--technique", default="")
    s.add_argument("--note", default="")
    sub.add_parser("report")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        return selftest()
    if a.cmd == "log":
        return cmd_log(a.ch, a.text)
    if a.cmd == "show":
        return cmd_show(a.ch)
    if a.cmd == "start":
        return cmd_start(a.ch, a.cat, a.pts)
    if a.cmd == "retro":
        return cmd_retro(a.ch, a.cat, a.searched, a.solved, a.missing,
                         a.technique, a.note, a.lineage)
    if a.cmd == "report":
        return cmd_report()
    ap.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
