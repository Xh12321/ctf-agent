#!/usr/bin/env python3
"""semroute.py —— 开题路由的**宽召回**层：route.py 关键词命中失败时的第二道网。

【动机】route.py 的 match 是"观察词 ∩ 触发词"的集合交，两个失败模式：
  1. 观察里的词被截断/记不全（日志里只有 `actua…`，触发词是 `actuator`）→
     整词交集为空，直接判"无命中"，于是模型去手搓 —— 而 P14 复盘证明
     这正是 145/152 工具零调用的根因；
  2. 长触发句里打分用覆盖率比例，形状稍偏就被噪声挤掉。

本工具用 sqlite FTS5（unicode61 + 前缀查询）做同一份索引的**第二路召回**：
  · 每个 token 同时做 精确词 OR 前缀（`tok*`）—— 截断词也能挂上；
  · BM25 排序对长句更稳；
  · 两路排名用 Reciprocal Rank Fusion 融合，谁也不是谁的替代品。

【定位】只读辅助，不改闸门语义：`route.py record/check` 仍是 G0 硬闸门；
本工具输出的是"值得先跑的现成工具"候选清单。

用法:
  semroute.py match --observe '响应里出现 actua 端点, 根路径 404'
  semroute.py match --observe '...' --topn 10 --explain     # 两路得分都看
  semroute.py --selftest
退出码: 0=有命中 / 3=无命中(允许手搓, 写理由) / 1=输入错误
"""
from __future__ import annotations

import argparse
import os
import sqlite3
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import route  # noqa: E402  复用同一份索引与分词，避免双份漂移

RRF_K = 60
TOP_PER_RAKER = 20


def _fts_available() -> bool:
    try:
        c = sqlite3.connect(":memory:")
        c.execute("CREATE VIRTUAL TABLE t USING fts5(x)")
        return True
    except Exception:
        return False


def _query_expr(observe: str) -> str:
    """观察文本 → FTS5 MATCH 表达式：精确词 OR 前缀（长词才做前缀）。"""
    toks = sorted(route.tokens(observe))
    if not toks:
        return ""
    parts = [f'"{t}"' for t in toks]
    parts += [f'"{t}"*' for t in toks if len(t) >= 4]
    return " OR ".join(parts)


def fts_rows(observe: str, idx: list[dict], topn: int = TOP_PER_RAKER) -> list[dict]:
    """FTS5 一路召回：BM25 升序 = 最相关在前。无 FTS5 返回 []。"""
    expr = _query_expr(observe)
    if not expr:
        return []
    ddl = ("CREATE VIRTUAL TABLE m USING fts5"
           "(uid UNINDEXED, src UNINDEXED, title UNINDEXED, action UNINDEXED, trig)")
    with sqlite3.connect(":memory:") as conn:
        conn.execute(ddl)
        conn.executemany(
            "INSERT INTO m VALUES (?,?,?,?,?)",
            [(str(i), r.get("src", ""), r.get("title", ""), r.get("action", ""),
              r.get("trigger", "")) for i, r in enumerate(idx)],
        )
        try:
            rows = conn.execute(
                "SELECT uid FROM m WHERE m MATCH ? ORDER BY bm25(m) LIMIT ?",
                (expr, topn),
            ).fetchall()
        except sqlite3.OperationalError:
            return []
    pos = {str(i): r for i, r in enumerate(idx)}
    return [pos[u] for (u,) in rows]


def kw_rows(observe: str, idx: list[dict], topn: int = TOP_PER_RAKER) -> list[dict]:
    """关键词一路召回：直接复用 route.match 的打分。"""
    return route.match(observe, idx, topn)


def rrf_fuse(kw: list[dict], ft: list[dict], topn: int) -> list[dict]:
    """Reciprocal Rank Fusion：score = Σ 1/(k + rank)。kw 分数做并列决胜。"""
    agg: dict[int, dict] = {}

    def key(r: dict) -> int:
        return id(r)

    for rank, r in enumerate(kw):
        d = agg.setdefault(key(r), {"r": r, "s": 0.0, "kw": None, "ft": None})
        d["s"] += 1.0 / (RRF_K + rank + 1)
        d["kw"] = rank
    for rank, r in enumerate(ft):
        d = agg.setdefault(key(r), {"r": r, "s": 0.0, "kw": None, "ft": None})
        d["s"] += 1.0 / (RRF_K + rank + 1)
        d["ft"] = rank
    fused = sorted(agg.values(), key=lambda d: (-d["s"], -(d["r"].get("score") or 0)))
    out = []
    for d in fused[:topn]:
        r = dict(d["r"])
        r["rrf"] = round(d["s"], 5)
        r["kw_rank"], r["ft_rank"] = d["kw"], d["ft"]
        out.append(r)
    return out


def match(observe: str, topn: int = 8, explain: bool = False) -> tuple[list[dict], bool]:
    """返回 (融合结果, fts 是否可用)。"""
    idx = route.build_index()
    kw = kw_rows(observe, idx)
    ft = fts_rows(observe, idx)
    res = rrf_fuse(kw, ft, topn)
    if explain:
        for r in res:
            print(f"[rrf {r['rrf']:.5f}] kw={r['kw_rank'] if r['kw_rank'] is not None else '-'} "
                  f"fts={r['ft_rank'] if r['ft_rank'] is not None else '-'} "
                  f"kw_score={r.get('score')} {r['src']}")
            print(f"        触发: {r['trigger'][:150]}")
            print(f"        动作: {r['action'][:170]}")
    return res, bool(ft)


def cmd_match(a) -> int:
    res, fts_ok = match(a.observe, a.topn, a.explain)
    if not fts_ok:
        print("[i] 本机 sqlite 无 FTS5，只有关键词一路（结果同 route.py match）")
    if not res:
        print("[3] 宽召回仍无命中 —— 允许手搓，但请先写下为什么现有能力都不适用")
        return 3
    if not a.explain:
        for r in res:
            print(f"[{r['rrf']:.5f}] {r['src']}")
            if r.get("title"):
                print(f"        标题: {r['title']}")
            print(f"        触发: {r['trigger'][:150]}")
            if r["action"]:
                print(f"        动作: {r['action'][:170]}")
            print()
    print("按上表先跑现成工具；record/check 闸门仍以 route.py 为准。")
    return 0


def selftest() -> int:
    fails = 0

    def ck(name, cond, extra=""):
        nonlocal fails
        print(f"[{'PASS' if cond else 'FAIL'}] {name}{(' ' + extra) if extra else ''}")
        if not cond:
            fails += 1

    print("[semroute] selftest")
    ck("FTS5 可用", _fts_available())

    idx = route.build_index()
    ck("索引非空", len(idx) >= 20, f"rows={len(idx)}")

    # 1. 截断词：关键词路 0 命中，FTS 前缀路必须捞回来
    obs_trunc = "响应里出现 actua 管理端点"
    kw = kw_rows(obs_trunc, idx, 20)
    ft = fts_rows(obs_trunc, idx, 20)
    kw_blob = " ".join(r["action"] + r["trigger"] for r in kw)
    ft_blob = " ".join(r["action"] + r["trigger"] for r in ft)
    ck("截断词: fts 捞到 actuator", "actuator" in ft_blob.lower())
    fused, _ = match(obs_trunc, 8)
    fused_blob = " ".join(r["action"] + r["trigger"] for r in fused)
    ck("融合后命中 actuator 路由", "actuator" in fused_blob.lower())

    # 2. 正常形状不退化：与 route.match 的 top 高度重叠
    obs_norm = "URL 里像 ID 的数字, 换个 ID 返回 403"
    base = kw_rows(obs_norm, idx, 8)
    fused2, _ = match(obs_norm, 8)
    base_set = {r["src"] + r.get("title", "") for r in base}
    fu_set = {r["src"] + r.get("title", "") for r in fused2}
    overlap = len(base_set & fu_set) / max(1, len(base_set))
    ck("正常形状不退化(重叠>=0.5)", overlap >= 0.5, f"overlap={overlap:.2f}")

    # 3. RRF 数学：并列名次 → 两路都给同一行的分应高于单路
    r1, r2 = {"src": "x", "trigger": "t", "action": "a", "_tok": set(), "score": 0.9}, \
             {"src": "y", "trigger": "u", "action": "b", "_tok": set(), "score": 0.8}
    out = rrf_fuse([r1], [r1, r2], 8)
    ck("RRF: 双路命中 > 单路", out[0]["src"] == "x" and out[1]["src"] == "y"
       and out[0]["rrf"] > out[1]["rrf"])

    # 4. 无关输入不硬凑
    noise, _ = match("今天天气不错适合写代码", 3)
    ck("无关输入低命中", not noise or noise[0]["rrf"] < 1 / (RRF_K + 1) * 2)

    # 5. 真实形状端到端：jolokia 截断
    obs_j = "根路径404 但 /actu 有响应, jolok 字样"
    fused3, _ = match(obs_j, 8)
    blob3 = " ".join(r["action"] + r["trigger"] for r in fused3).lower()
    ck("截断 jolok → actuator 工具", "actuator" in blob3, blob3[:60])

    print()
    if fails:
        print(f"selftest FAILED ({len(fails)})")
        return 1
    print("selftest OK")
    return 0


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description="开题路由宽召回（FTS5 + RRF）")
    ap.add_argument("--selftest", action="store_true")
    sub = ap.add_subparsers(dest="cmd")
    m = sub.add_parser("match", help="观察文本 → 融合路由候选")
    m.add_argument("--observe", required=True)
    m.add_argument("--topn", type=int, default=8)
    m.add_argument("--explain", action="store_true", help="打印两路名次")
    m.set_defaults(fn=cmd_match)
    a = ap.parse_args(argv)
    if a.cmd is None:
        return selftest()
    return a.fn(a)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
