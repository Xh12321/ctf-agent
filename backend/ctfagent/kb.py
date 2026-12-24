"""kb_search —— 让主手能**主动查**本机知识库（writeup / 手册 / 战术卡）。

## 为什么

我们已经有 40 MB 知识（1049 篇 writeup + 56 篇手册 + 81 张战术卡），
但此前**只能被动注入**（回合里按关键词召回），主手没有"我想查 X"的工具。

CRAKEN (2505.17107) 的实测：
- 知识注入给**执行者**比给**规划者**好（21.0% vs 17.0%）；
- writeups 21.0% > payload 16.0%；**不挑拣地混在一起只有 15.5%**；
  72.7% 的生成内容没通过幻觉校验 → 必须**小量、带来源、经核对**。

rui-ctf-agent 的做法同样是把检索做成工具（kb_search / vuln_search），模型自己决定查什么。

## 索引

- tools/deskb_data/wp_index.json：1049 篇 writeup 的结构化索引
  （title / contest / year / category / subcategory / one_liner / attack_chain / lesson）
- tools/deskb_data/docs/：56 篇手册（每篇有 .idx.md 摘要 + 全文）
- playbooks/cards/：81 张战术卡（Markdown，含命令）
"""
from __future__ import annotations

import json
import re
import time
from pathlib import Path

_CACHE = {}
_INDEX_MTIME = 0.0
DEFAULT_LIMIT = 6
MAX_LIMIT = 12
MAX_SNIPPET = 1400


def _repo_root() -> Path:
    # backend/ctfagent/kb.py → 仓库根
    return Path(__file__).resolve().parents[2]


def _kb_dirs() -> dict:
    root = _repo_root()
    return {
        "data": root / "tools" / "deskb_data",
        "docs": root / "tools" / "deskb_data" / "docs",
        "cards": root / "playbooks" / "cards",
    }


def _wp_index() -> dict:
    """writeup 结构化索引（带 mtime 缓存）。"""
    global _INDEX_MTIME
    p = _kb_dirs()["data"] / "wp_index.json"
    try:
        mt = p.stat().st_mtime
    except Exception:
        return {}
    if _CACHE.get("wp") is not None and mt == _INDEX_MTIME:
        return _CACHE["wp"]
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        data = {}
    _CACHE["wp"] = data
    _INDEX_MTIME = mt
    return data


def _words(query: str) -> list:
    q = str(query or "").strip().lower()
    if not q:
        return []
    toks = [t for t in re.split(r"[^a-z0-9_+#.\-]+", q) if len(t) >= 2]
    han = re.findall(r"[\u4e00-\u9fff]{2,}", q)
    return toks + han


def _score(text: str, words: list) -> int:
    t = str(text or "").lower()
    if not t:
        return 0
    sc = 0
    for w in words:
        if w in t:
            sc += 2
            if re.search(r"(^|[^a-z0-9])" + re.escape(w) + r"([^a-z0-9]|$)", t):
                sc += 1
    return sc


def _search_wp(query: str, limit: int) -> list:
    idx = _wp_index()
    words = _words(query)
    if not idx or not words:
        return []
    scored = []
    for name, meta in idx.items():
        if not isinstance(meta, dict):
            continue
        blob = " ".join([
            str(meta.get("title") or ""),
            str(meta.get("one_liner") or ""),
            " ".join(str(x) for x in (meta.get("attack_chain") or [])),
            str(meta.get("lesson") or ""),
            str(meta.get("category") or ""),
            str(meta.get("subcategory") or ""),
        ])
        sc = _score(blob, words)
        if sc <= 0:
            continue
        scored.append((sc, name, meta))
    scored.sort(key=lambda x: (-x[0], x[1]))
    out = []
    for sc, name, meta in scored[:limit]:
        out.append({
            "name": name,
            "title": meta.get("title") or name,
            "category": meta.get("category"),
            "contest": meta.get("contest"),
            "year": meta.get("year"),
            "one_liner": meta.get("one_liner") or "",
            "attack_chain": (meta.get("attack_chain") or [])[:5],
            "lesson": str(meta.get("lesson") or "")[:400],
            "path": "tools/deskb_data/wp/" + name,
            "score": sc,
        })
    return out


def _search_files(root: Path, query: str, limit: int, suffix: str = ".md") -> list:
    words = _words(query)
    if not root.is_dir() or not words:
        return []
    scored = []
    for fp in root.glob("*" + suffix):
        try:
            if fp.name.endswith(".idx.md"):
                continue
            txt = fp.read_text(encoding="utf-8", errors="replace")[:20000]
        except Exception:
            continue
        sc = _score(txt, words)
        if sc <= 0:
            continue
        scored.append((sc, fp))
    scored.sort(key=lambda x: (-x[0], x[1].name))
    out = []
    for sc, fp in scored[:limit]:
        try:
            txt = fp.read_text(encoding="utf-8", errors="replace")
        except Exception:
            txt = ""
        try:
            rel = str(fp.relative_to(_repo_root()))
        except Exception:
            rel = str(fp)
        out.append({
            "name": fp.name,
            "title": fp.stem.replace(".full", ""),
            "path": rel,
            "snippet": txt[:MAX_SNIPPET],
            "score": sc,
        })
    return out


def kb_search(query: str, kind: str = "all", limit: int = DEFAULT_LIMIT) -> dict:
    """查本机知识库。kind: wp / docs / cards / all"""
    q = str(query or "").strip()
    if not q:
        return {"ok": False, "error": "查询为空"}
    lim = max(1, min(int(limit or DEFAULT_LIMIT), MAX_LIMIT))
    dirs = _kb_dirs()
    t0 = time.monotonic()
    res = {"query": q, "kind": kind}
    # 数据源整体缺失 → 标 unavailable，和"检索没命中"区分开。
    _wp_idx = _wp_index()
    _has_wp = bool(_wp_idx)
    _has_docs = bool(dirs["docs"].is_dir() and any(dirs["docs"].iterdir()))
    _has_cards = bool(dirs["cards"].is_dir() and any(dirs["cards"].iterdir()))
    if not (_has_wp or _has_docs or _has_cards):
        res["ok"] = False
        res["unavailable"] = True
        res["reason"] = (
            "本地知识库数据未加载（"
            f"wp_index={'有' if _has_wp else '无'}, "
            f"docs={'有' if _has_docs else '无'}, "
            f"cards={'有' if _has_cards else '无'}）"
        )
        res["elapsed_ms"] = int((time.monotonic() - t0) * 1000)
        res["counts"] = {"writeups": 0, "docs": 0, "cards": 0}
        return res
    if kind in ("wp", "all"):
        res["writeups"] = _search_wp(q, lim)
    if kind in ("docs", "all"):
        res["docs"] = _search_files(dirs["docs"], q, lim)
    if kind in ("cards", "all"):
        res["cards"] = _search_files(dirs["cards"], q, lim)
    res["elapsed_ms"] = int((time.monotonic() - t0) * 1000)
    res["counts"] = dict((k, len(v)) for k, v in res.items() if isinstance(v, list))
    res["ok"] = any(res.get(k) for k in ("writeups", "docs", "cards"))

    # D-6（2026-12-16 审计）：数据源**部分缺失**时原来 ok=True、只是少几个 0，
    # 模型会以为"检索没命中"而不是"库没装"。把缺掉的那几源显式标出来。
    _missing = []
    if kind in ("wp", "all") and not _has_wp:
        _missing.append("writeups")
    if kind in ("docs", "all") and not _has_docs:
        _missing.append("docs")
    if kind in ("cards", "all") and not _has_cards:
        _missing.append("cards")
    if _missing:
        res["missing_sources"] = _missing
    return res


def fmt_kb_result(res: dict) -> str:
    """把 kb_search 结果渲染成给模型看的文本（带路径，可直接读全文）。

    数据未加载与"确实没命中"必须分开：前者是环境问题（模型会误以为没有线索
    而去手搓/重复试错），后者才是检索结论。
    """
    if not res or not res.get("ok"):
        if res and res.get("unavailable"):
            return (
                "（知识库未加载/不可用："
                + str(res.get("reason") or "数据缺失")[:200]
                + "。这不是检索没命中；请改用其它路径，不要据此判断没有现成打法。）"
            )
        return "（知识库没命中。换关键词试试。）"
    lines = ["知识库检索「%s」（%sms）" % (res.get("query"), res.get("elapsed_ms", 0))]
    if res.get("missing_sources"):
        lines.append(
            "（注意：本地知识库部分数据未加载："
            + "、".join(str(x) for x in res["missing_sources"])
            + " —— 这几源是「查不了」不是「没命中」，不要据此判断没有现成打法）"
        )
    for label, key in (("【writeup 实战复盘】", "writeups"),
                       ("【手册】", "docs"),
                       ("【战术卡】", "cards")):
        items = res.get(key) or []
        if not items:
            continue
        lines.append("\n" + label)
        for it in items:
            lines.append("- %s  (%s)" % (it.get("title") or it.get("name"), it.get("path")))
            if it.get("one_liner"):
                lines.append("  要点: " + str(it["one_liner"])[:180])
            chain = it.get("attack_chain") or []
            if chain:
                lines.append("  链: " + " → ".join(str(c)[:70] for c in chain[:3]))
            if it.get("snippet"):
                lines.append("  片段: " + str(it["snippet"]).replace("\n", " ")[:400])
            if it.get("lesson"):
                lines.append("  教训: " + str(it["lesson"])[:200])
    lines.append("\n（上面给了路径，要全文用 read_file 读那个文件；payload/命令片段可照抄，但先核对目标是否对得上。）")
    return "\n".join(lines)
