"""响应差异比较（P67-F3）：判断 payload 是否真的生效。

长亭 Superposition 的做法：用**页面差异**评估 payload 有效性，而不是靠模型主观
判断——"反射型 XSS 方案通杀"这类结论，必须由响应差异来支撑。

两个可复用部件：
1. diff_summary(a, b) —— 两个响应的结构化差异（状态码、长度、相似度、
   关键 token/信号出现与否）；
2. probe_plan(...) —— 给定 URL + 一串 payload，批量打并给出差异表，
   直接告诉 agent 哪些 payload 改变了响应。
"""
from __future__ import annotations

import difflib
import hashlib
import re
from typing import Iterable

_WORD_RE = re.compile(r"[A-Za-z0-9_]{3,}")
_SIGNALS = (
    "alert", "onerror", "onload", "<script", "{{", "7*7", "uid=",
    "root", "admin", "flag{", "syntax error", "unterminated", "warning:",
)


def _tokens(text: str) -> set:
    return set(_WORD_RE.findall(str(text or "").lower()))


def diff_summary(a: str, b: str, *, status_a=None, status_b=None) -> dict:
    """两个响应的结构化差异。"""
    ta, tb = str(a or ""), str(b or "")
    wa, wb = _tokens(ta), _tokens(tb)
    same = ta == tb
    ratio = 1.0 if same else difflib.SequenceMatcher(None, ta[:4000], tb[:4000]).ratio()
    added = sorted(wb - wa)[:20]
    removed = sorted(wa - wb)[:20]
    sig_a = [s for s in _SIGNALS if s.lower() in ta.lower()]
    sig_b = [s for s in _SIGNALS if s.lower() in tb.lower()]
    sig_new = [s for s in sig_b if s not in sig_a]
    return {
        "identical": same,
        "len_a": len(ta),
        "len_b": len(tb),
        "len_delta": len(tb) - len(ta),
        "similarity": round(ratio, 4),
        "status_a": status_a,
        "status_b": status_b,
        "status_changed": bool(status_a is not None and status_b is not None and status_a != status_b),
        "tokens_added": added,
        "tokens_removed": removed,
        "signals_a": sig_a[:10],
        "signals_b": sig_b[:10],
        "signals_new": sig_new[:10],
        "changed": bool(not same or (status_a is not None and status_b is not None and status_a != status_b)),
        "reflected": bool(sig_new),
        "sha_a": hashlib.sha1(ta.encode("utf-8", "replace")).hexdigest()[:12],
        "sha_b": hashlib.sha1(tb.encode("utf-8", "replace")).hexdigest()[:12],
    }


def verdict(d: dict) -> str:
    """给一行人话结论。"""
    if not d.get("changed"):
        return "无差异（payload 未生效）"
    if d.get("status_changed"):
        return "状态码变化 %s->%s（可能生效）" % (d.get("status_a"), d.get("status_b"))
    if d.get("reflected"):
        return "响应出现新信号 %s（可能回显/生效）" % (d.get("signals_new"),)
    if float(d.get("similarity") or 1.0) < 0.9:
        return "内容明显变化（相似度 %s，长度 %+d）" % (d.get("similarity"), d.get("len_delta") or 0)
    return "内容有变化但不明显（需人工判断）"


def fmt_table(rows: Iterable) -> str:
    """把 probe 结果格式化成列表。"""
    out = []
    for r in rows:
        d = r.get("diff") or {}
        line = "- %s: %s" % (r.get("label") or r.get("payload"), verdict(d))
        if d.get("tokens_added"):
            line += "｜新增 token: " + ", ".join(d.get("tokens_added")[:6])
        out.append(line)
    return "\n".join(out) if out else "（无结果）"
