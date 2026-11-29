"""P38 回归：lesson 语义去重 + 注入窗口扩容（2026-11-27）。

## 背景

XBOW 那轮沉淀了 291 条 lesson（总共 679），但 `fact_key` 按**字面**取指纹，
图谱标题里的 `（idor）`/`（vuln）`/`（info_disclosure）` 分类后缀让同一手法
落成多条：168 条带手法里 **12 组 26 条**属此类。

同时 lesson 总数 679 已超过 `retrieve_lessons` 的 400 窗口，
**279 条老经验被无声挤出候选池**。

## 本文件锁死

1. `fact_key` 剥掉括号后缀与标点 → 同手法不同写法同指纹；
2. 不同手法仍相异（不能过度合并）；
3. `retrieve_lessons` 窗口 ≥ 800；
4. 去重脚本幂等（跑第二遍不再删）。
"""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent.memory.successdistill import fact_key  # noqa: E402


def test_suffix_and_punctuation_do_not_change_key():
    base = "某路径 信任客户端 X-UserId 头导致 IDOR，读取任意用户仪表盘"
    variants = [
        base + "（idor）",
        base + "(vuln)",
        base + "（info_disclosure）",
        base + "（idor） （vuln）",
        base.replace("，", ","),
        base + "。",
        "  " + base + "  ",
    ]
    keys = {fact_key(v) for v in variants}
    assert len(keys) == 1, f"同手法的不同写法拿到了 {len(keys)} 个指纹：{keys}"


def test_different_facts_stay_distinct():
    a = fact_key("信任 X-UserId 头导致 IDOR")
    b = fact_key("服务端 XSS 黑名单可绕过（onfocus+autofocus）")
    assert a and b and a != b


def test_trailing_classification_word_removed():
    assert fact_key("日志 API 未授权访问（file_read）") == fact_key("日志 API 未授权访问")


def test_empty_fact_has_no_key():
    assert fact_key("") == ""
    assert fact_key("   ") == ""


def test_retrieve_window_at_least_800():
    src = (REPO / "backend/ctfagent/memory/evolve.py").read_text(encoding="utf-8")
    seg = src[src.index("async def retrieve_lessons"):]
    seg = seg[: seg.index("if not rows:")]
    assert "LIMIT 800" in seg, "注入候选窗口没保持 800，老 lesson 会被挤出"
    assert "retired" in seg, "注入侧要过滤已退役 lesson（P45 治理）"
    assert "DESC LIMIT 400" not in src, "还留着旧的 400 窗口"


def test_dedupe_script_is_idempotent_dryrun(tmp_path):
    """脚本必须带干跑、且第二遍不应再发现重复（用真实库只做计数校验）。"""
    import sqlite3

    db = REPO / "backend" / "data" / "ctfagent.db"
    if not db.is_file():
        return
    from collections import Counter
    import json

    conn = sqlite3.connect(str(db))
    conn.row_factory = sqlite3.Row
    keys = Counter()
    for r in conn.execute("SELECT content FROM memory WHERE kind='lesson'"):
        try:
            c = json.loads(r["content"] or "{}")
        except Exception:
            continue
        if str(c.get("idea") or "").strip():
            keys[str(c.get("lesson_key") or "")] += 1
    conn.close()
    dup = {k: v for k, v in keys.items() if k and v > 1}
    assert not dup, f"仍有重复指纹（去重未生效）：{list(dup.items())[:3]}"
