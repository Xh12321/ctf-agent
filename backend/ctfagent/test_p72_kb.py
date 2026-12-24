"""P72-F：kb_search 可用性（不是质量评判，也不改 kb.py）。

钉死的机制：``backend/ctfagent/kb.py`` 的 ``kb_search`` / ``fmt_kb_result``——
主手主动查本机知识库（1049 篇 writeup + 手册 + 战术卡）的唯一入口。
P69 加了工具，但"检索能不能跑、limit 夹不夹、空查询会不会崩、给模型的文本
有没有来源路径"此前没有行为级测试；这些是模型"查得到 / 查不到"的底线。

为什么值得防回归：kb_search 是纯文件检索，数据目录（``tools/deskb_data``）
只在部分镜像里存在；一旦目录缺失或索引格式变动，检索会静默返回空，
模型"查了但没结果"和"知识库坏了"分不开。

测试构造：直接调用 kb 模块函数（不经 MCP tool 包装）。数据目录用
``Path(...).exists()`` 判断，不存在就 ``pytest.skip`` 并写清理由；
耗时用 ``time.perf_counter`` 断言一个宽松上限（1.5s），不做脆弱的性能断言。
"""
from __future__ import annotations

import sys
import time
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent import kb  # noqa: E402

KB_ROOT = REPO / "tools" / "deskb_data"
KB_DOCS = KB_ROOT / "docs"
KB_CARDS = REPO / "playbooks" / "cards"


def _require_kb(*dirs: Path) -> None:
    """知识库数据只在部分镜像/部署里提供；缺失时跳过而不是 fail。"""
    if not KB_ROOT.is_dir():
        pytest.skip(f"知识库数据目录不存在：{KB_ROOT}（仅镜像/部署环境提供，跳过）")
    for d in dirs:
        if not d.is_dir():
            pytest.skip(f"知识库子目录不存在：{d}（仅镜像/部署环境提供，跳过）")


def test_search_returns_limited_structured_items():
    """limit=3 时每类 ≤3 条，且条目结构含 name/title/path 等可追溯字段。"""
    # 本条断言 writeups 有命中，必须等 wp/ 全量数据在场；源码包常只带 docs/，
    # 旧守卫只查 KB_ROOT 是否存在，于是缺数据时 fail 而不是 skip。
    _require_kb(KB_ROOT / "wp")
    res = kb.kb_search("SQL 注入", limit=3)
    assert res.get("kind") == "all"
    assert res.get("ok") is True
    for key in ("writeups", "docs", "cards"):
        items = res.get(key) or []
        assert len(items) <= 3, f"{key} 超过 limit=3：{len(items)}"
    writeups = res["writeups"]
    assert writeups, "『SQL 注入』应至少命中一篇 writeup"
    for it in writeups:
        assert it.get("name"), it
        assert it.get("title"), it
        assert it.get("path", "").startswith("tools/deskb_data/wp/"), it
        assert isinstance(it.get("score"), int)


def test_limit_is_clamped_to_max_limit():
    """limit 超上限被夹到 MAX_LIMIT（12），不会把整个库倒进上下文。"""
    _require_kb()
    res12 = kb.kb_search("注入", limit=12)
    res_big = kb.kb_search("注入", limit=999)
    for key in ("writeups", "docs", "cards"):
        n12 = len(res12.get(key) or [])
        nbig = len(res_big.get(key) or [])
        assert n12 <= kb.MAX_LIMIT
        assert nbig <= kb.MAX_LIMIT, f"{key} 未夹到 MAX_LIMIT：{nbig}"
        # 999 必须等价于 MAX_LIMIT（同一截断路径），而不是返回更多
        assert nbig == n12, f"{key}: limit=999 与 limit=12 结果不一致"


def test_empty_query_does_not_crash():
    """空/空白查询不崩：ok=False + error，且没有任何结果列表。"""
    _require_kb()
    for q in ("", "   ", "\n\t"):
        res = kb.kb_search(q, limit=3)
        assert res.get("ok") is False, q
        assert res.get("error"), q
        assert not any(
            res.get(k) for k in ("writeups", "docs", "cards")
        ), f"空查询不应返回条目：{res}"


def test_fmt_kb_result_contains_source_path():
    """给模型看的文本必须带来源路径（可 read_file 读全文），否则无从追溯。"""
    _require_kb(KB_ROOT / "wp")
    res = kb.kb_search("SQL 注入", limit=3)
    text = kb.fmt_kb_result(res)
    assert "知识库检索" in text
    assert "tools/deskb_data/wp/" in text
    assert "路径" in text  # 尾注说明"要全文用 read_file 读那个文件"
    # 没命中时给出可操作的兜底文案，而不是空串
    miss = kb.fmt_kb_result({"ok": False})
    assert "没命中" in miss


def test_cold_and_hot_calls_finish_quickly():
    """冷启动（清掉索引缓存）到热调用都应在宽松上限内完成。"""
    _require_kb()
    kb._CACHE.clear()  # 模拟冷启动：下次调用重新读 wp_index.json
    t0 = time.perf_counter()
    cold_res = kb.kb_search("SQL 注入", limit=3)
    cold = time.perf_counter() - t0
    t1 = time.perf_counter()
    hot_res = kb.kb_search("SQL 注入", limit=3)
    hot = time.perf_counter() - t1
    assert cold_res.get("ok") and hot_res.get("ok")
    assert cold < 1.5, f"冷启动耗时 {cold:.3f}s 超过宽松上限 1.5s"
    assert hot < 1.5, f"热调用耗时 {hot:.3f}s 超过宽松上限 1.5s"
