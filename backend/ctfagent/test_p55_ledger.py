"""P55 回归：覆盖台账工具化 + 提示治理（2026-12-01）。

背景：
- CourseCrack 实验轮从 1 旗到 5 旗后卡住 —— 提示词让模型写 COVERAGE.md，
  但没有工具强制读写，写完就丢，下一轮没有"未测格"可挑。
- hideonbush 提示被反复查看（镜中人 9 次、蜜罐 7 次、细管 8 次，同秒 5 次并发）：
  并发 worker 同时读到"未取过"就一起请求平台。
"""
from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent import benchmark as bm  # noqa: E402
from backend.ctfagent.agents import coverage_ledger as cl  # noqa: E402
from backend.ctfagent.agents.tools import tool_names  # noqa: E402


def test_mark_and_brief(tmp_path):
    cl.mark(str(tmp_path), "/login", "授权", "untested")
    cl.mark(str(tmp_path), "/login", "输入", "verified", evidence="200 vs 500")
    text = cl.brief(str(tmp_path))
    assert "已测 1/2" in text
    assert "/login×授权" in text
    assert "coverage_mark" in text


def test_status_alias_and_counts(tmp_path):
    cl.mark(str(tmp_path), "/upload", "文件", "confirmed")
    cl.mark(str(tmp_path), "/a", "输入", "否证")
    c = cl.counts(str(tmp_path))
    assert c["verified"] == 1 and c["disproved"] == 1


def test_brief_empty_without_ledger(tmp_path):
    assert cl.brief(str(tmp_path)) == ""


def test_ledger_written_as_json(tmp_path):
    cl.mark(str(tmp_path), "/a", "输入", "untested")
    data = json.loads((tmp_path / "coverage.json").read_text(encoding="utf-8"))
    assert "/a|输入" in data


def test_tool_registered():
    assert "coverage_mark" in tool_names("flag")


def test_hint_repeat_is_refused():
    sub = {"id": "p_t", "config": {"benchmark": {
        "hint": "看这里", "hint_fetched": True, "hint_views": 2}}}
    res = asyncio.run(bm._fetch_hint_inner(sub))
    assert res.get("error") == "hint_repeat"


def test_hint_cached_served_once_more():
    sub = {"id": "p_t", "config": {"benchmark": {
        "hint": "看这里", "hint_fetched": True, "hint_views": 1}}}
    res = asyncio.run(bm._fetch_hint_inner(sub))
    assert res.get("cached") is True
    assert res.get("hint") == "看这里"
