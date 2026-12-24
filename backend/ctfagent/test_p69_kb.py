"""P69 kb_search 工具回归。"""
from __future__ import annotations
from backend.ctfagent._testdata import require_deskb, require_kb_writeups, require_vuln_kb, require_wordlists

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))


def test_kb_search_hits():
    require_kb_writeups()
    from backend.ctfagent.kb import kb_search

    r = kb_search("ssti 模板注入", limit=3)
    assert r["ok"] is True
    assert r["counts"]["writeups"] > 0
    assert r["elapsed_ms"] < 3000
    # 结果带路径，主手可以 read_file 读全文
    assert r["writeups"][0]["path"].startswith("tools/deskb_data/wp/")


def test_kb_search_empty_query():
    from backend.ctfagent.kb import kb_search

    r = kb_search("")
    assert r["ok"] is False


def test_kb_search_kind_filter():
    from backend.ctfagent.kb import kb_search

    r = kb_search("jwt", kind="cards", limit=3)
    assert "writeups" not in r
    assert len(r["cards"]) > 0


def test_tool_registered():
    tools = (REPO / "backend/ctfagent/agents/tools.py").read_text(encoding="utf-8")
    assert '"kb_search"' in tools
    prompts = (REPO / "backend/ctfagent/agents/prompts.py").read_text(encoding="utf-8")
    assert "kb_search" in prompts
