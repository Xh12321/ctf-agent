"""M6 交接编译（2026-12-12）。

## 现状与缺口

`handoff.py` 早就实现「按事件自动整理一份交接」（collect/render），
`write_handoff` 也让人写四段。但**没有校验**：模型写两句"已经进去了"也能过，
下一片接手时缺「恢复步骤」就只能重新摸入口。

清单 M6 的断言（"`write_handoff` 是模型自己写散文"）因此仍然有效——
真正缺的是：① 分段校验；② 缺哪段就用代码快照补哪段。

## 本文件锁死

1. 四段（现状/恢复/下一步/死路）关键词判定，同义词也算（resume/replay/next/avoid…）；
2. 补齐只渲染**缺的那些段**，有就补、没有就说"无事件可补"；
3. 补齐是**警告级**（不拒绝保存），因为硬拒会让模型卡在收尾；
4. 补齐内容写进 handoff 事件（`compiled` 字段），下一片一定能读到。
"""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent import handoff as H  # noqa: E402


GOOD = ("现状：已拿到 www-data shell。恢复步骤：ssh -p22 10.0.0.5。"
        "下一步：提权到 root。死路：别再打 /admin 登录口。")
WEAK = "已经进去了，感觉还行。"


# ---------------------------------------------------------------- 分段校验

def test_complete_handoff_has_no_missing():
    assert H.missing_sections(GOOD) == []


def test_vague_handoff_missing_all_four():
    assert set(H.missing_sections(WEAK)) == {"现状", "恢复", "下一步", "死路"}


def test_synonyms_count():
    text = "state: shell; resume: ssh 10.0.0.5; next: privesc; avoid: /admin"
    assert H.missing_sections(text) == []


def test_partial_handoff_reports_only_missing():
    text = "现状：有 shell。下一步：提权。"
    assert set(H.missing_sections(text)) == {"恢复", "死路"}


def test_empty_text_missing_all():
    assert len(H.missing_sections("")) == 4


# ---------------------------------------------------------------- 代码补齐

class _FakeDb:
    def __init__(self, rows):
        self.rows = rows

    async def fetchall(self, sql, params=()):
        return self.rows


def _wire(monkeypatch, rows):
    monkeypatch.setattr(H, "db", _FakeDb(rows))


def test_compiled_note_fills_requested_sections(monkeypatch):
    _wire(monkeypatch, [
        {"type": "tool", "payload": {"tool": "http_request", "url": "http://h/a"}},
        {"type": "intent", "payload": {"description": "打 /admin", "status": "open"}},
        {"type": "intent", "payload": {"description": "试 SQLi", "status": "disproved"}},
        {"type": "node", "payload": {"type": "foothold", "title": "www-data shell"}},
    ])
    text = asyncio.run(H.compiled_note("p1", "r1", want=["恢复", "下一步", "死路"]))
    assert "交接补齐" in text
    assert "恢复步骤" in text and "下一步" in text and "死路" in text
    assert "现状" not in text, "只要补缺的段，别把现状也塞进来"


def test_compiled_note_empty_when_no_events(monkeypatch):
    _wire(monkeypatch, [])
    assert asyncio.run(H.compiled_note("p1", "r1", want=["恢复"])) == ""


def test_compiled_note_never_raises(monkeypatch):
    class Boom:
        async def fetchall(self, *a, **k):
            raise RuntimeError("db down")
    monkeypatch.setattr(H, "db", Boom())
    assert asyncio.run(H.compiled_note("p1", "r1")) == ""


# ---------------------------------------------------------------- 接线

def test_write_handoff_validates_and_fills():
    src = (REPO / "backend/ctfagent/agents/tools.py").read_text(encoding="utf-8")
    seg = src[src.index("async def write_handoff"):][:2600]
    assert "missing_sections" in seg, "没做分段校验"
    assert "compiled_note" in seg, "缺段没补齐"
    assert "missing_sections\": _h_missing" in seg or '"missing_sections"' in seg, \
        "缺段信息没落进事件"
    # 补齐是警告不是错误：保存路径不能被 missing 拦住
    assert "is_error=True" in seg  # 只有"太短/保存失败"两条
    assert seg.index("missing_sections") < seg.index("emit(ctx.project_id, \"handoff\"")
