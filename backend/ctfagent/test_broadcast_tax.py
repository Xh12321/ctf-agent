"""广播减税（2026-12-24）：同一份现场不重投、研究卡不因引文被整条退回。

## 素材（T-Vuls 2026-12-08，96 份 self-log）

- **F12 第一笔**：`18 份收口表 + 3 份监督简报 + 2 份图快照 = 0 次动作、121,390 输出 token（7%）`。
  这 23 个会话不是打不动，是整场只"读了一份现场"；而进化编辑每次调用都重新塞一遍
  **12 条共用剧本**，其中大半与本局技术栈无关（crypto 的卡塞进 PHP web 局）。
- **F12 第二笔**：研究院 7 次 `submit_methods` **0 条进卡**，模型自述
  「0 cards accepted due to verified quote mismatch（引文来自 read_file 而非工具返回）」——
  一个可降级的字段（`verified`）把整张卡连同步骤一起废掉。

本文件锁死四件事：

1. `Gate` 只对**同一个 agent** 去重：同文本重投 → 一行指针；换 agent 照投全文；
2. 同回合超额时，"作废/推翻"行仍然放行 —— 减税不能减掉"某条结论已不作数"；
3. `methods.validate` 遇到 verified 引文对不上 → **降级 + 照收**，不再整条退回；
4. 进化编辑只投与本局同栈的卡，输入一字不差就不再花一次调用。
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent import broadcast_gate as bg  # noqa: E402
from backend.ctfagent import methods as M  # noqa: E402
from backend.ctfagent.memory import evolve as E  # noqa: E402

BOARD = "## 已确认事实\n- 10.0.181.144:80 是 PHP 8.1 站（nginx/1.18.0）\n- `/download` 直接给 zip\n"


# ---------------------------------------------------------------- 1) Gate

def test_same_agent_gets_a_pointer_second_time():
    g = bg.Gate()
    assert g.gate("a1", BOARD) == BOARD
    again = g.gate("a1", BOARD)
    assert "未重复投递" in again and len(again) < len(BOARD)
    assert g.stats["pointer"] == 1


def test_different_agents_always_get_the_full_board():
    g = bg.Gate()
    g.gate("a1", BOARD)
    assert g.gate("a2", BOARD) == BOARD        # 新工人必须拿到完整现场


def test_changed_content_is_delivered_in_full():
    g = bg.Gate()
    g.gate("a1", BOARD)
    changed = BOARD + "- 新增：`/admin/diag/execute` 有命令注入\n"
    assert g.gate("a1", changed) == changed


def test_only_one_big_broadcast_per_round():
    g = bg.Gate(max_per_round=1)
    assert g.gate("a1", "第一份", round_no=7) == "第一份"
    assert g.gate("a1", "第二份", round_no=7) == ""
    assert g.gate("a1", "第二份", round_no=8) == "第二份"   # 下一回合照投


def test_superseded_lines_always_get_through():
    g = bg.Gate(max_per_round=1)
    g.gate("a1", "第一份", round_no=1)
    text = "## 现场\nSUPERSEDED: 旧 foothold 作废（换箱）\n- 其它\n"
    out = g.gate("a1", text, round_no=1)
    assert "作废" in out and "只投其中必须立刻知道的行" in out


# ---------------------------------------------------------------- 2) 黑板投影接线

def test_board_text_flattens_repeats_per_agent(monkeypatch):
    from backend.ctfagent.engine import loop as L

    monkeypatch.setattr("backend.ctfagent.agents.board.project", lambda *a, **k: BOARD)
    monkeypatch.setattr("backend.ctfagent.config.settings.board_enabled", True, raising=False)

    class A:
        workspace_dir = "/tmp/ws"

    a = A()
    first = L._board_text(a)
    second = L._board_text(a)
    assert first == BOARD
    assert "未重复投递" in second


# ---------------------------------------------------------------- 3) 研究卡：降级不退回

def _ws(tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "poc.txt").write_text("x", encoding="utf-8")
    return str(ws)


def test_quote_mismatch_downgrades_but_keeps_the_card(tmp_path):
    blob = "HTTP/1.1 200 OK\ncurrent_database(): sentinel\n"
    res = M.add(_ws(tmp_path), [{
        "title": "引文来自 read_file 的卡",
        "steps": ["curl -s 'http://t/?q=1'"],
        "verified": True,
        "quote": "引文是从 read_file 读到的，不在工具返回里",
    }], quote_blob=blob)
    assert len(res["accepted"]) == 1, res
    card = res["accepted"][0]
    assert card["verified"] is False
    assert "对不上" in card["downgraded"]
    assert res["rejected"] == []


def test_matching_quote_stays_verified(tmp_path):
    blob = "HTTP/1.1 200 OK\ncurrent_database(): sentinel\n"
    res = M.add(_ws(tmp_path), [{
        "title": "引文对得上",
        "steps": ["curl -s 'http://t/?q=1'"],
        "verified": True,
        "quote": "current_database(): sentinel",
    }], quote_blob=blob)
    assert res["accepted"][0]["verified"] is True
    assert "downgraded" not in res["accepted"][0]


# ---------------------------------------------------------------- 4) 进化编辑：按题过滤 + 去重

PHP_CARD = {"lesson_key": "php1", "when": ["php"], "do": ["ssti"],
            "method": "PHP 模板注入用 {{7*7}} 探", "route": "entry → ssti → rce"}
CRYPTO_CARD = {"lesson_key": "cry1", "when": ["crypto"], "do": ["rsa"],
               "method": "小指数 RSA 用 Hastad 广播", "route": "entry → rsa → flag",
               "idea": "同一条消息发给多个模数时可以联合求解，单看一份没有信息"}


def test_relevant_playbook_filters_by_stack():
    got = E.relevant_playbook([PHP_CARD, CRYPTO_CARD], cues="php ssti", limit=6)
    keys = [c.get("lesson_key") for c in got]
    assert keys == ["php1"], keys


def test_relevant_playbook_keeps_everything_when_cues_are_empty():
    got = E.relevant_playbook([PHP_CARD, CRYPTO_CARD], cues="", limit=6)
    assert len(got) == 2


def test_relevant_playbook_can_exclude_keys():
    got = E.relevant_playbook([PHP_CARD, CRYPTO_CARD], cues="php", exclude_keys=["php1"])
    assert got == []


def test_prompt_digest_gate_and_skip(monkeypatch, tmp_path):
    monkeypatch.setattr("backend.ctfagent.memory.evolve.settings.data_dir", str(tmp_path), raising=False)
    calls: list[int] = []

    async def fake_query(**_kw):
        calls.append(1)
        return ""

    monkeypatch.setattr("backend.ctfagent.agents.pi_runtime.query_text", fake_query)

    ep = {"id": "e1", "outcome": "win", "target_fp": "php",
          "content": {"outcome": "win", "milestone": "getflag", "tech": "php",
                      "winning_chain": "a → b", "techniques": ["ssti"]}}
    import asyncio

    first = asyncio.run(E.ai_refine_playbook(recent_episodes=[ep], playbook=[PHP_CARD],
                                             project_id="p1"))
    second = asyncio.run(E.ai_refine_playbook(recent_episodes=[ep], playbook=[PHP_CARD],
                                              project_id="p1"))
    assert first == [] and second == []
    assert len(calls) == 1, calls          # 第二次一字不差：不再花调用


def test_prompt_seen_roundtrip(monkeypatch, tmp_path):
    monkeypatch.setattr("backend.ctfagent.memory.evolve.settings.data_dir", str(tmp_path), raising=False)
    mark = E.prompt_digest("a", "b")
    assert E._prompt_seen("p1", mark) is False
    assert E._prompt_seen("p1", mark) is True
    assert E._prompt_seen("p2", mark) is False


# ---------------------------------------------------------------- 5) 提示词纪律

def test_prompt_mentions_quote_discipline_and_gate():
    from backend.ctfagent.agents.prompts import build_system_prompt
    from backend.ctfagent.scope import Scope

    text = build_system_prompt(Scope(targets=["10.0.0.5"], ips=["10.0.0.5"]), "/tmp/ws", "flag")
    assert "按未核对收下" in text
    assert "引文" in text


# ---------------------------------------------------------------- 6) 动作口续跑接线（§12.5 补上）

def test_tail_resume_note_reads_events(monkeypatch):
    """./engine/loop.py::_tail_resume_note：events 里最后一个 tool 没有 tool_result 时要插一行。"""
    import asyncio
    import time

    from backend.ctfagent.engine import loop as L

    old = time.time() - 300
    rows = [
        {"type": "tool", "ts": old, "payload": '{"tool": "run_cmd", "command": "python3 diagfuzz.py"}',
         "run_id": "r1"},
    ]

    class FakeDB:
        async def fetchall(self, *_a, **_k):
            return rows

    monkeypatch.setattr("backend.ctfagent.db.db", FakeDB(), raising=False)
    note = asyncio.run(L._tail_resume_note("p1"))
    assert "停在动作口" in note and "diagfuzz.py" in note

    # 结果回来了 → 不吵
    rows.append({"type": "tool_result", "ts": old + 5, "payload": "{}", "run_id": "r1"})
    assert asyncio.run(L._tail_resume_note("p1")) == ""


def test_tail_resume_note_ignores_fresh_calls(monkeypatch):
    """刚发出去的调用结果可能还在路上：<20s 的不算断点。"""
    import asyncio
    import time

    from backend.ctfagent.engine import loop as L

    rows = [{"type": "tool", "ts": time.time() - 2,
             "payload": '{"tool": "http_request", "url": "http://h/"}'}]

    class FakeDB:
        async def fetchall(self, *_a, **_k):
            return rows

    monkeypatch.setattr("backend.ctfagent.db.db", FakeDB(), raising=False)
    assert asyncio.run(L._tail_resume_note("p1")) == ""


def test_tail_resume_note_is_not_repeated(monkeypatch):
    """同一份断点提示只投一次（否则每回合复读）。"""
    import asyncio
    import time

    from backend.ctfagent.engine import loop as L

    rows = [{"type": "tool", "ts": time.time() - 600,
             "payload": '{"tool": "run_cmd", "command": "nmap -p- 10.0.0.5"}'}]

    class FakeDB:
        async def fetchall(self, *_a, **_k):
            return rows

    monkeypatch.setattr("backend.ctfagent.db.db", FakeDB(), raising=False)
    first = asyncio.run(L._tail_resume_note("p2"))
    second = asyncio.run(L._tail_resume_note("p2"))
    assert "停在动作口" in first
    assert "未重复投递" in second
