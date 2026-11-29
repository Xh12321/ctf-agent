"""P34 蒸馏粒度回归：一条手法一条 lesson（2026-11-25）。

## 缺陷（v1 实测）

`memory` 表里 196 条手法原子进去了，lesson 层却只剩 **1 条** `idea` 非空，
那条 `wins=2656`（正常应为 1~14）。

根因在 `successdistill.build_success_lesson`：

- `evolve.lesson_key = sha1(when|do|avoid|chain)`；
- 本函数把 `when`/`do`/`avoid` 全留空、只填 `chain`；
- 于是 key 退化成「链」本身。v1 的 196 条手法只有少数几种链形状
  （`target → service → vuln → goal` 之类），全部命中同一个 key，
  `_merge_lesson` 每次用新 `idea` 覆盖旧 `idea`。

对比失败/骨架路径（`memory/store.py`）把 tactic 编进 `do`，key 有区分度，
所以那 105 条路线 lesson 各自独立、互不覆盖。

## 本文件锁死的行为

1. `fact_key` 对同一手法稳定、对不同手法相异；
2. 同一 chain、不同手法 → **不同 lesson_key**（旧实现在这里塌成一个）；
3. `idea`/`method` 承载该条手法的原文，不再被多条拼接；
4. 产出能过 `methodology.scrub_lesson`，且 `scrub` 后 `idea`/`lesson_key` 不丢；
5. `_confidence` 对病态 wins 饱和（不再被 2656 顶到 0.95）；
6. `_merge_lesson` 合并计数封顶；
7. `distill_successes` 逐条调用（防回退成拼接）。
"""
from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent.memory.successdistill import (  # noqa: E402
    build_success_lesson,
    fact_key,
    signals_from_fact,
)
from backend.ctfagent.memory.methodology import scrub_lesson  # noqa: E402
from backend.ctfagent.memory.evolve import (  # noqa: E402
    _confidence,
    _merge_lesson,
)

CHAIN = "target → service → vuln → goal"
F1 = "JWKS URL 模板 + 泄露 SECRET_KEY → 伪造 admin 会话与自签 JWT 越权读 某路径"
F2 = "Gradio 4.12.0 某路径 未授权任意方法调用→任意文件读取（CVE-2024-1561）"


# --------------------------------------------------------------------------
# 粒度
# --------------------------------------------------------------------------

def test_fact_key_stable_and_distinct():
    assert fact_key(F1) == fact_key("  " + F1.replace(" ", "   ") + "  "), "同一手法应稳定"
    assert fact_key(F1) != fact_key(F2), "不同手法必须相异"
    assert fact_key("") == ""


def test_lesson_key_no_longer_degenerates_to_chain():
    """同一 chain、不同手法必须拿到不同 key —— 这就是 196→1 的那个 bug。"""
    a = build_success_lesson(facts=[F1], chain=CHAIN)
    b = build_success_lesson(facts=[F2], chain=CHAIN)
    assert a and b
    assert a["lesson_key"] != b["lesson_key"], "两条手法又撞同一个 key（粒度退化了）"
    assert a["lesson_key"] == fact_key(F1)
    assert a["chain"] == b["chain"], "链相同，差别只应该来自手法指纹"


def test_idea_carries_the_fact_verbatim():
    d = build_success_lesson(facts=[F1], chain=CHAIN)
    assert d["idea"] == F1
    assert d["method"] == F1


def test_multi_fact_call_uses_first_only():
    """传多条时以第一条为主语（调用方应逐条传），不能拼成一坨。"""
    d = build_success_lesson(facts=[F1, F2], chain=CHAIN)
    assert d["idea"] == F1
    assert F2 not in d["idea"]


# --------------------------------------------------------------------------
# 清洗不丢料
# --------------------------------------------------------------------------

def test_scrub_keeps_idea_and_lesson_key():
    d = build_success_lesson(facts=[F1], chain=CHAIN)
    s = scrub_lesson(d)
    assert s is not None, "成功 lesson 被 scrub 丢弃"
    assert s["idea"], "scrub 后又把 idea 洗空了"
    assert s["lesson_key"] == d["lesson_key"], "scrub 把粒度指纹丢了"
    assert "思想：" in s["rule"], "rule 没渲染出思想段"


def test_two_lessons_survive_as_two_rows():
    """端到端语义：两条手法过 scrub 后仍是两条不同的剧本。"""
    keys = set()
    for f in (F1, F2):
        s = scrub_lesson(build_success_lesson(facts=[f], chain=CHAIN))
        assert s and s["idea"]
        keys.add(s["lesson_key"])
    assert len(keys) == 2


# --------------------------------------------------------------------------
# 病态计数不再污染置信度
# --------------------------------------------------------------------------

def test_confidence_saturates_on_pathological_wins():
    assert _confidence(2656, 0, 1) < 0.95, "病态 wins 仍把置信度顶到上限"
    assert _confidence(50, 0, 1) < 0.95


def test_confidence_basic_shape():
    assert 0.5 <= _confidence(1, 0, 1) <= 0.6
    assert _confidence(0, 3, 1) < _confidence(0, 0, 1), "失败没有拉低置信度"
    assert _confidence(1, 0, 1) <= _confidence(3, 0, 1), "wins 增加不涨置信度"


def test_merge_clamps_wins():
    old = {"lesson_key": fact_key(F1), "wins": 50, "when": [],
           "do": ["weaponize"], "avoid": [], "chain": CHAIN, "idea": F1}
    inc = dict(old, wins=50)
    m = _merge_lesson(old, inc)
    assert m["wins"] <= 50, "合并计数没有封顶"


def test_merge_preserves_idea_after_many_merges():
    """2600 次合并后 idea 必须还在（旧实现只剩最后一条）。"""
    old = {"lesson_key": fact_key(F1), "wins": 1, "when": [],
           "do": ["weaponize"], "avoid": [], "chain": CHAIN, "idea": F1, "method": F1}
    for _ in range(60):
        old = _merge_lesson(old, dict(old, wins=1))
    assert old["idea"] == F1
    assert old["wins"] <= 50


# --------------------------------------------------------------------------
# 接线：必须逐条
# --------------------------------------------------------------------------

def test_distill_successes_is_per_fact():
    src = (REPO / "backend/ctfagent/memory/evolve.py").read_text(encoding="utf-8")
    assert "for _f in facts:" in src, "distill_successes 又回到拼接写法"
    assert "build_success_lesson(facts=[_f]" in src, "没有逐条构建 lesson"
    assert "for draft in drafts:" in src, "没有逐条 upsert"


# --------------------------------------------------------------------------
# 可注入性：when 是 lesson 进 prompt 的唯一接口
# --------------------------------------------------------------------------

_GRAPH = {
    "nodes": [
        {"key": "target:t", "type": "target", "title": "目标", "tags": ["php", "nginx"]},
        {"key": "svc:80/http", "type": "service", "category": "http",
         "title": "登录后台 未授权 上传 注入", "tags": ["php"]},
        {"key": "vuln:auth_bypass", "type": "vuln", "category": "auth_bypass",
         "title": "越权访问 JWT 令牌", "tags": []},
    ],
    "edges": [],
}


def test_signals_from_fact_covers_chinese_corpus():
    """中文手法也能算出 cue —— 否则沉淀了也永远注入不进去。"""
    sig = signals_from_fact("未授权访问后台 → 任意文件读取 → 命令执行")
    assert "auth_surface" in sig
    assert "file_read_surface" in sig
    assert "rce_surface" in sig


def test_new_cues_are_registered_for_scrub():
    """store._CUE_RULES 里新增的 cue 必须在 methodology.CUE_TOKENS 里登记。"""
    from backend.ctfagent.memory.store import _CUE_RULES
    from backend.ctfagent.memory.methodology import CUE_TOKENS
    for name, _kws in _CUE_RULES:
        assert name in CUE_TOKENS, f"cue {name} 未登记，scrub 时会被静默丢掉"


def test_lesson_carries_when_and_survives_scrub():
    d = build_success_lesson(facts=["未授权访问后台 → 任意文件读取 → 命令执行"], chain=CHAIN)
    assert d["when"], "成功 lesson 的 when 仍是空的（永远无法注入）"
    s = scrub_lesson(d)
    assert s is not None
    assert set(s["when"]) & set(d["when"]), "when 被 scrub 清空了"


class _FakeDb:
    def __init__(self, rows: list[dict]):
        self._rows = rows

    async def fetchall(self, *_a, **_kw):
        return list(self._rows)

    async def fetchone(self, *_a, **_kw):
        return None


def _row(i: int, *, meat: bool) -> dict:
    from backend.ctfagent.memory.successdistill import fact_key
    text = f"未授权访问后台 → 任意文件读取 → 命令执行（{i}）"
    content = {
        "lesson_key": fact_key(text),
        "when": ["auth_surface", "file_read_surface", "rce_surface"],
        "do": [], "avoid": [], "chain": "", "route": "",
        "idea": text if meat else "", "method": text if meat else "",
        "wins": 1, "fails": 0, "uses": 1, "confidence": 0.6,
    }
    return {"id": f"m_{i}", "content": json.dumps(content, ensure_ascii=False),
            "created_at": 1_800_000_000 + i, "target_fp": "*", "version": 1}


def test_retrieve_keeps_meat_in_prompt(monkeypatch):
    """骨架剧本 when 命中多会挤满名额；必须保证一半给带 idea 的。"""
    import backend.ctfagent.memory.evolve as evolve_mod

    rows = [_row(i, meat=False) for i in range(12)] + [_row(100 + i, meat=True) for i in range(12)]
    monkeypatch.setattr(evolve_mod, "db", _FakeDb(rows))
    got = asyncio.run(evolve_mod.retrieve_lessons({"id": "p_test"}, _GRAPH, limit=12))
    meat_n = sum(1 for it in got if str(it.get("idea") or "").strip())
    assert len(got) == 12
    assert meat_n >= 6, f"prompt 里带手法的只有 {meat_n} 条（应 >= 6）"


def test_retrieve_strict_still_empty_without_signals(monkeypatch):
    """没有图信号时仍然一条都不注入（别为了召回牺牲精度）。"""
    import backend.ctfagent.memory.evolve as evolve_mod

    rows = [_row(i, meat=True) for i in range(5)]
    monkeypatch.setattr(evolve_mod, "db", _FakeDb(rows))
    got = asyncio.run(evolve_mod.retrieve_lessons({"id": "p_test"}, {"nodes": [], "edges": []}, limit=12))
    assert got == []
