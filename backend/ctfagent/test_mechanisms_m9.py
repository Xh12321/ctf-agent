"""M9 同族派卡：按目标指纹把别题已验证的打法搬过来（2026-12-11 机制移植）。

## 依据

sapper-v2 的「识别同构族 → 把验证过的手法蒸馏成新兵任务书」。
我们的零件齐了（`build_fingerprint` / `memory.target_fp` / `successdistill`），
只差**检索**：新题开局从不看同族那道题当初怎么打通的。

## 本文件锁死

1. 至少共享 **2 个** 指纹 token 才算同族（只共享 `php` 会把整批 PHP 题混成一族）；
2. **同场兄弟题优先**于历史同族；
3. **只派赢过的卡**（`wins>0` 或 `outcome` 是 shell/flag/playbook），失败方向走 M3；
4. 最多 3 张、每张链路 ≤120 字；
5. 没有可用卡时返回空串（**不占 token**），且两块注入真的进了 lead 与 worker 两条链。
"""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from backend.ctfagent.memory import family as F  # noqa: E402


# ---------------------------------------------------------------- 匹配逻辑

class _FakeDb:
    def __init__(self, mem_rows=None, sibling_rows=None):
        self.mem_rows = mem_rows or []
        self.sibling_rows = sibling_rows or []

    async def fetchall(self, sql, params=()):
        if "FROM memory" in sql:
            return [dict(r) for r in self.mem_rows]
        if "parent_id" in sql:
            return [dict(r) for r in self.sibling_rows]
        return []


def _wire(monkeypatch, mem_rows, sibling_rows=None):
    monkeypatch.setattr(F, "db", _FakeDb(mem_rows, sibling_rows))


def _lesson(fp="apache|php", do=("CVE-2021-41773",), chain="GET /cgi-bin/.%2e/ → RCE",
            wins=1, pid=None, avoid=("目录爆破",)):
    import json
    return {"project_id": pid, "target_fp": fp, "outcome": "playbook",
            "content": json.dumps({"do": list(do), "chain": chain,
                                   "avoid": list(avoid), "wins": wins})}


def test_matches_only_with_two_shared_tokens(monkeypatch):
    _wire(monkeypatch, [
        _lesson(fp="apache|php"),                 # 共享 2 → 同族
        _lesson(fp="php"),                        # 共享 1 → 不算
        _lesson(fp="nginx|java"),                 # 无共享
    ])
    out = asyncio.run(F.family_lessons({"id": "p1", "kind": "single"}, limit=3, tech=["apache", "php"]))
    assert len(out) == 1, f"同族判定不对：{out}"
    assert out[0]["shared"] == ["apache", "php"]


def test_only_winning_lessons_are_delivered(monkeypatch):
    _wire(monkeypatch, [_lesson(wins=0), _lesson(wins=3)])
    out = asyncio.run(F.family_lessons({"id": "p1", "kind": "single"}, limit=3, tech=["apache", "php"]))
    assert len(out) == 1 and out[0]["wins"] == 3, "失败卡混进了同族派卡"


def test_sibling_topics_come_first(monkeypatch):
    _wire(monkeypatch,
          [_lesson(pid="p_other", wins=9), _lesson(pid="p_bro", wins=1)],
          sibling_rows=[{"id": "p_bro"}])
    out = asyncio.run(F.family_lessons({"id": "p1", "kind": "single",
                                        "parent_id": "par"}, limit=3, tech=["apache", "php"]))
    assert out[0]["own"] is True, f"兄弟题没优先：{out}"
    assert out[1]["own"] is False


def test_own_project_lessons_are_skipped(monkeypatch):
    _wire(monkeypatch, [_lesson(pid="p1")])
    out = asyncio.run(F.family_lessons({"id": "p1", "kind": "single"}, limit=3, tech=["apache", "php"]))
    assert out == [], "把本题自己的卡当同族派了"


def test_limit_is_respected(monkeypatch):
    _wire(monkeypatch, [_lesson() for _ in range(9)])
    out = asyncio.run(F.family_lessons({"id": "p1", "kind": "single"}, limit=2, tech=["apache", "php"]))
    assert len(out) == 2


# ---------------------------------------------------------------- 渲染

def test_render_empty_returns_empty():
    assert F.render_family_lessons([]) == ""
    assert F.render_family_lessons(None) == ""


def test_render_includes_do_chain_avoid():
    text = F.render_family_lessons([{
        "own": True, "shared": ["apache", "php"],
        "do": ["CVE-2021-41773 路径穿越"], "chain": "GET /cgi-bin/.%2e/ → RCE",
        "avoid": ["目录爆破"],
    }])
    assert "同族经验" in text
    assert "同场兄弟题" in text
    assert "apache|php" in text
    assert "打法：" in text and "链路：" in text and "别试：" in text
    assert "按目标指纹匹配" in text, "必须说明匹配依据不是题名"


def test_render_caps_chain_length():
    long_chain = "A" * 500
    text = F.render_family_lessons([{"own": False, "shared": ["php", "apache"],
                                     "do": [], "chain": long_chain, "avoid": []}])
    assert len(text) < 400, f"链路没截断，指令会被顶大：{len(text)}"


# ---------------------------------------------------------------- 接线

def test_wired_into_both_coverage_chains():
    src = (REPO / "backend/ctfagent/engine/loop.py").read_text(encoding="utf-8")
    assert "family_lessons" in src and "_kin_text" in src
    assert src.count('+ (("\\n" + _kin_text) if _kin_text else "")') == 2, "lead/worker 没都注入"
    # 顺序：本遍框架 → 同族可用牌 → 已排除禁区 → 停损（先给能打的，再给不能打的）
    i_frame = src.index('+ (("\\n" + _pass_frame_text)')
    i_kin = src.index('+ (("\\n" + _kin_text)')
    i_excl = src.index('+ (("\\n" + _excluded_text)')
    assert i_frame < i_kin < i_excl, (i_frame, i_kin, i_excl)


def test_no_tech_fingerprint_does_not_match_everything(monkeypatch):
    """回归：`build_fingerprint` 在没有 tech 时退化成 `single:web`。

    第一版 family_lessons 直接用它 → 所有题指纹相同 → 要么全命中要么全落空。
    所以必须由调用方传 `tech`（loop 从攻击图标签抽）。
    """
    _wire(monkeypatch, [_lesson(fp="apache|php")])
    out = asyncio.run(F.family_lessons({"id": "p1", "kind": "single"}, limit=3))
    assert out == [], "无 tech 时不该命中任何同族"


def test_tech_tokens_from_graph_filters_noise():
    graph = {"nodes": [
        {"tags": ["host:10.0.0.5", "entry", "apache/2.4.54", "php"]},
        {"tags": "wordpress, getflag"},
    ]}
    tech = F.tech_tokens_from_graph(graph)
    assert any("apache" in x for x in tech), tech
    assert "host:10.0.0.5" not in tech and "entry" not in tech and "getflag" not in tech


def test_playbook_with_zero_wins_is_not_delivered(monkeypatch):
    """`outcome='playbook'` 也可能是失败合并出来的卡，只有 avoid，不能当打法派。"""
    _wire(monkeypatch, [_lesson(wins=0, do=(), chain="", avoid=("sqlmap 无差分",))])
    out = asyncio.run(F.family_lessons({"id": "p1", "kind": "single"}, limit=3,
                                       tech=["apache", "php"]))
    assert out == [], "失败卡被当成同族打法派了出去"

def test_sibling_fallback_when_fp_does_not_match(monkeypatch):
    """fp 一个都不重合，但同批兄弟题赢过 → 仍然派卡（清单原文的主张）。

    实测：同一批题的 fp 常常只有 1~2 个 token 重合，纯按 fp 匹配会让 M9
    经常一张卡都派不出来；兄弟题是最强先验。
    """
    _wire(monkeypatch,
          [_lesson(fp="nginx|java", pid="p_bro", wins=2, do=("CVE-2022-xxxx",), chain="a → b")],
          sibling_rows=[{"id": "p_bro"}])
    out = asyncio.run(F.family_lessons({"id": "p1", "kind": "single", "parent_id": "par"},
                                       limit=3, tech=["apache", "php"]))
    assert len(out) == 1, f"兄弟兜底没生效：{out}"
    assert out[0]["own"] is True
    assert out[0]["shared"] == [], "兜底卡不该假装有指纹重合"


def test_sibling_fallback_skips_losing_lessons(monkeypatch):
    _wire(monkeypatch, [_lesson(fp="nginx|java", pid="p_bro", wins=0)],
          sibling_rows=[{"id": "p_bro"}])
    out = asyncio.run(F.family_lessons({"id": "p1", "kind": "single", "parent_id": "par"},
                                       limit=3, tech=["apache", "php"]))
    assert out == []


def test_render_without_shared_tokens_has_no_dangling_separator():
    text = F.render_family_lessons([{"own": True, "shared": [], "do": ["CVE-2022-1"],
                                     "chain": "", "avoid": []}])
    assert "｜" not in text, f"shared 为空时不该出现分隔符：{text}"
    assert "同场兄弟题" in text


def test_single_tech_token_still_can_match(monkeypatch):
    """回归：我方只有 1 个 tech token 时，固定要求共享 2 个 → 永远命中不了。

    实测 `pace-19` 全图只有 `apache` 一个（后来才补出 tomcat）。
    """
    _wire(monkeypatch, [_lesson(fp="apache|php", wins=1)])
    out = asyncio.run(F.family_lessons({"id": "p1", "kind": "single"},
                                       limit=3, tech=["apache"]))
    assert len(out) == 1, f"单 token 题一张卡都派不出来：{out}"
    # 但对方指纹太宽时不许匹配（apache 到处都有）
    _wire(monkeypatch, [_lesson(fp="apache|php|java|nginx", wins=1)])
    out2 = asyncio.run(F.family_lessons({"id": "p1", "kind": "single"},
                                        limit=3, tech=["apache"]))
    assert out2 == [], "宽指纹不许靠单个 token 匹配"
