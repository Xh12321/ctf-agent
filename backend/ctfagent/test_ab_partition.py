"""A/B 分组器（`tools/ab_partition.py`）的用例。

它存在的理由是一次性资源：**平台分数只能拿一次**。一道题通关后再跑，提交只会回
`duplicate`。所以"同题跑五组比总分"做不成，只能先把题分匀再开跑 —— 分不匀，
比出来的就是题目构成差，不是机制。
"""
from __future__ import annotations

import importlib.util
import json
import pathlib

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location("ab_partition", ROOT / "tools" / "ab_partition.py")
AP = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(AP)          # type: ignore[union-attr]


def _ch(code, cat="Web", diff="medium", flags=1, score=500, **kw):
    row = {"unique_code": code, "category": cat, "difficulty": diff,
           "flag_count": flags, "total_score": score}
    row.update(kw)
    return row


def _catalog(n_per_stratum=2, strata=(("Web", "easy"), ("Web", "hard"), ("Pwn", "hard"))):
    out = []
    i = 0
    for cat, diff in strata:
        for _ in range(n_per_stratum):
            i += 1
            out.append(_ch(f"q{i:02d}", cat=cat, diff=diff,
                           score={"easy": 200, "medium": 500, "hard": 800}[diff]))
    return out


# ------------------------------------------------------------------ 读题单与归一化


def test_load_catalog_accepts_list_and_envelopes(tmp_path):
    rows = [_ch("q1")]
    plain = tmp_path / "a.json"
    plain.write_text(json.dumps(rows), encoding="utf-8")
    assert AP.load_catalog(plain)[0]["unique_code"] == "q1"
    for key in ("challenges", "data", "items"):
        wrapped = tmp_path / f"{key}.json"
        wrapped.write_text(json.dumps({key: rows}), encoding="utf-8")
        assert len(AP.load_catalog(wrapped)) == 1


def test_load_catalog_rejects_junk(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"nope": 1}), encoding="utf-8")
    with pytest.raises(ValueError):
        AP.load_catalog(bad)
    with pytest.raises(FileNotFoundError):
        AP.load_catalog(tmp_path / "missing.json")


def test_category_and_difficulty_are_normalised():
    assert AP.category_of({"group": "Pwn"}) == "pwn"
    assert AP.category_of({"ctf_category": "杂项"}) == "misc"
    assert AP.category_of({"type": "Reverse"}) == "reverse"
    assert AP.category_of({}) == "unknown"
    assert AP.difficulty_of({"difficulty": 3}) == "hard"
    assert AP.difficulty_of({"difficulty": "EASY"}) == "easy"
    assert AP.difficulty_of({}) == "?"
    # 字段优先级：显式 ctf_category 先于 group
    assert AP.category_of({"ctf_category": "Crypto", "group": "Web"}) == "crypto"


def test_solved_detection_uses_all_three_signals():
    assert AP.is_solved({"is_completed": True})
    assert AP.is_solved({"flag_count": 2, "correct_flag_count": 2})
    assert AP.is_solved({"solved": True})
    assert not AP.is_solved({"flag_count": 2, "correct_flag_count": 1})
    assert not AP.is_solved({})


# ------------------------------------------------------------------ 分组


def test_partition_keeps_counts_within_one_and_score_within_10pct():
    groups = AP.partition(_catalog(n_per_stratum=3), ["A", "B", "C"], seed=7)
    counts = [len(v) for v in groups.values()]
    assert max(counts) - min(counts) <= 1
    scores = [AP._balance(v)["score"] for v in groups.values()]
    assert (max(scores) - min(scores)) / max(scores) <= 0.10


def test_partition_is_deterministic_per_seed():
    cat = _catalog(n_per_stratum=2)
    a = AP.partition(cat, ["A", "B"], seed=1)
    b = AP.partition(cat, ["A", "B"], seed=1)
    c = AP.partition(cat, ["A", "B"], seed=2)
    assert [AP.code_of(x) for x in a["A"]] == [AP.code_of(x) for x in b["A"]]
    assert [AP.code_of(x) for x in a["A"]] != [AP.code_of(x) for x in c["A"]] or len(a["A"]) < 2


def test_partition_skips_solved_unless_asked():
    cat = _catalog(n_per_stratum=2) + [_ch("done", cat="Pwn", diff="hard", is_completed=True)]
    for chs in AP.partition(cat, ["A", "B"], seed=1).values():
        assert "done" not in [AP.code_of(c) for c in chs]
    kept = AP.partition(cat, ["A", "B"], seed=1, include_solved=True)
    assert "done" in [AP.code_of(c) for chs in kept.values() for c in chs]


def test_partition_balances_single_item_strata():
    """每层只有一道题时最容易全发给第一组 —— 这是真踩过的坑。"""
    strata = (("Web", "easy"), ("Web", "hard"), ("Pwn", "hard"), ("Crypto", "easy"))
    groups = AP.partition(_catalog(n_per_stratum=1, strata=strata), ["A", "B"], seed=1)
    assert sorted(len(v) for v in groups.values()) == [2, 2]


def test_partition_rejects_empty_group_list():
    with pytest.raises(ValueError):
        AP.partition(_catalog(), [])


# ------------------------------------------------------------------ 选批


def test_pick_takes_hardest_first_per_category():
    cat = [
        _ch("p-easy", cat="Pwn", diff="easy", score=200),
        _ch("p-hard", cat="Pwn", diff="hard", score=900),
        _ch("p-med", cat="Pwn", diff="medium", score=500),
        _ch("r-hard", cat="Reverse", diff="hard", score=800),
        _ch("x", cat="Web", diff="hard", score=700),
    ]
    picked = AP.pick(cat, [("pwn", 2), ("reverse", 1)])
    assert [AP.code_of(c) for c in picked] == ["p-hard", "p-med", "r-hard"]


def test_pick_never_repeats_and_skips_solved():
    cat = [
        _ch("a", cat="Pwn", diff="hard", score=900),
        _ch("b", cat="Pwn", diff="hard", score=800, is_completed=True),
        _ch("c", cat="Pwn", diff="medium", score=500),
    ]
    picked = AP.pick(cat, [("pwn", 5)])
    assert [AP.code_of(c) for c in picked] == ["a", "c"]


# ------------------------------------------------------------------ 输出


def test_render_gives_a_paste_ready_env_line():
    groups = {"A": [_ch("q1"), _ch("q2", cat="Pwn")], "B": [_ch("q3")]}
    text = AP.render(groups)
    assert "CTF_AGENT_BENCHMARK_FOCUS_CODES=q1,q2" in text
    assert "## A 组（2 题" in text


def test_render_warns_on_imbalanced_groups():
    groups = {"A": [_ch("q1", diff="hard", score=900), _ch("q2", diff="hard", score=900)],
              "B": [_ch("q3", diff="easy", score=200)]}
    text = AP.render(groups)
    assert "[warn] 题数差 1" not in text          # 差 1 题是发牌的正常抖动，不报
    assert "[warn] 满分量差" in text


def test_cli_end_to_end(tmp_path, capsys):
    cat = tmp_path / "c.json"
    cat.write_text(json.dumps(_catalog(n_per_stratum=3)), encoding="utf-8")
    assert AP.main([str(cat), "--groups", "A,B", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert set(data) >= {"A", "B", "seed", "catalog_total"}
    assert data["A"]["balance"]["count"] + data["B"]["balance"]["count"] == 9

    assert AP.main([str(cat), "--pick", "web=2"]) == 0
    assert "batch 组" in capsys.readouterr().out

    assert AP.main([str(tmp_path / "missing.json")]) == 2
    assert AP.main([str(cat)]) == 2                     # 两种模式都不给
    assert AP.main([str(cat), "--pick", "web"]) == 2    # 批次写法错


def test_cli_refuses_when_a_group_would_be_empty(tmp_path, capsys):
    cat = tmp_path / "one.json"
    cat.write_text(json.dumps([_ch("only")]), encoding="utf-8")
    assert AP.main([str(cat), "--groups", "A,B"]) == 1
    assert "有空组" in capsys.readouterr().out
