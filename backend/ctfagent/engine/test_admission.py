"""选题准入打分（2026-12-24，Muteki 拆解 · 最后一个引擎侧差距）。

锁住两件事：
1. 分数本身符合直觉（接近拿下 > 难度差；干跑被压；多旗加分；难度关掉时不掺难度）；
2. 接进 `schedule_fill_ids` 后**桶结构不变** —— 覆盖期仍然只开没跑过的题，
   打分只在桶内换顺序；关掉开关时与旧行为逐项相同。
"""
from __future__ import annotations

import json

from backend.ctfagent import benchmark as BM
from backend.ctfagent.engine import admission as AD


def _q(sid: str, *, difficulty: str | None = None, flags: int | None = None) -> dict:
    cfg: dict = {}
    if difficulty is not None:
        cfg["difficulty"] = difficulty
    if flags is not None:
        cfg["flag_count"] = flags
    return {"id": sid, "unique_code": sid, "config": cfg}


# ---------------------------------------------------------------- 分数本体


def test_easy_scores_above_hard_when_difficulty_on():
    easy, _ = AD.score(_q("a", difficulty="easy"), difficulty_first=True)
    hard, _ = AD.score(_q("b", difficulty="hard"), difficulty_first=True)
    assert easy == 90
    assert hard == 0
    assert easy > hard


def test_difficulty_off_removes_the_difficulty_term():
    easy, why_e = AD.score(_q("a", difficulty="easy"), difficulty_first=False)
    hard, _ = AD.score(_q("b", difficulty="hard"), difficulty_first=False)
    assert easy == hard == 0
    assert why_e == []


def test_near_solve_beats_difficulty_difference():
    """2/3 已交的 medium 题，必须压过同桶里 0 进展的 easy 题。

    这是准入打分存在的理由：绝对值 500·ratio 远大于难度档差 45。
    """
    near, why = AD.score(_q("near", difficulty="medium", flags=3), progress=2, difficulty_first=True)
    zero, _ = AD.score(_q("zero", difficulty="easy", flags=3), progress=0, difficulty_first=True)
    assert near > zero
    assert any("接近拿下" in w for w in why)


def test_unknown_flag_total_uses_half_ratio():
    got, why = AD.score(_q("x", difficulty="easy"), progress=1)
    assert any("50%" in w for w in why)
    assert got == 90 + AD.W_NEAR_SOLVE * AD.UNKNOWN_RATIO


def test_dry_attempts_are_penalized_and_capped():
    one, _ = AD.score(_q("a", difficulty="medium"), progress=0, attempts=1)
    many, _ = AD.score(_q("a", difficulty="medium"), progress=0, attempts=9)
    assert one == 45 - AD.W_DRY
    assert many == 45 - AD.W_DRY * AD.DRY_CAP  # 封顶两档，不会一路负到无底


def test_dry_penalty_does_not_apply_when_flags_were_gained():
    got, why = AD.score(_q("a", difficulty="medium", flags=2), progress=1, attempts=3)
    assert not any("干跑" in w for w in why)
    assert got == 45 + AD.W_NEAR_SOLVE * 0.5 + AD.W_MULTI_FLAG


def test_multi_flag_bonus_only_counts_extra_flags():
    single, _ = AD.score(_q("a", difficulty="easy", flags=1))
    triple, why = AD.score(_q("b", difficulty="easy", flags=3))
    assert triple - single == 2 * AD.W_MULTI_FLAG
    assert any("多旗" in w for w in why)


# ---------------------------------------------------------------- 排序与渲染


def test_rank_is_descending_and_stable_on_ties():
    pool = [_q("a", difficulty="easy"), _q("b", difficulty="easy"), _q("c", difficulty="hard")]
    rows = AD.rank(pool)
    assert [r[0] for r in rows] == ["a", "b", "c"]
    assert rows[0][1] == rows[1][1]


def test_explain_renders_reasons_and_handles_empty():
    text = AD.explain([_q("task-1", difficulty="easy", flags=2)], progress={"task-1": 1})
    assert "task-1" in text and "接近拿下" in text
    assert "没有候选题" in AD.explain([])


def test_cli_reads_json_and_prints_explanation(tmp_path, capsys):
    f = tmp_path / "pool.json"
    f.write_text(json.dumps({
        "pool": [_q("solo", difficulty="hard"), _q("warm", difficulty="medium", flags=2)],
        "progress": {"warm": 1},
    }), encoding="utf-8")
    assert AD.main([str(f)]) == 0
    out = capsys.readouterr().out
    assert out.index("warm") < out.index("solo")

    assert AD.main([str(f), "--json"]) == 0
    rows = json.loads(capsys.readouterr().out)
    assert rows[0]["id"] == "warm" and isinstance(rows[0]["why"], list)


def test_cli_without_args_prints_usage(capsys):
    assert AD.main([]) == 2
    assert "用法" in capsys.readouterr().out


# ---------------------------------------------------------------- 接进调度器


def _pool() -> list[dict]:
    return [
        _q("easy-fresh", difficulty="easy", flags=1),
        _q("hard-fresh", difficulty="hard", flags=1),
        _q("near-1of3", difficulty="medium", flags=3),
        _q("near-2of3", difficulty="medium", flags=3),
        _q("dry", difficulty="easy", flags=1),
    ]


def test_scored_off_matches_legacy_order_exactly():
    pool = _pool()
    kwargs = dict(
        started=set(), running=set(),
        attempts={"dry": 2},
        progress={"near-1of3": 1, "near-2of3": 2},
        any_fresh=True,
    )
    legacy = BM.schedule_fill_ids(pool, **kwargs)
    assert BM.schedule_fill_ids(pool, scored=False, **kwargs) == legacy


def test_coverage_bucket_still_wins_over_near_solve():
    """覆盖期（any_fresh）里，没跑过的题必须排在已有进展的题前面 —— 打分不许饿死 fresh。"""
    pool = _pool()
    ids = BM.schedule_fill_ids(
        pool, started=set(), running=set(),
        attempts={"near-1of3": 1, "near-2of3": 1},
        progress={"near-1of3": 1, "near-2of3": 2},
        any_fresh=True,
        scored=True,
    )
    # 覆盖期只返回"没进展"的桶：接近拿下的题**不参与**这一轮的槽位竞争。
    assert ids == ["dry", "easy-fresh", "hard-fresh"]
    assert "near-2of3" not in ids


def test_scored_orders_near_solve_ahead_inside_continues_bucket():
    pool = _pool()
    ids = BM.schedule_fill_ids(
        pool, started=set(), running=set(),
        attempts={"dry": 1},
        progress={"near-1of3": 1, "near-2of3": 2},
        any_fresh=False,
        scored=True,
    )
    assert ids[0] == "near-2of3"
    assert ids[1] == "near-1of3"


def test_cand_meta_shape_carries_config_so_difficulty_is_real():
    """回归：实盘调用点的 cand_meta 曾不带 config，导致"先易后难"恒等于"未知档"。"""
    # 题号刻意反向（hard 的 unique_code 更靠前），这样"按难度"和"按题号"能区分开。
    meta = [
        {"id": "q-hard", "unique_code": "a", "focus_rank": 0, "total_score": 0, "config": {"difficulty": "hard"}},
        {"id": "q-easy", "unique_code": "b", "focus_rank": 0, "total_score": 0, "config": {"difficulty": "easy"}},
    ]
    ids = BM.schedule_fill_ids(
        meta, started=set(), running=set(), attempts={}, progress={},
        any_fresh=True, difficulty_first=True, scored=False,
    )
    assert ids == ["q-easy", "q-hard"]

    stripped = [{k: v for k, v in m.items() if k != "config"} for m in meta]
    same = BM.schedule_fill_ids(
        stripped, started=set(), running=set(), attempts={}, progress={},
        any_fresh=True, difficulty_first=True, scored=False,
    )
    assert same == ["q-hard", "q-easy"]  # 没有 config 时只能退回题号顺序 —— 旧 bug 的样子


def test_settings_default_is_off():
    from backend.ctfagent.config import settings

    assert settings.admission_scored is False
