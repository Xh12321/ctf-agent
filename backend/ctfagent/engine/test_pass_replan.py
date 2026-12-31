"""遍末重排的量尺（engine/pass_replan.py）：先只看、不排。

依据 T-Vuls 那轮「遍间只回两道题」：8 道 0 旗的题只跑了一遍。这一版只打点，不动顺序。
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO))

from backend.ctfagent.engine import pass_replan as pr  # noqa: E402


@pytest.fixture(autouse=True)
def _clean():
    pr.reset()
    yield
    pr.reset()


def _row(pid, flags=0, attempts=1, elapsed=None):
    return {"id": pid, "flags": flags, "attempts": attempts, "elapsed_sec": elapsed}


def test_classify_counts_three_kinds():
    rows = [
        _row("a", flags=0, attempts=1, elapsed=10.0),    # 0 旗 + 预算用得少
        _row("b", flags=2, attempts=1, elapsed=900.0),   # 都不是
        _row("c", flags=0, attempts=0, elapsed=0.0),     # 0 旗 + 从没跑过 + 预算少
    ]
    info = pr.classify(rows, budget_sec=1200)
    assert info["total"] == 3
    assert info["zero"] == ["a", "c"]
    assert info["never_run"] == ["c"]
    assert info["low_budget"] == ["a", "c"]


def test_unknown_elapsed_is_not_low_budget():
    """没有 hunt 时钟的老题：'不知道'不能当成'用得少'。"""
    info = pr.classify([_row("a", flags=0, elapsed=None)], budget_sec=1200)
    assert info["low_budget"] == []
    assert info["zero"] == ["a"]


def test_zero_budget_never_marks_low():
    info = pr.classify([_row("a", elapsed=0.1)], budget_sec=0)
    assert info["low_budget"] == []


def test_threshold_is_strictly_below_thirty_percent():
    rows = [_row("a", elapsed=359.0), _row("b", elapsed=360.0)]
    info = pr.classify(rows, budget_sec=1200)
    assert info["low_budget"] == ["a"]


def test_line_text_and_empty_pool():
    rows = [_row("a", flags=0, attempts=0, elapsed=5.0), _row("b", flags=1, elapsed=800.0)]
    line = pr.candidates_line(rows, budget_sec=1200)
    assert line == "🛈 本遍候选：2 道（0 旗 1 道、本遍预算用 <30% 1 道、从没跑过 1 道）"
    assert pr.candidates_line([], budget_sec=1200) == ""
    assert pr.candidates_line(None) == ""


def test_junk_rows_do_not_crash():
    rows = [None, "x", {"id": "a", "flags": "bad", "attempts": None, "elapsed_sec": "???"}]
    line = pr.candidates_line(rows, budget_sec=1200)
    assert "1 道" in line              # 只有带 id 的那条算数


def test_note_dedupes_identical_lines():
    assert pr.note("p1", "line-a") is True
    assert pr.note("p1", "line-a") is False
    assert pr.note("p1", "line-b") is True
    assert pr.note("p2", "line-a") is True      # 分项目
    assert pr.note("p1", "") is False


def test_note_remembers_recent_lines_so_ping_pong_is_quiet():
    """本地实测：`遍末读数` 在两句之间来回跳，只记上一条时 90 秒刷了 34 行。"""
    pr.reset()
    assert pr.note("p", "A") is True
    assert pr.note("p", "B") is True
    assert pr.note("p", "A") is False          # 来回跳不再重打
    assert pr.note("p", "B") is False
    assert pr.note("p", "C") is True
    # 记忆有限：够久之前的行可以再打
    for i in range(pr.NOTE_MEMORY):
        pr.note("p", f"filler-{i}")
    assert pr.note("p", "A") is True


def test_wired_into_the_fill_loop():
    src = (REPO / "backend/ctfagent/benchmark.py").read_text(encoding="utf-8")
    assert "from .engine.pass_replan import pass_line" in src
    i = src.index("from .engine.pass_replan import pass_line")
    assert "pass_line(" in src[i:i + 2600]   # 中间隔着一份"被挡的题"清单，窗口给宽
    # 位置要求：打点必须在"候选池算完"之后、`slots <= 0` 早退**之前** ——
    # 否则槽一满就永远看不到读数（这条是本地 e2e 第一次跑就打回来才改的）。
    assert src.rindex("by_id = {s[\"id\"]: s for s in candidates}", 0, i) > 0
    assert src.index("if slots <= 0:", i) > i


# ---- 量尺的另一半：没进候选的题（2026-12-24，② 的判据） ----

def _ex(**kw):
    base = {"id": "x", "attempts": 1, "flags": 0, "allowed": True,
            "blocked": "", "in_focus": True, "gated": False}
    base.update(kw)
    return base


def test_exclusions_empty_returns_blank():
    assert pr.exclusions_line([], any_fresh=True) == ""
    assert pr.exclusions_line(None) == ""


def test_exclusions_any_fresh_is_the_coverage_wait():
    # 还有没开过的题 → 已尝试过的题一律不进候选（include_in_autopilot 的第一条规则）。
    rows = [_ex(id="a", attempts=2), _ex(id="b", attempts=1)]
    got = pr.exclusions_line(rows, any_fresh=True, second_pass=True)
    assert got.startswith("；未进候选 2 道（") and "等覆盖完 2 道" in got
    assert "第二遍没开" not in got


def test_exclusions_second_pass_off_is_named():
    rows = [_ex(id="a", attempts=1, flags=0)]
    got = pr.exclusions_line(rows, any_fresh=False, second_pass=False)
    assert "第二遍没开 1 道" in got


def test_exclusions_gate_family_is_grouped():
    # blocked / 遍次用尽 / 不在焦点 / 重试闸：都到不了 include_in_autopilot，归"其它闸"。
    rows = [
        _ex(id="a", blocked="environment_blocked"),
        _ex(id="b", allowed=False),
        _ex(id="c", in_focus=False),
        _ex(id="d", gated=True),
    ]
    got = pr.exclusions_line(rows, any_fresh=False, second_pass=True)
    assert "其它闸 4 道" in got and "等覆盖完" not in got


def test_exclusions_skip_rows_are_not_counted():
    # 在跑 / 已完成不是缺口 —— 计进来会让人去"救"一道正在跑的题。
    rows = [_ex(id="a", skip=True), _ex(id="b", attempts=1)]
    info = pr.early_exclusions(rows, any_fresh=True)
    assert info["total"] == 1 and info["waiting_cov"] == ["b"]


def test_exclusions_unexplained_falls_to_gate_bucket():
    # 事实不符（0 旗 + 第二遍开着）却说它没进候选：兜底记"其它闸"，
    # 宁可写"说不清"，也不要假装这道题不存在。
    rows = [_ex(id="a", attempts=1, flags=0)]
    got = pr.exclusions_line(rows, any_fresh=False, second_pass=True)
    assert "其它闸 1 道" in got


def test_exclusions_wiring_anchor_in_benchmark():
    """接线锚定：`benchmark.autopilot_tick` 真的把被挡的题喂给这条判据，并接在同一行上。"""
    import pathlib

    src = (pathlib.Path(__file__).resolve().parents[1] / "benchmark.py").read_text(encoding="utf-8")
    assert "from .engine.pass_replan import pass_line, note as _replan_note" in src
    assert '"_cand_ids = {s[\'id\'] for s in candidates}"' or "_cand_ids = {s[\"id\"] for s in candidates}" in src
    assert '"blocked": autopilot_block_reason(_s)' in src
    assert '"in_focus": (not focus) or focus_code_key(_uc(_s)) in focus' in src
    assert "second_pass=bool(settings.benchmark_autopilot_second_pass)" in src
    assert "second_pass=bool(settings.benchmark_autopilot_second_pass)" in src


# ---- 整行组合：候选为空但被挡的题不为空（2026-12-24） ----

def test_pass_line_speaks_when_candidates_empty_but_others_blocked():
    # "0 道候选、N 道被挡"正是最该被看见的形状 —— 不能因为候选池空就整行消失。
    rows = [_ex(id="a", attempts=1, flags=0)]
    got = pr.pass_line([], rows, budget_sec=3600, any_fresh=False, second_pass=False)
    assert got.startswith("🛈 本遍候选：0 道；未进候选 1 道（第二遍没开 1 道）")


def test_pass_line_quiet_when_nothing_to_say():
    assert pr.pass_line([], [], budget_sec=3600) == ""


def test_pass_line_joins_both_halves():
    cand = [{"id": "a", "flags": 0, "attempts": 0, "elapsed_sec": None}]
    ex = [_ex(id="b", attempts=2)]
    got = pr.pass_line(cand, ex, budget_sec=3600, any_fresh=True, second_pass=True)
    assert got.startswith("🛈 本遍候选：1 道（0 旗 1 道") and "未进候选 1 道（等覆盖完 1 道）" in got


# ---- 回捞名额（2026-12-24，P0-1 的第一小步：给 0 旗题留一个槽） ----

def _r(pid, *, flags=0, attempts=1, used=None, budget=3600):
    return {"id": pid, "flags": flags, "attempts": attempts,
            "elapsed_sec": used, "budget_sec": budget}


def test_reserve_picks_the_starved_zero_flag_problem():
    rows = [_r("a", used=60), _r("b", used=1000)]
    assert pr.reserve_ids(rows, limit=1) == ["a"]
    assert pr.reserve_ids(rows, limit=2) == ["a", "b"]


def test_reserve_skips_solved_never_run_and_well_fed():
    rows = [
        _r("solved", flags=1, used=10),      # 有旗：不用救
        _r("never", attempts=0, used=0),     # 没跑过：那叫"覆盖"，不叫"回捞"
        _r("fed", used=3000),                # 预算已用 >30%：它跑够了
    ]
    assert pr.reserve_ids(rows, limit=2) == []


def test_reserve_default_is_one_and_zero_disables():
    rows = [_r("a", used=1), _r("b", used=2), _r("c", used=3)]
    assert len(pr.reserve_ids(rows)) == 1          # 默认只给 1 个名额
    assert pr.reserve_ids(rows, limit=0) == []     # 0 = 旧行为


def test_reserve_unknown_elapsed_sorts_last():
    rows = [_r("unknown", used=None), _r("known", used=5)]
    assert pr.reserve_ids(rows, limit=1) == ["known"]


def test_pass_line_mentions_reserve():
    line = pr.pass_line([{"id": "a", "flags": 0, "attempts": 1}], [],
                        budget_sec=3600, reserve_n=1)
    assert "回捞 1 道" in line


def test_include_in_autopilot_reserve_only_rescues_zero_flag():
    from ctfagent import benchmark as bmk

    # 覆盖期（还有没开过的题）：平时老题一律被挡
    assert bmk.include_in_autopilot(attempts=1, correct_flags=0, any_fresh=True) is False
    # 拿到名额且 0 旗 → 放行
    assert bmk.include_in_autopilot(attempts=1, correct_flags=0, any_fresh=True,
                                    reserved=True) is True
    # 名额给了有旗的题也不放行（名额只用于"还没开张"的题）
    assert bmk.include_in_autopilot(attempts=1, correct_flags=2, any_fresh=True,
                                    reserved=True) is False
    # 没开过的题永远放行，不受名额影响
    assert bmk.include_in_autopilot(attempts=0, correct_flags=0, any_fresh=True,
                                    reserved=False) is True


def test_reserve_wiring_anchor_in_benchmark():
    import pathlib

    src = (pathlib.Path(__file__).resolve().parents[1] / "benchmark.py").read_text(encoding="utf-8")
    assert "from .engine.pass_replan import reserve_ids as _reserve_pick" in src
    assert "reserved=s[\"id\"] in _reserve_set" in src
    assert "reserve_n=len(_reserve_set & {s[\"id\"] for s in candidates})" in src
    # 名额默认 1、可关：写在配置里，别写死在函数里
    cfg = (pathlib.Path(__file__).resolve().parents[1] / "config.py").read_text(encoding="utf-8")
    assert "benchmark_replan_reserve: int = 1" in cfg


# ---- 0 旗题"回没回来"的读数（2026-12-24） ----

def test_rework_stats_counts_rerun_and_turned():
    rows = [
        {"id": "a", "flags": 0, "attempts": 1, "turn": 0},                          # 起跑但没回合
        {"id": "b", "flags": 0, "attempts": 1, "pass_n": 2, "turn": 5},             # 进了第二遍
        {"id": "c", "flags": 1, "attempts": 3, "pass_n": 3, "turn": 9},             # 有旗，不算
    ]
    st = pr.rework_stats(rows)
    assert st["zero"] == 2 and st["rerun"] == 1 and st["turned"] == 1


def test_rerun_uses_pass_n_not_attempts():
    """"跑过几遍"只能看 pass_n：attempts 只在重开容器/首启/让槽时 +1。

    本地实测：三道题已经 `第 2 遍 3`，attempts 仍然全是 1。
    """
    still_first_pass = pr.rework_stats([{"id": "a", "flags": 0, "attempts": 2,
                                        "pass_n": 1, "turn": 3}])
    assert still_first_pass["rerun"] == 0        # 重开过容器 ≠ 跑过第二遍
    second_pass = pr.rework_stats([{"id": "a", "flags": 0, "attempts": 1,
                                   "pass_n": 2, "turn": 3}])
    assert second_pass["rerun"] == 1             # 真进了第二遍
    legacy = pr.rework_stats([{"id": "a", "flags": 0, "attempts": 2, "turn": 3}])
    assert legacy["rerun"] == 1                  # 旧项目没有 pass_n：用 attempts 兜底


def test_rework_stats_starved_uses_reserve_judgement():
    rows = [
        {"id": "a", "flags": 0, "attempts": 1, "elapsed_sec": 60, "budget_sec": 3600},
        {"id": "b", "flags": 0, "attempts": 1, "elapsed_sec": 3000, "budget_sec": 3600},
        {"id": "c", "flags": 0, "attempts": 0, "elapsed_sec": 0, "budget_sec": 3600},
    ]
    # 只算"跑过但没喂饱"的：c 一次都没跑过（那叫覆盖，不叫回捞），b 已喂饱
    assert pr.rework_stats(rows)["starved"] == 1
    assert pr.rework_stats(rows)["zero"] == 3


def test_rework_line_silent_without_zero_flag_problems():
    assert pr.rework_line([{"id": "x", "flags": 2, "attempts": 1}]) == ""
    line = pr.rework_line([{"id": "x", "flags": 0, "attempts": 2, "turn": 3}])
    assert "0 旗题读数：1 道" in line and "跑过 ≥2 遍 1 道" in line and "本遍拿到回合 1 道" in line


def test_rework_wiring_anchor_in_benchmark():
    import pathlib

    src = (pathlib.Path(__file__).resolve().parents[1] / "benchmark.py").read_text(encoding="utf-8")
    assert "from .engine.pass_replan import rework_line as _rework_line" in src
    assert "for s in scope" in src and '"turn": (((_cfg(s) or {}).get("hunt")' in src


def test_reserve_skips_just_launched_zero_elapsed():
    # 本地首次 A/B 的坑：刚 bump 了 attempts、pass_elapsed 还是 0 的题会抢走名额，等于白给。
    rows = [_r("just_launched", used=0), _r("starved", used=42)]
    assert pr.reserve_ids(rows, limit=1) == ["starved"]


# ---- 回捞名额的第二半：排进开单队列（2026-12-24） ----

def _p(pid, *, flags=0, att=0, real=None, code=None):
    return {"id": pid, "unique_code": code or pid, "focus_rank": 10_000,
            "config": {}, "total_score": 0}


def test_schedule_puts_reserved_after_fresh_but_in_the_queue():
    from ctfagent import benchmark as bmk

    pool = [_p("f1"), _p("f2"), _p("old")]
    order = bmk.schedule_fill_ids(
        pool, started=set(), running=set(),
        attempts={"f1": 0, "f2": 0, "old": 1},
        progress={"f1": 0, "f2": 0, "old": 0},
        any_fresh=True, reserve_ids={"old"},
    )
    # 覆盖优先：两道没跑过的先占槽；回捞的接在后面（这样空槽多于未跑过的题时才会真启动）
    assert order[:2] == ["f1", "f2"] or order[:2] == ["f2", "f1"]
    assert order[2] == "old"


def test_schedule_without_reserve_keeps_old_order():
    from ctfagent import benchmark as bmk

    pool = [_p("f1"), _p("f2"), _p("old")]
    order = bmk.schedule_fill_ids(
        pool, started=set(), running=set(),
        attempts={"f1": 0, "f2": 0, "old": 1},
        progress={"f1": 0, "f2": 0, "old": 0},
        any_fresh=True,
    )
    assert order == ["f1", "f2"]          # 旧行为：回捞的题根本不在单上


def test_schedule_reserve_skips_problems_with_progress_or_running():
    from ctfagent import benchmark as bmk

    pool = [_p("f1"), _p("half"), _p("busy"), _p("old")]
    order = bmk.schedule_fill_ids(
        pool, started=set(), running={"busy"},
        attempts={"f1": 0, "half": 2, "busy": 1, "old": 1},
        progress={"f1": 0, "half": 1, "busy": 0, "old": 0},
        any_fresh=True, reserve_ids={"half", "busy", "old"},
    )
    assert order == ["f1", "old"]         # 有进展的不算回捞；正在跑的本来就不在池里


def test_schedule_reserve_wiring_anchor():
    import pathlib

    src = (pathlib.Path(__file__).resolve().parents[1] / "benchmark.py").read_text(encoding="utf-8")
    assert "reserve_ids=_reserve_set," in src
    assert "def _tail(base: list[dict]) -> list[str]:" in src


# ---- 遍次读数（2026-12-24）：0 旗题停在第几遍 ----

def test_pass_state_counts_by_pass_and_ignores_solved():
    rows = [
        {"id": "a", "flags": 0, "pass_n": 1, "allowed": True},
        {"id": "b", "flags": 0, "pass_n": 1, "allowed": True},
        {"id": "c", "flags": 0, "pass_n": 2, "allowed": True},
        {"id": "d", "flags": 1, "pass_n": 3, "allowed": False, "block_reason": "targeted_retry_required"},
    ]
    st = pr.pass_state_stats(rows)
    assert st["zero"] == 3 and st["by_pass"] == {1: 2, 2: 1} and st["blocked"] == 0
    line = pr.pass_state_line(rows)
    assert "0 旗 3 道" in line and "第 1 遍 2" in line and "第 2 遍 1" in line and "被挡 0 道" in line


def test_pass_state_reports_block_reason():
    rows = [{"id": "a", "flags": 0, "pass_n": 3, "allowed": False,
             "block_reason": "targeted_retry_required"}]
    line = pr.pass_state_line(rows)
    assert "被挡 1 道" in line and "targeted_retry_required" in line


def test_pass_state_silent_without_zero_flag():
    assert pr.pass_state_line([{"id": "x", "flags": 2, "pass_n": 1, "allowed": True}]) == ""


def test_pass_state_wiring_anchor():
    import pathlib

    src = (pathlib.Path(__file__).resolve().parents[1] / "benchmark.py").read_text(encoding="utf-8")
    assert "from .engine.pass_replan import pass_state_line as _pass_state_line" in src
    assert '"pass_n": int((_pi.get("hunt") or {}).get("pass_n") or 1),' in src


# ---- 遍末读数（2026-12-24）：这一遍怎么结束的 ----

def test_pass_end_counts_reasons_and_running():
    rows = [
        {"id": "a", "flags": 0, "reason": "zero_action_stop"},
        {"id": "b", "flags": 0, "reason": "zero_action_stop"},
        {"id": "c", "flags": 0, "reason": "graph_idle"},
        {"id": "d", "flags": 0, "reason": ""},
        {"id": "e", "flags": 1, "reason": "runtime_cap"},
    ]
    st = pr.pass_end_stats(rows)
    assert st["zero"] == 4 and st["running"] == 1 and st["ended"] == 3
    assert st["by_reason"] == {"zero_action_stop": 2, "graph_idle": 1}
    assert st["runtime_cap"] == 0            # 有旗的题不算进 0 旗那批
    line = pr.pass_end_line(rows)
    assert "进行中 1" in line and "zero_action_stop 2" in line and "runtime_cap 0 道" in line


def test_pass_end_reports_worst_budget_use():
    rows = [
        {"id": "a", "flags": 0, "reason": "runtime_cap", "elapsed_sec": 60, "budget_sec": 3600},
        {"id": "b", "flags": 0, "reason": "graph_idle", "elapsed_sec": 1200, "budget_sec": 3600},
    ]
    st = pr.pass_end_stats(rows)
    assert st["runtime_cap"] == 1
    assert round(st["max_pct"]) == 33
    assert "runtime_cap 1 道" in pr.pass_end_line(rows)
    assert "本遍用时最长 ~25%" in pr.pass_end_line(rows)   # 分档显示，避免每拍重打


def test_pass_end_without_budget_omits_pct():
    line = pr.pass_end_line([{"id": "a", "flags": 0, "reason": "turn_cap"}])
    assert "本遍用时最长" not in line and "turn_cap 1" in line


def test_pass_end_silent_without_zero_flag():
    assert pr.pass_end_line([{"id": "x", "flags": 3, "reason": "runtime_cap"}]) == ""


def test_pass_end_wiring_anchor():
    import pathlib

    src = (pathlib.Path(__file__).resolve().parents[1] / "benchmark.py").read_text(encoding="utf-8")
    assert "from .engine.pass_replan import pass_end_line as _pass_end_line" in src
    assert '"reason": str(_cfg(s).get("completion_reason") or ""),' in src


# ---- 起跑次数（2026-12-24）：比"遍"更细的那把尺子 ----

def test_rework_counts_relaunched_from_runs_table():
    rows = [
        {"id": "a", "flags": 0, "attempts": 1, "pass_n": 1, "turn": 2, "runs": 3},
        {"id": "b", "flags": 0, "attempts": 1, "pass_n": 1, "turn": 2, "runs": 1},
        {"id": "c", "flags": 1, "attempts": 1, "pass_n": 1, "turn": 2, "runs": 5},
    ]
    st = pr.rework_stats(rows)
    assert st["relaunched"] == 1       # 只有 0 旗的题算
    assert st["rerun"] == 0            # 起跑 3 次但还在第一遍：不是"跑过第二遍"
    line = pr.rework_line(rows)
    assert "起跑 ≥2 次 1 道" in line


def test_rework_line_omits_relaunch_clause_when_unknown():
    line = pr.rework_line([{"id": "a", "flags": 0, "attempts": 1, "pass_n": 1, "turn": 1}])
    assert "起跑 ≥2 次" not in line     # 没数据就不写，别写成 0


def test_runs_table_wiring_anchor():
    import pathlib

    src = (pathlib.Path(__file__).resolve().parents[1] / "benchmark.py").read_text(encoding="utf-8")
    assert "FROM runs WHERE project_id IN" in src
    assert '"runs": int(_runs_map.get(s["id"], 0) or 0),' in src


def test_reserve_takes_second_slot_when_two_are_free():
    """2 个空槽：第 1 个给没跑过的，第 2 个给回捞（"每遍至少留 1 个槽"的真意）。"""
    from ctfagent import benchmark as bmk

    pool = [_p("f1"), _p("f2"), _p("f3"), _p("old")]
    order = bmk.schedule_fill_ids(
        pool, started=set(), running=set(),
        attempts={"f1": 0, "f2": 0, "f3": 0, "old": 1},
        progress={"f1": 0, "f2": 0, "f3": 0, "old": 0},
        any_fresh=True, reserve_ids={"old"}, slots_free=2,
    )
    assert order[1] == "old" and order[0] != "old"
    assert len(order) == 4                 # 覆盖题一道都没丢，只是往后排


def test_reserve_stays_last_when_only_one_slot_free():
    from ctfagent import benchmark as bmk

    pool = [_p("f1"), _p("f2"), _p("old")]
    order = bmk.schedule_fill_ids(
        pool, started=set(), running=set(),
        attempts={"f1": 0, "f2": 0, "old": 1},
        progress={"f1": 0, "f2": 0, "old": 0},
        any_fresh=True, reserve_ids={"old"}, slots_free=1,
    )
    assert order[-1] == "old"              # 只剩一个槽：必须给没跑过的题
