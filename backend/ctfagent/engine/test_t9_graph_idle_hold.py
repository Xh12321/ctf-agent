"""T9：graph_idle 空转计数增加 count_hold 诊断开关（默认关，阈值不动）。

对应补丁 ``01-patches/T9_graph_idle_hold_diagnostic.patch``：
- ``note_graph_idle_plans(..., count_hold: bool = False)``：hold 默认不计；
  ``count_hold=True`` 时连续 hold 每次 +1，仅用于观测。
- ``config.graph_idle_count_hold: bool = False``
- ``loop_stall_limit_flag`` 仍为 0、``graph_idle_empty_plans`` 仍为 6（明确要求不能改）。
"""
from __future__ import annotations

import ast
import inspect
import sys
from pathlib import Path

# 本文件在 backend/ctfagent/engine/ 下，parents[2] == backend
BACKEND = Path(__file__).resolve().parents[2]
REPO = BACKEND.parent
sys.path.insert(0, str(BACKEND))

from ctfagent.config import Settings, settings  # noqa: E402
from ctfagent.engine.hunt_clock import note_graph_idle_plans  # noqa: E402

LOOP_PY = BACKEND / "ctfagent" / "engine" / "loop.py"


def test_count_hold_param_defaults_to_false():
    sig = inspect.signature(note_graph_idle_plans)
    assert "count_hold" in sig.parameters
    assert sig.parameters["count_hold"].default is False
    assert sig.parameters["count_hold"].kind is inspect.Parameter.KEYWORD_ONLY


def test_hold_not_counted_by_default():
    # 无进展、无新方案 = hold；默认（count_hold=False）不能累加
    n, p = note_graph_idle_plans(
        idle_plans=2, pivots=5, last_counted_pivots=5, progressed=False,
    )
    assert (n, p) == (2, 5)
    n, p = note_graph_idle_plans(
        idle_plans=n, pivots=p, last_counted_pivots=5, progressed=False,
    )
    assert (n, p) == (2, 5)


def test_hold_counted_when_enabled():
    n, p = note_graph_idle_plans(
        idle_plans=0, pivots=3, last_counted_pivots=3, progressed=False, count_hold=True,
    )
    assert (n, p) == (1, 3)
    n, p = note_graph_idle_plans(
        idle_plans=n, pivots=p, last_counted_pivots=3, progressed=False, count_hold=True,
    )
    assert (n, p) == (2, 3)


def test_progress_resets_even_with_hold_counting():
    for count_hold in (False, True):
        n, p = note_graph_idle_plans(
            idle_plans=4, pivots=2, last_counted_pivots=2, progressed=True,
            count_hold=count_hold,
        )
        assert (n, p) == (0, 2)


def test_new_pivots_increment_unchanged_by_count_hold():
    for count_hold in (False, True):
        n, p = note_graph_idle_plans(
            idle_plans=2, pivots=6, last_counted_pivots=4, progressed=False,
            count_hold=count_hold,
        )
        assert (n, p) == (4, 6), f"count_hold={count_hold} 不应影响新方案计数"


def test_count_hold_never_double_counts_new_pivots():
    n, p = note_graph_idle_plans(
        idle_plans=0, pivots=2, last_counted_pivots=0, progressed=False, count_hold=True,
    )
    assert (n, p) == (2, 2)


def test_config_field_default_is_false():
    assert Settings.model_fields["graph_idle_count_hold"].default is False
    # 阈值必须保持原值（T9 只加诊断开关）
    assert Settings.model_fields["loop_stall_limit_flag"].default == 0
    assert Settings.model_fields["graph_idle_empty_plans"].default == 6


def test_fresh_settings_without_env_keeps_hold_off(monkeypatch):
    for key in (
        "CTF_AGENT_GRAPH_IDLE_COUNT_HOLD",
        "CTF_AGENT_LOOP_STALL_LIMIT_FLAG",
        "CTF_AGENT_GRAPH_IDLE_EMPTY_PLANS",
    ):
        monkeypatch.delenv(key, raising=False)
    fresh = Settings(_env_file=None)
    assert fresh.graph_idle_count_hold is False
    assert fresh.loop_stall_limit_flag == 0
    assert fresh.graph_idle_empty_plans == 6
    # 真正使用的全局单例也必须是关的（否则等于默认改行为）
    assert settings.graph_idle_count_hold is False


def test_loop_wiring_passes_count_hold_from_settings():
    tree = ast.parse(LOOP_PY.read_text(encoding="utf-8"))
    calls = [
        node for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "note_graph_idle_plans"
    ]
    assert calls, "loop.py 里找不到 note_graph_idle_plans 调用"
    kw = {k.arg: k.value for k in calls[0].keywords}
    assert "count_hold" in kw, "loop 调用没有把 count_hold 接进去"
    src = ast.get_source_segment(LOOP_PY.read_text(encoding="utf-8"), kw["count_hold"]) or ""
    assert "graph_idle_count_hold" in src
    assert "False" in src
