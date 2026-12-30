"""连发读数（`target_touch`）：连续多少发没碰目标。"""
import pathlib

import pytest

from ctfagent.engine import target_touch as tt


@pytest.fixture(autouse=True)
def _clean():
    tt.reset()
    yield
    tt.reset()


def _feeds(pid, names, *, action=lambda n: False):
    return [tt.bump(pid, n, is_action=action(n)) for n in names]


def test_counts_non_action_run_and_warns_once_at_threshold():
    lines = _feeds("p1", ["read_file"] * 3 + ["grep"] * 5)
    said = [x for x in lines if x]
    assert len(said) == 1 and "连续 8 发没碰目标" in said[0]
    assert "read_file 3 发" in said[0] and "grep 5 发" in said[0]
    assert tt.stats("p1")["streak"] == 8


def test_action_breaks_run_and_reports_it():
    tt.bump("p1", "read_file", is_action=False)
    tt.bump("p1", "read_file", is_action=False)
    for _ in range(6):
        tt.bump("p1", "read_file", is_action=False)      # 8 发（阈值）
    ended = tt.bump("p1", "run_cmd", is_action=True)
    assert "刚才连续 8 发没碰目标" in ended and "run_cmd" in ended
    assert tt.stats("p1")["streak"] == 0


def test_short_run_is_silent_on_break():
    tt.bump("p1", "read_file", is_action=False)
    assert tt.bump("p1", "http_request", is_action=True) == ""


def test_per_project_isolation_and_best_tracking():
    _feeds("a", ["read_file"] * 9)
    assert tt.stats("b")["streak"] == 0
    assert tt.stats("a")["best"] == 9
    tt.reset("a")
    assert tt.stats("a")["best"] == 0


def test_wiring_anchor_single_entry_point():
    src = (pathlib.Path(__file__).resolve().parents[1] / "agents" / "tools.py").read_text(encoding="utf-8")
    # 计数必须在"全工具唯一入口"里，且判据复用既有 ACTION_TOOL_NAMES
    assert "from ..engine import target_touch as _tt" in src
    assert '_tt.bump(ctx.project_id, name, is_action=(name in ACTION_TOOL_NAMES))' in src
