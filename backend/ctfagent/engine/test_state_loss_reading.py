"""状态读数（`state_loss`）：读到过的文件后来不见了 = 实例被重建。"""
import pathlib

import pytest

from ctfagent.engine import state_loss as sl

REPO = pathlib.Path(__file__).resolve().parents[3]


@pytest.fixture(autouse=True)
def _clean():
    sl.reset()
    yield
    sl.reset()


def test_stats_count_lost_files_and_time_span():
    sl.observe("p", "/w/a.txt", exists=True, now=100.0)
    sl.observe("p", "/w/b.txt", exists=True, now=101.0)
    assert sl.stats("p")["lost"] == 0
    sl.observe("p", "/w/a.txt", exists=False, now=200.0)   # 丢了
    sl.observe("p", "/w/b.txt", exists=False, now=260.0)   # 也丢了
    st = sl.stats("p")
    assert st["ok"] == 2 and st["lost"] == 2
    assert st["first_lost_ts"] == 200.0 and st["last_lost_ts"] == 260.0
    line = sl.line(["p"])
    assert "2 个后来不见了" in line and "60 秒" in line


def test_never_seen_path_is_not_a_loss():
    # 从没读到过的路径报不存在：正常的新路径，不是信号（既有判据不动）
    sl.observe("p", "/w/new.txt", exists=False, now=10.0)
    assert sl.stats("p")["lost"] == 0
    assert sl.line(["p"]) == ""


def test_line_silent_and_aggregates_children():
    assert sl.line(["p"]) == ""
    sl.observe("sub1", "/w/a", exists=True, now=1.0)
    sl.observe("sub1", "/w/a", exists=False, now=2.0)
    sl.observe("parent", "/w/b", exists=True, now=1.0)
    sl.observe("parent", "/w/b", exists=False, now=5.0)
    st = sl.stats_many(["parent", "sub1"])
    assert st["lost"] == 2 and st["first_lost_ts"] == 2.0
    assert "2 个后来不见了" in sl.line(["parent", "sub1"])


def test_wiring_anchor_in_benchmark():
    src = (REPO / "backend/ctfagent/benchmark.py").read_text(encoding="utf-8")
    assert "from .engine.state_loss import line as _state_line" in src
    assert "_state_line([(parent or {}).get(\"id\") or \"\"] + [s[\"id\"] for s in subs])" in src
