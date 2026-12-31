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
    # 从没读到过的路径报不存在：**不是"丢状态"**（这条判据一个字没动），
    # 但 2026-12-31 起要记进"读取落空"——因为"以为写好了其实不在"全在这一类里。
    sl.observe("p", "/w/new.txt", exists=False, now=10.0)
    st = sl.stats("p")
    assert st["lost"] == 0, "从没读到过的不许算成丢了"
    assert st["miss"] == 1 and st["miss_paths"] == 1
    line = sl.line(["p"])
    assert "1 次读取落空" in line and "后来不见了" not in line, line


def test_line_prefix_matches_report_ingest():
    # 复盘表按前缀收这行（bench_report.READING_PREFIXES）；前缀改一个字，读数就静默消失
    from ctfagent import bench_report

    sl.observe("p", "/w/a", exists=False, now=1.0)
    line = sl.line(["p"])
    assert line.startswith("🛈 状态读数："), line
    assert ("状态", "🛈 状态读数：") in bench_report.READING_PREFIXES


def test_miss_is_counted_but_loss_still_wins():
    # 丢过的照旧报"后来不见了"，同时把落空数带上（同一行，不新开提示）
    sl.observe("p", "/w/a.txt", exists=True, now=1.0)
    sl.observe("p", "/w/a.txt", exists=False, now=2.0)      # 丢
    sl.observe("p", "/w/b.txt", exists=False, now=3.0)      # 落空（没读过）
    sl.observe("p", "/w/b.txt", exists=False, now=4.0)      # 再落空一次
    st = sl.stats("p")
    assert (st["lost"], st["miss"], st["miss_paths"]) == (1, 3, 2), st
    line = sl.line(["p"])
    assert "1 个后来不见了" in line and "3 次读取落空" in line, line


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
