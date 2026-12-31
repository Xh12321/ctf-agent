"""lead 面"搬运动作"读数（`lead_tax`）。"""
import pathlib

import pytest

from ctfagent.engine import lead_tax as lt

REPO = pathlib.Path(__file__).resolve().parents[3]


@pytest.fixture(autouse=True)
def _clean():
    lt.reset()
    yield
    lt.reset()


def test_counts_lead_and_worker_separately():
    lt.bump("p", "lead", "run_cmd", {"command": "curl http://x"})
    lt.bump("p", "", "read_file", {"path": "a.md"})       # 空角色算主控
    lt.bump("p", "worker", "run_cmd", {"command": "ls"})
    lt.bump("p", "worker", "run_cmd", {"command": "id"})
    st = lt.stats("p")
    assert st["lead"] == 2 and st["worker"] == 2
    assert st["ratio"] == 1.0


def test_repeat_is_same_tool_and_same_args():
    for _ in range(3):
        lt.bump("p", "lead", "read_file", {"path": "notes.md", "offset": 1})
    lt.bump("p", "lead", "read_file", {"path": "notes.md", "offset": 9})   # 换 offset 不算重复
    lt.bump("p", "lead", "run_cmd", {"command": "ls"})
    st = lt.stats("p")
    assert st["lead"] == 5 and st["lead_repeat"] == 2       # 第 2、3 次算重复


def test_line_is_quantised_so_it_does_not_churn():
    for i in range(41):
        lt.bump("p", "lead", "run_cmd", {"command": f"cmd-{i}"})
    line40 = lt.lead_line("p")
    lt.bump("p", "lead", "run_cmd", {"command": "cmd-again"})
    assert lt.lead_line("p") == line40        # 41 发时文本不变：跨过 80 才变
    assert "≈40 发" in line40


def test_line_silent_without_lead_activity():
    lt.bump("p", "worker", "run_cmd", {"command": "ls"})
    assert lt.lead_line("p") == ""
    assert lt.lead_line("unknown") == ""


def test_wiring_anchor_role_reaches_the_counter():
    src = (REPO / "backend/ctfagent/agents/tools.py").read_text(encoding="utf-8")
    assert "def _with_timebox_gate(ctx, fn, *, role: str = \"\"):" in src
    assert "_lt.bump(ctx.project_id, role, name, args)" in src
    assert "role=normalized_role)" in src
    bmk = (REPO / "backend/ctfagent/benchmark.py").read_text(encoding="utf-8")
    assert "from .engine.lead_tax import lead_line_many as _lead_line" in bmk
    assert '[s["id"] for s in subs]' in bmk


def test_many_aggregates_parent_and_children():
    """lead 调用记在子题的 project_id 上：只读父项目会让读数永远是 0（本地第一次跑就是这么空的）。"""
    lt.bump("parent", "lead", "run_cmd", {"command": "ls"})
    lt.bump("sub1", "lead", "read_file", {"path": "a"})
    lt.bump("sub1", "lead", "read_file", {"path": "a"})       # 同参重复
    lt.bump("sub2", "worker", "run_cmd", {"command": "id"})
    st = lt.stats_many(["parent", "sub1", "sub2"])
    assert st["lead"] == 3 and st["lead_repeat"] == 1 and st["worker"] == 1
    line = lt.lead_line_many(["parent", "sub1", "sub2"])
    assert "lead 调用 3 发" in line and "工人 1 发" in line


def test_small_samples_print_exactly_not_zero():
    lt.bump("p", "lead", "run_cmd", {"command": "ls"})
    assert "lead 调用 1 发" in lt.lead_line("p")     # 不能印成"≈0 发"


# ---- 工具分解与"重活"（2026-12-24） ----

def test_top_tools_are_quantised_and_ordered():
    for _ in range(23):
        lt.bump("p", "lead", "read_file", {"path": "n.md", "offset": 1})
    for _ in range(12):
        lt.bump("p", "lead", "graph_add", {"title": f"t{_}"})
    for _ in range(3):
        lt.bump("p", "lead", "kb_search", {"q": "x"})
    line = lt.lead_line("p")
    assert "read_file ≈20" in line and "graph_add ≈10" in line
    assert "kb_search" not in line          # 不到一档就不列，别把日志塞满


def test_heavy_tools_are_counted_separately():
    for _ in range(4):
        lt.bump("p", "lead", "fscan_run", {"target": f"10.0.0.{_}"})
    lt.bump("p", "lead", "interactive_session", {"action": "start"})
    lt.bump("p", "lead", "read_file", {"path": "a"})
    st = lt.stats("p")
    assert st["heavy"] == 5
    line = lt.lead_line("p")
    assert "重活 5 发" in line and "fscan_run 4" in line


def test_heavy_set_matches_what_lead_compact_removes():
    """读数用的重活名单必须与 `agents.tools` 的裁剪名单一致（改了那边这里要红）。"""
    from ctfagent.agents import tools as T

    kept = set(T._LEAD_COMPACT_KEEP)
    # build 出来的全量工具表里，不在 keep 名单里的那些就是被裁掉的
    removed = {t for t in T.ACTION_TOOL_NAMES if t not in kept}
    assert removed == set(lt.HEAVY_TOOLS), (removed ^ set(lt.HEAVY_TOOLS))
