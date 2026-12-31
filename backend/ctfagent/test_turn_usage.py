"""`turn_usage`：回合用量读数。只报账、不改跑法（2026-12-31）。

反向验证（下一个人复核用）：
- 把 `bump()` 里 `if str(tool) not in ACTION_TOOLS: return` 删掉 → `test_free_tools_not_counted` 报红；
- 把 `line()` 的 `🛈 回合用量读数：` 改一个字 → `test_prefix_and_take_clears` 报红。
"""
from __future__ import annotations

from backend.ctfagent.engine import turn_usage as tu

PID, RID = "p1", "r1"


def setup_function(_):
    tu.reset()


def test_free_tools_not_counted():
    tu.bump(PID, RID, "lead", "read_file")
    tu.bump(PID, RID, "lead", "write_file")
    assert tu.stats(PID, RID)["n"] == 0
    assert tu.line(PID, RID) == ""


def test_prefix_and_take_clears():
    tu.bump(PID, RID, "lead", "run_cmd")
    tu.bump(PID, RID, "web-exploit", "http_request")
    tu.bump(PID, RID, "src-hunt", "run_cmd")
    txt = tu.take_line(PID, RID)
    assert txt.startswith("🛈 回合用量读数："), txt
    assert "3 发动作" in txt and "lead 1" in txt and "工人 2" in txt, txt
    assert "run_cmd 2" in txt and "http_request 1" in txt, txt
    # 取一次就清零：同一回合不会被打两遍
    assert tu.take_line(PID, RID) == ""


def test_worker_only_turn_is_called_out():
    tu.bump(PID, RID, "web-exploit", "run_cmd")
    txt = tu.line(PID, RID)
    assert "全是工人发的" in txt, txt


def test_run_isolation():
    tu.bump(PID, "r1", "lead", "run_cmd")
    assert tu.stats(PID, "r2")["n"] == 0


def test_wiring_anchors():
    from pathlib import Path

    repo = Path(__file__).resolve().parents[2]
    tools_src = (repo / "backend/ctfagent/agents/tools.py").read_text(encoding="utf-8")
    assert "_tu.bump(ctx.project_id" in tools_src, "工具层没记回合用量"
    loop_src = (repo / "backend/ctfagent/engine/loop.py").read_text(encoding="utf-8")
    seg = loop_src[loop_src.index("ctx_obj.turn_deadline_mono"):]
    seg = seg[: seg.index("task = asyncio.create_task(agent.run_turn(")]
    assert "_turn_usage.take_line(" in seg, "回合边界没取上一回合的读数"
    assert seg.index("take_line(") < seg.index("_reset_tb_turn(ctx_obj)"), \
        "顺序反了：先把计数清掉就永远读不到上一回合"
